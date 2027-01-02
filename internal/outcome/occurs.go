package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file answers one question: can the value that a step of a run needs occur? See CanOccur. A finding is proven only if the code shows
// a source of each value that the run needs:
//
//   - a constant with this value, or a store of such a value to the field or the variable that a condition reads, if a run gets to the store
//   - data from outside of the package: the parameter of an exported function, an exported field, a file, or the result of a different package
//   - the result of a function of the package that gives such a value
//
// It cannot occur if the package has each store, and none of them gives the value. All else is unclear. The function valueOf has the list
// of the sources: a form that it does not know is unclear.

// Possibility tells if a value can occur in some run.
type Possibility uint8

const (
	Impossible Possibility = iota // the code excludes it
	Unclear
	Possible
)

// Source is a place in the code that gives a value.
type Source struct {
	// At is a store, or an instruction or a parameter that gets data from outside of the package.
	At ssa.Node
	// IsStore is true if the program has the value only after At runs.
	IsStore bool
}

// CanOccur tells if the condition cond has the result holds in some run. For Possible, sources has the code that gives the values that cond
// needs: each store runs in some run. A constant needs no source. For Impossible, the package has each source, and none of them gives the
// result. Unclear means that the search does not know a source, or that the values possibly exclude each other.
//
// CanOccur examines cond alone. The conditions on the way to cond can exclude the result, see WayInto. The code around a loop, an error, or
// a request of a server tells more about these conditions, thus the answer for them is often Unclear. A walk knows the answer.
func (r *Results) CanOccur(cond ssa.Value, holds bool) (can Possibility, sources []Source) {
	found := r.newSources().condition(&relations{}, cond, holds, "")
	return found.can, found.needs
}

// test is a comparison with a constant. The value nil stands for the constant nil. If typ is not nil, the test compares the type of the
// value in an interface.
type test struct {
	op    token.Token
	value constant.Value
	typ   types.Type
}

func isTrue(b bool) []test { return []test{{op: token.EQL, value: constant.MakeBool(b)}} }

// source is the answer for one value. needs has the sources of a value that occurs, and premises what is then also true; see agree.go.
type source struct {
	can      Possibility
	needs    []Source
	premises []premise
	// isStart is true if the value occurs only if a variable keeps its value from before an assignment that possibly always runs; see
	// startAt. The answer is then Unclear.
	isStart bool
}

func give(can Possibility) source { return source{can: can} }

// or returns the answer for a value that is one of two: the best one.
func (s source) or(o source) source {
	if o.can > s.can || o.can == s.can && !o.isStart {
		return o
	}
	return s
}

// and returns the answer for two values that must both occur.
func (s source) and(o source) source {
	switch {
	case s.can == Impossible || o.can == Impossible:
		return give(Impossible)
	case s.can == Unclear || o.can == Unclear:
		return source{can: Unclear, isStart: s.isStart || o.isStart}
	}
	return source{can: Possible, needs: slices.Concat(s.needs, o.needs), premises: slices.Concat(s.premises, o.premises)}
}

// The limits of one search. All that it did not examine is unclear.
const (
	maxDepth  = 24  // values on one path
	maxValues = 200 // values for one instruction
	maxStack  = 4   // calls through which it came to a function
	// maxLevel limits the instructions on which a value depends: a store needs a way, and a condition of the way needs a store. A walk
	// counts for two of them, and a call for one.
	maxLevel = 6
	// briefLevel is maxLevel for a brief search, and maxBrief is the number of blocks of a function in which a brief search looks for a
	// way to a value; see Results.ShortDoubtAt.
	briefLevel = 2
	maxBrief   = 30
)

// sources looks for the sources of values. One goroutine uses it, for one way.
//
// The answer for an instruction depends only on the instruction, the calls, and the level, and not on earlier questions. Thus the search
// keeps each one. It keeps the answer for a value if the value is not a part of a cycle, together with its cost, so that the limits have
// the same effect as in a new search.
type sources struct {
	r      *Results
	active map[asked]bool
	exact  bool // the values are for one run; see held.go
	// now has the calls to the code that asks, for an exact search.
	now    *stack
	level  int
	depth  int
	height int  // the largest depth since the current value
	values int  // that count for maxValues
	cycle  bool // a cycle or a limit of this search changed the answer that the search now calculates
	low    bool // the level changed it; see setLow
	// ofStore tells that the search is about the store of a text; see isFreeText.
	ofStore bool
	// asker is the search for which this one looks in different code, or nil.
	asker *sources
	// giving is the load for which the search looks for the last store, or nil; see gives.
	giving ssa.Instruction
	calls  *stack
	brief  bool     // see Results.ShortDoubtAt
	needs  []Source // of the conditions of the way
	// earlier has what the way knows about the other results of a call.
	earlier []sibling
	// ofLength tells that outside is about the length of a list, and not about its elements.
	ofLength bool
	// text is the text that outside looks for, eachText, or nil; see text.go.
	text *string
	// reach has the numbers that the value of outside surely can be, or nil for each number of its type; see reachOf.
	reach *interval
}

// stack has the calls through which the search came to the function fn. The parameters of fn then have the values of the call. The same calls
// are always the same object. If call is nil, code outside of the package calls fn, an exported function, with all kinds of arguments.
type stack struct {
	call ssa.CallInstruction // possibly a defer statement: it has the arguments, but the state can change before the call
	fn   *ssa.Function
	up   *stack
}

// withState returns the calls for a search of the state before the code of c. It is nil if the last call is deferred: the state can change after
// the defer statement.
func (c *stack) withState() *stack {
	if c != nil {
		if _, ok := c.call.(*ssa.Defer); ok {
			return nil
		}
	}
	return c
}

// enter returns the calls for the code of callee, or false if there are too many of them.
func (s *sources) enter(call *ssa.Call, callee *ssa.Function) (*stack, bool) {
	size := 0
	for in := s.calls; in != nil && in.call != nil; in = in.up {
		if size++; size == maxStack || in.call == call && in.fn == callee {
			return nil, false
		}
	}
	return s.r.stackOf(stack{call, callee, s.calls}), true
}

// startOf returns the calls for a run that starts with fn: code outside of the package calls an exported function. It is nil for a different
// function.
func (r *Results) startOf(fn *ssa.Function) *stack {
	if !isExported(fn) || r.pass.Pkg.Name() == "main" {
		return nil
	}
	return r.stackOf(stack{fn: fn})
}

// startOf is Results.startOf for a store in fn, which is nil if the search is not exact: the other object of a race is one that the package makes.
func (s *sources) startOf(fn *ssa.Function) *stack {
	if !s.exact {
		return nil
	}
	return s.r.startOf(fn)
}

func (r *Results) stackOf(key stack) *stack {
	known, ok := r.stacks.Load(key)
	if !ok {
		known, _ = r.stacks.LoadOrStore(key, &key)
	}
	return known.(*stack)
}

// in runs f for code that has the calls.
func in[T any](s *sources, calls *stack, f func() T) T {
	defer func(before *stack) { s.calls = before }(s.calls)
	s.calls = calls
	return f()
}

// callsOf returns the calls of fn that the run possibly starts with, as engine.Program.CallsOf does.
func (s *sources) callsOf(fn *ssa.Function) (calls []ssa.CallInstruction, known bool) {
	if s.calls != nil && s.calls.fn == fn {
		return nil, false // a call from outside
	}
	return s.r.prog.CallsOf(fn)
}

// argument returns the argument of the last call for the parameter x of its function, and the calls to the code of the argument.
func (s *sources) argument(x *ssa.Parameter) (arg ssa.Value, calls *stack, known bool) {
	if s.calls == nil || s.calls.fn != x.Parent() {
		return nil, nil, false
	}
	if s.calls.call == nil {
		return nil, nil, false // a call from outside
	}
	return argumentOf(s.calls.call, x), s.calls.up, true
}

// argumentOf returns the argument of the call for the parameter x of a function that it runs, or nil if the call does not show it, as for the
// receiver of a bound method. If the call is one of sync.Once.Do, it shows the receiver.
func argumentOf(call ssa.CallInstruction, x *ssa.Parameter) ssa.Value {
	params, args := x.Parent().Params, call.Common().Args
	i := slices.Index(params, x)
	if engine.SSAFuncIs(call.Common().StaticCallee(), "(*sync.Once).Do") && x.Parent() != call.Common().StaticCallee() {
		if bound, ok := args[1].(*ssa.MakeClosure); ok && i == 0 && len(bound.Bindings) == 1 && len(params) == 1 {
			return bound.Bindings[0]
		}
		return nil
	}
	if call.Common().IsInvoke() {
		i--
	}
	if missing := len(params) - len(args); i < 0 || missing != 0 && !(call.Common().IsInvoke() && missing == 1) {
		return nil
	}
	return args[i]
}

// outer returns the calls for the function around fn, whose variables fn reads.
func (s *sources) outer(fn *ssa.Function) *stack {
	if s.calls != nil && s.calls.up != nil && s.calls.up.fn == fn.Parent() {
		return s.calls.up
	}
	return nil
}

// sibling is a result of the call of which the search examines a different result, with the tests that it fulfills.
type sibling struct {
	call  ssa.Value
	index int
	want  []test
}

// asked is a question: about v and its tests, or about the block. The level is -1 for an answer that does not depend on it.
type asked struct {
	v     ssa.Value
	want  string
	block *ssa.BasicBlock
	in    *stack
	now   *stack // see sources
	level int
	brief bool
	// ofStore is sources.ofStore, or false for an answer that does not depend on the level.
	ofStore bool
}

// costed is a source with the cost of the search for it.
type costed struct {
	source
	height, values int
	low            bool
}

func (r *Results) newSources() *sources {
	return &sources{r: r, active: make(map[asked]bool), level: maxLevel}
}

func (s *sources) memory() *sync.Map {
	if s.exact {
		return &s.r.exact
	}
	return &s.r.sources
}

// setLow records that the level changed the answer of this search, and thus also the answers of the searches that need it. The memory then
// keeps the level with each of these answers; see keep.
func (s *sources) setLow() {
	for ; s != nil; s = s.asker {
		s.low = true
	}
}

// known returns the answer to the question from an earlier search.
func (s *sources) known(key asked) (costed, bool) {
	key.brief = s.brief
	for _, level := range []int{-1, s.level} {
		key.level, key.ofStore = level, s.ofStore && level != -1
		if known, ok := s.memory().Load(key); ok {
			return known.(costed), true
		}
	}
	return costed{}, false
}

func (s *sources) keep(key asked, a costed) {
	key.brief = s.brief
	if key.level = -1; a.low {
		key.level, key.ofStore = s.level, s.ofStore
	}
	s.memory().Store(key, a)
}

func testsText(want []test) string {
	var b strings.Builder
	for _, t := range want {
		b.WriteString(t.op.String())
		if t.typ != nil {
			b.WriteString(types.TypeString(t.typ, nil))
		}
		if t.value != nil {
			b.WriteString(t.value.ExactString())
		}
		b.WriteByte(' ')
	}
	return b.String()
}

// value tells if v can have a value for which each test of want is true.
func (s *sources) value(v ssa.Value, want []test) source {
	return s.remember(asked{v: v, want: testsText(want), in: s.calls, now: s.now}, func() source { return s.valueOf(v, want) })
}

// remember returns the answer to a question about a value. It uses find only if there is no answer from an earlier search.
func (s *sources) remember(key asked, find func() source) source {
	if s.active[key] {
		s.cycle = true
		return give(Impossible) // a cycle adds no other value
	}
	known, ok := s.known(key)
	ok = ok && len(s.earlier) == 0
	if ok && s.depth+known.height <= maxDepth && s.values+known.values <= maxValues {
		s.values += known.values
		s.height = max(s.height, s.depth+known.height)
		if known.low {
			s.setLow()
		}
		return known.source
	}
	if s.values++; ok || s.depth > maxDepth || s.values > maxValues {
		s.cycle = true
		return give(Unclear)
	}
	before := *s
	s.active[key] = true
	s.depth++
	s.height, s.cycle, s.low, s.needs = s.depth, false, false, nil
	found := find()
	if found.can == Possible {
		found.needs = slices.Concat(found.needs, s.needs)
	} else {
		found.needs = nil
	}
	if !s.cycle && len(s.earlier) == 0 {
		s.keep(key, costed{found, s.height - before.depth, s.values - before.values + 1, s.low})
	}
	s.depth, s.needs = before.depth, before.needs
	s.height, s.cycle, s.low = max(s.height, before.height), s.cycle || before.cycle, s.low || before.low
	delete(s.active, key)
	return found
}

func (s *sources) valueOf(v ssa.Value, want []test) source {
	if isError(v.Type()) {
		return give(Unclear) // see errorSides
	}
	if _, object := readFrom(v); object != nil && isUsedBefore(v) && s.outside(object) {
		return give(Unclear)
	}
	defer func(before *string) { s.text = before }(s.text)
	s.text = textFor(v, want)
	switch x := v.(type) {
	case *ssa.Const:
		return give(fits(x.Value, want))
	case *ssa.MakeInterface:
		return give(hasType(x.X.Type(), want))
	case *ssa.Alloc, *ssa.MakeClosure, *ssa.Function, *ssa.Global, *ssa.FieldAddr, *ssa.IndexAddr, *ssa.MakeMap, *ssa.MakeChan,
		*ssa.MakeSlice:
		return give(notNil(want))
	case *ssa.ChangeType:
		return s.value(x.X, want)
	case *ssa.ChangeInterface:
		return s.value(x.X, want)
	case *ssa.Phi:
		return s.phi(x, want)
	case *ssa.Parameter:
		return s.parameter(x, want)
	case *ssa.FreeVar:
		if bound, ok := engine.CapturedValue(x); ok {
			return in(s, s.outer(x.Parent()), func() source { return s.value(bound, want) })
		}
	case *ssa.BinOp:
		return s.binary(x, want)
	case *ssa.Call:
		return s.result(x, 0, want)
	case *ssa.Extract:
		return s.extract(x, want)
	case *ssa.UnOp:
		switch x.Op {
		case token.NOT:
			if slices.ContainsFunc(want, func(t test) bool { return t.value == nil }) {
				return give(Unclear)
			}
			return s.value(x.X, oppositeOf(want))
		case token.MUL:
			return s.load(x, want)
		}
	case *ssa.Convert:
		if isTypeParam(x.X.Type()) || isTypeParam(x.Type()) {
			return give(Unclear) // each type of the constraint has its own numbers
		}
		from, isBasic := x.X.Type().Underlying().(*types.Basic)
		if to, ok := x.Type().Underlying().(*types.Basic); ok && isBasic && (from.Info()&to.Info()&types.IsInteger != 0 || from.Info()&to.Info()&types.IsString != 0) {
			if from.Info()&types.IsInteger == 0 {
				return s.value(x.X, want)
			}
			return s.converted(x, s.r.integerOf(from), s.r.integerOf(to), want)
		}
	case *ssa.Field:
		if !isResponseField(fieldOfValue(x)) && s.outside(x.X) {
			return anyOf(x.Type(), want)
		}
		return s.field(fieldOfValue(x), x, want)
	}
	if s.outside(v) {
		return anyOf(v.Type(), want)
	}
	return give(Unclear)
}

func isTypeParam(t types.Type) bool {
	_, ok := types.Unalias(t).(*types.TypeParam)
	return ok
}

// integerType tells which numbers an integer type has on the platform of the analysis.
type integerType struct {
	bits     int
	unsigned bool
}

func (r *Results) integerOf(t *types.Basic) integerType {
	return integerType{8 * int(r.pass.TypesSizes.Sizeof(t)), t.Info()&types.IsUnsigned != 0}
}

// limits returns the numbers of the type.
func (t integerType) limits() interval {
	if t.unsigned {
		return interval{constant.MakeInt64(0), powerOfTwo(t.bits)}
	}
	end := powerOfTwo(t.bits - 1)
	return interval{constant.UnaryOp(token.SUB, end, 0), end}
}

// interval has the integers from low up to end, but not end itself.
type interval struct{ low, end constant.Value }

// and returns the numbers that are in both intervals. o can be nil for each number. If there is no such number, the low end is still not
// below that of i and o, and the high end not above.
func (i interval) and(o *interval) *interval {
	if o != nil {
		if constant.Compare(o.low, token.GTR, i.low) {
			i.low = o.low
		}
		if constant.Compare(o.end, token.LSS, i.end) {
			i.end = o.end
		}
	}
	return &i
}

// isLess reports whether o has more numbers than i. nil has each number.
func (i *interval) isLess(o *interval) bool {
	if i == nil || o == nil {
		return i != nil
	}
	return constant.Compare(constant.BinaryOp(i.end, token.SUB, i.low), token.LSS, constant.BinaryOp(o.end, token.SUB, o.low))
}

// converted returns numbers that a conversion of the numbers in i to the type t surely can give.
func (i interval) converted(t integerType) interval {
	if constant.Compare(constant.BinaryOp(i.end, token.SUB, i.low), token.GEQ, powerOfTwo(t.bits)) {
		return t.limits() // the conversion gives each number
	}
	return *i.and(new(t.limits())) // these keep their value
}

// tests returns the tests for a number in i.
func (i interval) tests() []test {
	return []test{{op: token.GEQ, value: i.low}, {op: token.LSS, value: i.end}}
}

// has reports whether one of the numbers fulfills all the tests. The value of each test is an integer.
func (i interval) has(want []test) bool {
	one := constant.MakeInt64(1)
	var excluded []constant.Value
	for _, t := range want {
		n := constant.ToInt(t.value)
		next := constant.BinaryOp(n, token.ADD, one)
		switch t.op {
		case token.NEQ:
			if !slices.ContainsFunc(excluded, func(other constant.Value) bool { return constant.Compare(other, token.EQL, n) }) {
				excluded = append(excluded, n)
			}
		case token.EQL:
			i = *i.and(&interval{n, next})
		case token.LSS:
			i = *i.and(&interval{i.low, n})
		case token.LEQ:
			i = *i.and(&interval{i.low, next})
		case token.GTR:
			i = *i.and(&interval{next, i.end})
		case token.GEQ:
			i = *i.and(&interval{n, i.end})
		}
	}
	count := constant.BinaryOp(i.end, token.SUB, i.low)
	for _, n := range excluded {
		if fits(n, i.tests()) == Possible {
			count = constant.BinaryOp(count, token.SUB, one)
		}
	}
	return constant.Sign(count) > 0
}

// limitsOf has the numbers of each integer type on a platform with 64 bits.
var limitsOf = func() map[types.BasicKind]interval {
	r := &Results{pass: &analysis.Pass{TypesSizes: types.SizesFor("gc", "amd64")}}
	all := make(map[types.BasicKind]interval)
	for kind := types.Int; kind <= types.Uintptr; kind++ {
		all[kind] = r.integerOf(types.Typ[kind]).limits()
	}
	return all
}()

// limitsFor returns the tests for a number o for which some x in i fulfills x op o. There is no test if each o has such an x.
func (i interval) limitsFor(op token.Token) []test {
	atLeast, below := i.tests()[0], i.tests()[1]
	switch op {
	case token.LSS:
		atLeast.op = token.GTR
		return []test{atLeast}
	case token.LEQ:
		return []test{atLeast}
	case token.GTR:
		below.value = constant.BinaryOp(i.end, token.SUB, constant.MakeInt64(1))
		return []test{below}
	case token.GEQ:
		return []test{below}
	case token.EQL:
		return i.tests()
	}
	return nil
}

func powerOfTwo(n int) constant.Value {
	return constant.Shift(constant.MakeInt64(1), token.SHL, uint(n))
}

// beyond is a part of an integer type: the numbers at one end that a different type does not have. A conversion to this type adds change to
// each of them, possibly more than one time.
type beyond struct {
	is     test
	change constant.Value
}

// beyond returns the numbers of from that the type does not have.
func (to integerType) beyond(from integerType) (parts []beyond) {
	all, given := to.limits(), from.limits()
	if constant.Compare(given.end, token.GTR, all.end) {
		parts = append(parts, beyond{test{op: token.GEQ, value: all.end}, constant.UnaryOp(token.SUB, powerOfTwo(to.bits), 0)})
	}
	if constant.Compare(given.low, token.LSS, all.low) {
		parts = append(parts, beyond{test{op: token.LSS, value: all.low}, powerOfTwo(to.bits)})
	}
	return parts
}

// converted tells if the conversion x of an integer can give such a value. A number that is too large or too small for the new type becomes a
// different one: int64(u) is -1 for the largest uint64.
func (s *sources) converted(x *ssa.Convert, from, to integerType, want []test) source {
	parts := to.beyond(from)
	if len(parts) == 0 {
		return s.value(x.X, want)
	}
	before := s.needs
	if reach, ok := s.reachOf(x); ok {
		if found := anyIn(reach, x.Type(), want); found.can == Possible {
			return found
		}
	}
	s.needs = before
	kept := slices.Clone(want)
	for _, part := range parts {
		kept = append(kept, oppositeTest(part.is))
	}
	found := s.value(x.X, kept)
	for _, part := range parts {
		if found.can == Possible {
			break
		}
		if from.bits > to.bits {
			// The search does not calculate how often the conversion adds the change.
			if s.value(x.X, []test{part.is}).can != Impossible {
				found = found.or(give(Unclear))
			}
			continue
		}
		before, ok := beforeChange(want, part.change)
		if !ok {
			return give(Unclear)
		}
		found = found.or(s.value(x.X, append(before, part.is)))
	}
	return found
}

// beforeChange returns the tests of a number for the tests of the sum of the number and change. ok is false if a test is not about a number.
func beforeChange(want []test, change constant.Value) (before []test, ok bool) {
	for _, t := range want {
		if t.value == nil || t.value.Kind() != constant.Int {
			return nil, false
		}
		before = append(before, test{op: t.op, value: constant.BinaryOp(t.value, token.SUB, change)})
	}
	return before, true
}

// changed tells if the sum of an integer and the constant change can have such a value. If the sum is too large or too small for the type, it
// starts again at the other end: for the largest uint8, n+1 is 0. Thus n+1 > 255 is never true.
func (s *sources) changed(number ssa.Value, change constant.Value, want []test) source {
	typ := s.r.integerOf(number.Type().Underlying().(*types.Basic))
	all := typ.limits()
	tooLarge, tooSmall := test{op: token.GEQ, value: constant.BinaryOp(all.end, token.SUB, change)}, test{op: token.LSS, value: constant.BinaryOp(all.low, token.SUB, change)}
	found := give(Impossible)
	for _, part := range []struct {
		is     []test
		change constant.Value
	}{
		{[]test{oppositeTest(tooLarge), oppositeTest(tooSmall)}, change},
		{[]test{tooLarge}, constant.BinaryOp(change, token.SUB, powerOfTwo(typ.bits))},
		{[]test{tooSmall}, constant.BinaryOp(change, token.ADD, powerOfTwo(typ.bits))},
	} {
		before, ok := beforeChange(want, part.change)
		if !ok {
			return give(Unclear)
		}
		for _, t := range part.is {
			if all.has(append(slices.Clone(before), oppositeTest(t))) { // else each number of the other tests fulfills t
				before = append(before, t)
			}
		}
		if all.has(before) {
			found = found.or(s.value(number, before))
		}
		if found.can == Possible {
			break
		}
	}
	return found
}

// oppositeTest returns the test for the numbers that do not fulfill t, which is a test for one end of a range.
func oppositeTest(t test) test {
	return test{op: oppositeOp(t.op), value: t.value}
}

// fits tells if the constant value fulfills the tests.
func fits(value constant.Value, want []test) Possibility {
	for _, t := range want {
		switch {
		case t.typ != nil:
			if value != nil {
				return Unclear
			}
			if t.op == token.EQL {
				return Impossible
			}
		case value == nil || t.value == nil:
			if (value == nil && t.value == nil) != (t.op == token.EQL) {
				return Impossible
			}
		case value.Kind() != t.value.Kind():
			return Unclear
		case !constant.Compare(value, t.op, t.value):
			return Impossible
		}
	}
	return Possible
}

// hasType tells if an interface with a value of the type t fulfills the tests.
func hasType(t types.Type, want []test) Possibility {
	for _, w := range want {
		switch {
		case w.typ != nil:
			if types.Identical(w.typ, t) != (w.op == token.EQL) {
				return Impossible
			}
		case w.value != nil:
			return Unclear
		case w.op == token.EQL:
			return Impossible
		}
	}
	return Possible
}

func notNil(want []test) Possibility {
	for _, t := range want {
		if t.value != nil || t.typ != nil {
			return Unclear
		}
		if t.op == token.EQL {
			return Impossible
		}
	}
	return Possible
}

// oppositeOf returns the tests of the bool v for the tests want of !v.
func oppositeOf(want []test) []test {
	out := make([]test, len(want))
	for i, t := range want {
		out[i] = test{op: t.op, value: constant.UnaryOp(token.NOT, t.value, 0)}
	}
	return out
}

// anyOf tells if a type has a value for the tests. Something outside of the package selects the value.
func anyOf(t types.Type, want []test) source {
	if isInteger(t) {
		if hasNumberFor(t, want) {
			return give(Possible)
		}
		return give(Unclear)
	}
	var equal constant.Value
	ordered, isTruth := 0, false
	for _, w := range want {
		switch {
		case w.typ != nil:
			if len(want) > 1 {
				return give(Unclear)
			}
			continue
		case w.value == nil:
			for _, o := range want {
				if o.value == nil && o.op != w.op {
					return give(Unclear)
				}
			}
			continue
		case w.op == token.EQL:
			equal = w.value
		case w.op != token.NEQ:
			ordered++
		}
		isTruth = isTruth || w.value.Kind() == constant.Bool
	}
	switch {
	case equal != nil:
		if fits(equal, want) != Possible {
			return give(Unclear)
		}
	case isTruth && len(want) > 1 && fits(constant.MakeBool(true), want) != Possible && fits(constant.MakeBool(false), want) != Possible:
		return give(Unclear)
	case ordered > 1:
		return give(Unclear)
	}
	return give(Possible)
}

// anyIn is anyOf for a number in reach, or for each value of the type if reach is nil.
func anyIn(reach *interval, t types.Type, want []test) source {
	if reach != nil {
		want = append(slices.Clone(want), reach.tests()...)
	}
	return anyOf(t, want)
}

// numbersFor returns the numbers x for which x op n is true. For math.MaxInt64, a number too many is possible; see numbers.
func numbersFor(op token.Token, n int64) numbers {
	if n == math.MaxInt64 { // it also stands for the larger numbers
		switch op {
		case token.GTR:
			return numbers{{n, n}}
		case token.LEQ:
			return allNumbers
		}
	}
	switch op {
	case token.NEQ:
		return compared(token.EQL, n).others()
	case token.GEQ:
		return compared(token.LSS, n).others()
	case token.LEQ:
		return compared(token.GTR, n).others()
	}
	return compared(op, n)
}

func (s *sources) phi(x *ssa.Phi, want []test) source {
	found := give(Impossible)
	for i, edge := range x.Edges {
		if edge == ssa.Value(x) {
			continue
		}
		pred := x.Block().Preds[i]
		// The conditions on the way to the edge can also examine the value.
		end := pred.Instrs[len(pred.Instrs)-1]
		all, isClear := slices.Clone(want), true
		if _, isConst := edge.(*ssa.Const); isConst {
			if branch, ok := end.(*ssa.If); ok && pred.Succs[0] != pred.Succs[1] {
				// Only this result of the condition leads to the constant.
				value := s.value(edge, all)
				if value.can == Possible {
					value = value.and(s.holds(branch.Cond, pred.Succs[0] == x.Block()))
				}
				if value.can != Impossible {
					value = value.and(s.passable(end))
				}
				if value.can == Possible {
					value = s.under(value, s.r.chosen(x, i))
				}
				if found = found.or(value); found.can == Possible {
					break
				}
				continue
			}
		} else {
			from := s.originsOf(edge)
			examine := func(branch *ssa.If, holds bool) {
				if v, known, ok := testOf(branch.Cond, holds); ok && sameExpression(v, edge) {
					all = append(all, known...)
				} else if share(from, s.originsOf(branch.Cond)) {
					isClear = false
				}
			}
			engine.Conditions(end, examine)
			if branch, ok := end.(*ssa.If); ok && pred.Succs[0] != pred.Succs[1] {
				examine(branch, pred.Succs[0] == x.Block())
			}
		}
		value := s.value(edge, all)
		if value.can != Impossible {
			value = value.and(s.passable(end))
		}
		if !isClear {
			value.can = min(value.can, Unclear)
		}
		if value.can == Possible {
			value = s.under(value, s.r.chosen(x, i))
		}
		if found = found.or(value); found.can == Possible {
			break
		}
	}
	return found
}

// parameter tells if each call of the function can give its parameter such a value: the search does not know which one is on the way.
func (s *sources) parameter(x *ssa.Parameter, want []test) source {
	fn := x.Parent()
	if arg, up, ok := s.argument(x); ok {
		if arg == nil {
			return give(Unclear)
		}
		return s.given(held{arg, s.calls.call, up}, want)
	}
	calls, known := s.callsOf(fn)
	outside := !known && s.getsOutside(x) && s.from(x)
	if len(calls) > 0 {
		all := s.eachCall(x, calls, func(h held) source { return s.given(h, want) })
		if !known {
			all.can, all.isStart = max(all.can, Unclear), false
		}
		if outside {
			all.can = min(all.can, anyOf(x.Type(), want).can)
		}
		return all
	}
	if outside {
		return anyOf(x.Type(), want)
	}
	return give(Unclear)
}

// eachCall tells if each of the calls gives the parameter x of its function an argument for which canBe is Possible. It is Impossible if no
// call does.
func (s *sources) eachCall(x *ssa.Parameter, calls []ssa.CallInstruction, canBe func(h held) source) source {
	fn := x.Parent()
	found, none, isStart := give(Possible), true, true
	for _, call := range calls {
		if len(call.Common().Args) != len(fn.Params) {
			return give(Unclear)
		}
		arg := call.Common().Args[slices.Index(fn.Params, x)]
		if arg == ssa.Value(x) {
			continue // the function calls itself
		}
		value := canBe(held{arg, call, s.startOf(call.Parent())})
		none, isStart = none && value.can == Impossible, isStart && (value.can == Impossible || value.isStart)
		if len(calls) == 1 {
			found.premises = value.premises
		}
		if found.can = min(found.can, max(value.can, Unclear)); found.can == Possible {
			found.needs = slices.Concat(found.needs, value.needs)
		}
	}
	if none {
		return give(Impossible)
	}
	found.isStart = isStart
	return found
}

// getsOutside reports whether code that gotcha does not see gives the parameter its value.
func (s *sources) getsOutside(x *ssa.Parameter) bool {
	fn := x.Parent()
	if isRequest(x.Type()) {
		return false // see isAboutRequest
	}
	if isExported(fn) {
		return s.r.isCallable(fn)
	}
	if s.r.prog.IsUnused(fn) {
		return false
	}
	// A function value, or a method that implements an interface. The code of the package possibly makes the call.
	return !s.r.uses().makesCall(fn)
}

func isExported(fn *ssa.Function) bool {
	obj, ok := fn.Object().(*types.Func)
	return fn.Parent() == nil && ok && obj.Exported()
}

func isRequest(t types.Type) bool {
	return engine.TypeIs(t, "*net/http.Request") || engine.TypeIs(t, "net/http.Header") || engine.TypeIs(t, "*net/url.URL") || engine.TypeIs(t, "net/url.Values") ||
		engine.TypeIs(t, "net/http.ResponseWriter")
}

func (s *sources) binary(x *ssa.BinOp, want []test) source {
	switch x.Op {
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		yes, no := fits(constant.MakeBool(true), want) == Possible, fits(constant.MakeBool(false), want) == Possible
		if yes && no {
			return give(Possible)
		}
		if !yes && !no {
			return give(Impossible)
		}
		if statusOf(x.X) == nil && statusOf(x.Y) == nil && s.r.outside(x, x.Block()) {
			return give(Possible)
		}
		if test, ok := errorTestOf(x); ok {
			return s.errorTest(test, yes)
		}
		return s.comparison(x, yes)
	case token.ADD, token.SUB:
		if number, change, ok := changedNumber(x); ok && s.outside(number) {
			return s.changed(number, change, want)
		}
	case token.AND:
		// Some number has exactly the bits of the constant, and a different one has none, or one more.
		if mask, ok := x.Y.(*ssa.Const); ok && mask.Value != nil && len(want) == 1 && want[0].value != nil && want[0].value.Kind() == constant.Int && s.outside(x.X) {
			bits, isPart := constant.ToInt(mask.Value), constant.BinaryOp(want[0].value, token.AND, mask.Value)
			if want[0].op == token.EQL && constant.Compare(isPart, token.EQL, want[0].value) || want[0].op == token.NEQ && constant.Sign(bits) != 0 {
				// A number from outside is possibly a smaller one after a conversion, and then does not have each bit.
				numbers := []constant.Value{want[0].value}
				if want[0].op == token.NEQ {
					numbers = []constant.Value{constant.MakeInt64(0), constant.BinaryOp(bits, token.AND, constant.UnaryOp(token.SUB, bits, 0)), bits}
				}
				found := give(Unclear)
				for _, n := range numbers {
					if fits(constant.BinaryOp(n, token.AND, bits), want) == Possible {
						found = found.or(s.value(x.X, []test{{op: token.EQL, value: n}}))
					}
				}
				return found
			}
		}
	}
	return give(Unclear)
}

// changedNumber returns the number to which x adds the constant change. The result of a calculation with two values, such as n-m, is not
// arbitrary, because one of them can depend on the other one.
func changedNumber(x *ssa.BinOp) (number ssa.Value, change constant.Value, ok bool) {
	number = x.X
	k, isConst := x.Y.(*ssa.Const)
	if !isConst && x.Op == token.ADD {
		number = x.Y
		k, isConst = x.X.(*ssa.Const)
	}
	if !isConst || !isInteger(x.Type()) || k.Value == nil {
		return nil, nil, false
	}
	if change = constant.ToInt(k.Value); x.Op == token.SUB {
		change = constant.UnaryOp(token.SUB, change, 0)
	}
	return number, change, x.Op == token.ADD || x.Op == token.SUB
}

// holds tells if cond can have the given result, as a part of this search.
func (s *sources) holds(cond ssa.Value, result bool) source {
	if v, want, ok := testOf(cond, result); ok {
		return s.value(v, want)
	}
	cond, result = engine.PeelNot(cond, result)
	return s.comparison(cond.(*ssa.BinOp), result)
}

// comparison tells if the comparison x can have the given result.
func (s *sources) comparison(x *ssa.BinOp, holds bool) source {
	if v, want, ok := testOf(x, holds); ok {
		return s.value(v, want)
	}
	if isError(x.X.Type()) || !isEqualToItself(x.X.Type()) || !s.areSeparateData(x.X, x.Y) {
		return give(Unclear)
	}
	op := x.Op
	if !holds {
		op = oppositeOp(op)
	}
	if found := s.against(x.X, op, x.Y); found.can == Possible {
		return found
	}
	return s.against(x.Y, mirroredOp(op), x.X)
}

// against tells if the value v from outside can have the relation op to other, a value that does not depend on v. The limits of v are
// possibly too low or too high for other:
//
//	if int(b) > limit { // never, if limit is 255 and b is a byte
//	if u < limit {      // never, if limit is 0 and u has no sign
func (s *sources) against(v ssa.Value, op token.Token, other ssa.Value) source {
	before := s.needs
	var reach *interval
	if !s.withText(eachText, func() (ok bool) { reach, ok = s.reachOf(v); return ok }) {
		return give(Unclear)
	}
	var want []test
	if basic, isBasic := v.Type().Underlying().(*types.Basic); isBasic && basic.Info()&types.IsInteger != 0 {
		all := s.r.integerOf(basic).limits()
		if reach != nil && constant.Compare(reach.end, token.EQL, s.r.endOfLengths()) {
			// The comparison needs nothing about the other value if only the memory limits v.
			reach = &interval{reach.low, s.r.integerOf(types.Typ[types.Int]).limits().end}
		}
		for _, t := range all.and(reach).limitsFor(op) {
			if !slices.ContainsFunc(all.tests(), func(known test) bool {
				return known.op == t.op && constant.Compare(known.value, token.EQL, t.value)
			}) {
				want = append(want, t)
			}
		}
	} else if op == token.LSS && isString(v.Type()) {
		want = []test{{op: token.NEQ, value: constant.MakeString("")}}
	}
	if len(want) == 0 {
		return give(Possible)
	}
	found := s.value(other, want)
	if found.can != Possible {
		s.needs = before
		return give(Unclear)
	}
	return found
}

// areFree reports whether a and b can be equal, or different in each way: something outside of the package selects one of them, and the code
// does not calculate it from the same data as the other one.
func (s *sources) areFree(a, b ssa.Value) bool {
	return s.areSeparateData(a, b) && s.withText(eachText, func() bool { return s.outside(a) || s.outside(b) })
}

// areSeparateData reports whether the code does not calculate a and b from the same data.
func (s *sources) areSeparateData(a, b ssa.Value) bool {
	return !share(s.rootsOf(a, s.calls, true), s.rootsOf(b, s.calls, true)) && !isUsedBefore(a) && !isUsedBefore(b) && !sameExpression(a, b) &&
		!share(tuplesOf(a), tuplesOf(b))
}

// mirroredOp returns the operator for which b op a is the same as a with the operator op before b.
func mirroredOp(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GTR
	case token.LEQ:
		return token.GEQ
	case token.GTR:
		return token.LSS
	case token.GEQ:
		return token.LEQ
	}
	return op
}

// oppositeOp returns the operator of a comparison that is true if the one with op is false.
func oppositeOp(op token.Token) token.Token {
	switch op {
	case token.EQL:
		return token.NEQ
	case token.NEQ:
		return token.EQL
	case token.LSS:
		return token.GEQ
	case token.LEQ:
		return token.GTR
	case token.GTR:
		return token.LEQ
	case token.GEQ:
		return token.LSS
	}
	return op
}

// testOf returns the value that cond compares with a constant, and the only test for which cond has the given result. A bool is equal to a
// constant, so ok is false only if cond, without its negations, is an *ssa.BinOp.
func testOf(cond ssa.Value, holds bool) (v ssa.Value, want []test, ok bool) {
	cond, holds = engine.PeelNot(cond, holds)
	x, isBinOp := cond.(*ssa.BinOp)
	if !isBinOp {
		return cond, isTrue(holds), true
	}
	value, limit, op := x.X, x.Y, x.Op
	if _, isConst := value.(*ssa.Const); isConst {
		value, limit, op = limit, value, mirroredOp(op)
	}
	k, ok := limit.(*ssa.Const)
	if !ok {
		return nil, nil, false
	}
	if !holds {
		op = oppositeOp(op)
	}
	switch op {
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
	default:
		return nil, nil, false
	}
	if k.Value == nil && !k.IsNil() {
		return nil, nil, false
	}
	return value, []test{{op: op, value: k.Value}}, true
}

// load tells if the code can load such a value.
func (s *sources) load(x *ssa.UnOp, want []test) source {
	if s.exact && isExact(x.X) {
		if found, ok := s.loadOf(x, want); ok {
			return found
		}
	}
	switch addr := x.X.(type) {
	case *ssa.FieldAddr:
		return s.fieldAt(addr, x, want)
	case *ssa.Global:
		return s.variable(addr, x, want)
	case *ssa.Alloc, *ssa.FreeVar:
		variable, ok := engine.Variable(addr)
		if !ok {
			return give(Unclear)
		}
		only, isSole := engine.SoleValue(variable)
		if isSole {
			found := s.value(only, want)
			if _, isSet := engine.SoleValueAt(x); isSet || found.can != Impossible {
				return found
			}
			if zero := zeroValue(x.Type()); zero != nil && fits(zero.Value, want) == Impossible {
				return found
			}
		}
		switch s.r.startAt(x, func(v ssa.Value, _ *ssa.BasicBlock) bool { return s.value(v, want).can == Impossible }) {
		case Impossible:
			return give(Impossible)
		case Unclear:
			return source{can: Unclear, isStart: true}
		}
		if s.isGiven(variable) && s.from(x) {
			return anyOf(x.Type(), want) // such as the variable of a flag
		}
		if isSole {
			return source{can: Unclear, isStart: engine.SetsBefore(x)}
		}
		return give(Unclear)
	}
	if s.outside(x) {
		return anyOf(x.Type(), want)
	}
	return give(Unclear)
}

func (s *sources) fieldAt(addr *ssa.FieldAddr, load ssa.Value, want []test) source {
	if isRequest(addr.X.Type()) {
		return give(Unclear)
	}
	if local, ok := addr.X.(*ssa.Alloc); ok {
		// The variable has the complete struct of a different place, or the function makes a new struct.
		values, _ := valuesOf(local)
		if key, ok := engine.ResolveFieldKey(addr); ok && isResponseField(key) && len(values) > 0 {
			return s.ofResponse(key.FieldName, load, want) // a copy
		}
		if len(values) > 0 && every(values, s.outside) || s.isDecodedLocal(local, addr) && s.from(addr) {
			return anyOf(load.Type(), want)
		}
		return s.setBefore(local, addr, load, want)
	}
	key, ok := engine.ResolveFieldKey(addr)
	if !ok {
		return give(Unclear)
	}
	found := s.field(key, load, want)
	if found.can == Possible {
		return s.under(found, s.r.selected(addr.X))
	}
	return found
}

// setBefore tells if a function that makes an object sets the field at addr to such a value, and loads it after this.
func (s *sources) setBefore(object *ssa.Alloc, addr *ssa.FieldAddr, load ssa.Value, want []test) source {
	key, ok := engine.ResolveFieldKey(addr)
	if !ok {
		return give(Unclear)
	}
	if u := s.r.uses(); len(u.stores[key]) == 0 && !u.given[key] && !u.isDecoded(key) && !s.setsOutside(key, load) {
		return s.stored(key, load, want) // each object has the zero value
	}
	// A different function can also set the field between the store and the load, thus each store must give such a value.
	found, isSet := give(Possible), false
	for _, store := range s.r.uses().stores[key] {
		calls := s.calls
		if field := store.Addr.(*ssa.FieldAddr); field.X != ssa.Value(object) {
			calls = nil
		} else if engine.Dominates(store, load.(ssa.Instruction)) {
			isSet = true
		}
		found = found.and(in(s, calls, func() source { return s.value(store.Val, want) }))
	}
	if !isSet || found.can != Possible {
		return give(Unclear) // possibly, the object has its zero value
	}
	return found
}

// isGiven reports whether a decoder, or a different function of another package, gives the variable its value. If the data is the body of a
// request, no other code possibly examined it.
func (s *sources) isGiven(variable ssa.Value) bool {
	u := s.r.uses()
	if !u.bodies[variable] {
		return u.given[variable]
	}
	fn := variable.Parent()
	return requestOf(fn) != nil && !s.r.restricts(fn, partBody, "")
}

// isDecodedLocal reports whether the field at addr gets its value from the decoder to which the code gives the local struct variable. The
// code decodes one time, before it reads the field, and no other code sets the variable. No type has its own decoder.
func (s *sources) isDecodedLocal(variable *ssa.Alloc, addr *ssa.FieldAddr) bool {
	field, ok := engine.FieldVar(addr)
	if !ok || !field.Exported() || !s.isGiven(variable) || hasDecoder(field.Type()) || hasDecoder(engine.Deref(variable.Type())) {
		return false
	}
	var decode ssa.Instruction
	return every(*variable.Referrers(), func(ref ssa.Instruction) bool {
		if engine.OnlyLoads(ref) {
			return true
		}
		target, ok := ref.(*ssa.MakeInterface)
		if !ok || len(*target.Referrers()) != 1 || decode != nil {
			return false
		}
		decode = (*target.Referrers())[0]
		return engine.Dominates(decode, addr)
	}) && decode != nil
}

func fieldOfValue(x *ssa.Field) engine.FieldKey {
	named, ok := types.Unalias(x.X.Type()).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return engine.FieldKey{}
	}
	return engine.FieldKey{PkgPath: named.Obj().Pkg().Path(), TypeName: named.Origin().Obj().Name(), FieldName: named.Underlying().(*types.Struct).Field(x.Field).Name()}
}

// field tells if the field with the key can have such a value. load loads it.
func (s *sources) field(key engine.FieldKey, load ssa.Value, want []test) source {
	if key == (engine.FieldKey{}) {
		return give(Unclear)
	}
	if isResponseField(key) {
		return s.ofResponse(key.FieldName, load, want)
	}
	u := s.r.uses()
	if (u.given[key] || u.isDecoded(key) || s.setsOutside(key, load)) && s.hasEachValue(key, load, make(map[ssa.Value]bool)) {
		s.from(load)
		return anyOf(load.Type(), want)
	}
	return s.stored(key, load, want)
}

// setsOutside reports whether code of other packages can assign the field that load reads.
func (s *sources) setsOutside(key engine.FieldKey, load ssa.Value) bool {
	if key.PkgPath != s.r.pass.Pkg.Path() {
		return true
	}
	if x, ok := load.(*ssa.UnOp); ok {
		if addr, ok := x.X.(*ssa.FieldAddr); ok {
			// Other code gets to the field of a struct in a struct only through the outer one.
			for outer, ok := addr.X.(*ssa.FieldAddr); ok; outer, ok = outer.X.(*ssa.FieldAddr) {
				if key, ok := engine.ResolveFieldKey(outer); ok && key.PkgPath == s.r.pass.Pkg.Path() && !s.isOpen(key) {
					return false
				}
			}
		}
	}
	return s.isOpen(key)
}

// isOpen reports whether code of other packages can use the name of the field, which is one of the package.
func (s *sources) isOpen(key engine.FieldKey) bool {
	return s.r.pass.Pkg.Name() != "main" && token.IsExported(key.TypeName) && !slices.ContainsFunc(strings.Split(key.FieldName, "."), func(name string) bool { return !token.IsExported(name) })
}

// variable tells if a package variable can have such a value.
func (s *sources) variable(global *ssa.Global, load ssa.Value, want []test) source {
	if global.Pkg != s.r.prog.SSA.Pkg {
		if global.Pkg.Pkg.Path() == "os" && global.Name() == "Args" {
			s.from(load)
			return anyOf(load.Type(), want)
		}
		return give(Unclear)
	}
	if s.r.uses().given[global] || token.IsExported(global.Name()) && s.r.pass.Pkg.Name() != "main" {
		s.from(load)
		return anyOf(load.Type(), want)
	}
	return s.stored(global, load, want)
}

// stored tells if a store gives the field or the variable at place such a value, or if it has the value from its start.
func (s *sources) stored(place any, load ssa.Value, want []test) source {
	u := s.r.uses()
	stores := u.stores[place]
	found := give(Impossible)
	// A store that gives a different value possibly always runs first.
	early := s.isCopied(place)
	if _, known := s.r.prog.ValuesOf(load); !known {
		early = true // possibly, code gives the variable a value through a pointer
	}
	zero := zeroValue(load.Type())
	for _, store := range stores {
		early = early || !dependsOnLoad(store, load) && u.isEarly(place, store.Parent())
		if needsBefore(store, place, want) || s.isTooLate(place, store, load) || changesCopy(store) {
			continue
		}
		runs := s.passable(store)
		if runs.can == Impossible {
			continue
		}
		value := s.given(held{store.Val, store, s.startOf(store.Parent())}, want).and(runs)
		if value.can == Possible {
			value = s.under(value, s.r.around(store))
		}
		if value.can == Possible {
			value.needs = append(slices.Clone(value.needs), Source{store, true})
			value = s.seen(store, value)
		}
		found = found.or(value)
	}
	if found.can == Possible {
		return found
	}
	if zero == nil {
		found = found.or(give(Unclear))
	} else if atStart := fits(zero.Value, want); atStart == Possible && early {
		found = found.or(give(Unclear))
	} else if key, ok := place.(engine.FieldKey); ok && atStart == Possible {
		found = found.or(s.made(key))
	} else {
		found = found.or(give(atStart))
	}
	if load, ok := load.(*ssa.UnOp); found.can == Impossible && !(ok && s.r.prog.KnowsValues(load)) {
		return give(Unclear)
	}
	return found
}

// changesCopy reports whether the store changes only a local copy of a struct that no other code gets, as in a method with a value receiver.
func changesCopy(store *ssa.Store) bool {
	root := store.Addr
	for field, ok := root.(*ssa.FieldAddr); ok; field, ok = root.(*ssa.FieldAddr) {
		root = field.X
	}
	local, ok := root.(*ssa.Alloc)
	return ok && root != store.Addr && !local.Heap && !slices.ContainsFunc(*local.Referrers(), func(ref ssa.Instruction) bool {
		load, ok := ref.(*ssa.UnOp)
		return ok && load.Op == token.MUL
	})
}

// made tells if a run makes an object whose field with the key has the zero value. The function that makes it can need a condition, also one
// about this field.
func (s *sources) made(key engine.FieldKey) source {
	allocs, known := s.r.uses().allocsOf(key)
	if !known {
		return give(Possible)
	}
	found := give(Unclear)
	for _, object := range allocs {
		if !setsNext(object, key) {
			found = found.or(s.passable(object))
		}
		if found.can == Possible {
			break
		}
	}
	return found
}

// setsNext reports whether the block that makes the object also sets its field with the key, as a composite literal does.
func setsNext(object *ssa.Alloc, key engine.FieldKey) bool {
	return slices.ContainsFunc(*object.Referrers(), func(ref ssa.Instruction) bool {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok || addr.Block() != object.Block() {
			return false
		}
		if of, ok := engine.ResolveFieldKey(addr); !ok || of != key {
			return false
		}
		return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && store.Addr == ssa.Value(addr) && store.Block() == object.Block()
		})
	})
}

// seen returns the value that the instruction gives a variable, or Unclear if the program always replaces it soon.
func (s *sources) seen(at ssa.Instruction, value source) source {
	if c, ok := changeOf(at); ok && s.r.isReplaced(c) {
		return give(Unclear)
	}
	return value
}

// dependsOnLoad reports whether a condition around the store examines the value of load. The first run of load is then before the store.
func dependsOnLoad(store *ssa.Store, load ssa.Value) bool {
	depends := false
	engine.Conditions(store, func(branch *ssa.If, holds bool) {
		v, _, ok := testOf(branch.Cond, holds)
		depends = depends || ok && v == load
	})
	return depends
}

// isTooLate reports whether each run of the program loads the value at place before the change, or loads it from a different object.
func (s *sources) isTooLate(place any, change ssa.Instruction, load ssa.Value) bool {
	at, ok := load.(ssa.Instruction)
	return ok && s.r.runsOnlyAfter(place, change, at)
}

// needsBefore reports whether each run that gets to the store needs a value at place for which the tests are true. Such a store never gives
// the first of these values.
func needsBefore(store *ssa.Store, place any, want []test) bool {
	needs := false
	engine.Conditions(store, func(branch *ssa.If, holds bool) {
		v, known, ok := testOf(branch.Cond, holds)
		needs = needs || ok && loadedPlace(v) == place && testsText(known) == testsText(want)
	})
	return needs
}

// isCopied reports whether the package copies complete objects to the one of the field at place, so that no store shows the values.
func (s *sources) isCopied(place any) bool {
	key, ok := place.(engine.FieldKey)
	if !ok {
		return false
	}
	name, ok := s.r.pass.Pkg.Scope().Lookup(key.TypeName).(*types.TypeName)
	return !ok || s.r.prog.IsCopied(name.Type())
}

// zeroValue returns the zero value of a type that has a constant for it, or nil.
func zeroValue(t types.Type) *ssa.Const {
	switch t.Underlying().(type) {
	case *types.Basic, *types.Pointer, *types.Slice, *types.Map, *types.Chan, *types.Signature, *types.Interface:
		return ssa.NewConst(zeroConstant(t), t)
	}
	return nil
}

func zeroConstant(t types.Type) constant.Value {
	basic, ok := t.Underlying().(*types.Basic)
	switch {
	case !ok:
		return nil
	case basic.Info()&types.IsBoolean != 0:
		return constant.MakeBool(false)
	case basic.Info()&types.IsString != 0:
		return constant.MakeString("")
	case basic.Info()&types.IsNumeric != 0:
		return constant.MakeInt64(0)
	}
	return nil
}

func (s *sources) extract(x *ssa.Extract, want []test) source {
	if s.isMissing(x) {
		zero := zeroValue(x.Type())
		if zero == nil {
			return give(Unclear)
		}
		return give(fits(zero.Value, want))
	}
	if x.Index == 1 && isOptional(x.Tuple) && fits(constant.MakeBool(false), want) == Possible {
		for _, other := range s.siblings(x.Tuple, 1) {
			if zero := zeroValue(x.Tuple.Type().(*types.Tuple).At(0).Type()); zero == nil || fits(zero.Value, other.want) != Possible {
				return give(Unclear) // there is possibly a value
			}
		}
	}
	switch tuple := x.Tuple.(type) {
	case *ssa.Call:
		return s.result(tuple, x.Index, want)
	case *ssa.Lookup:
		if s.outside(tuple.X) {
			return anyOf(x.Type(), want)
		}
		if x.Index == 1 {
			return s.entry(tuple, want)
		}
	case *ssa.TypeAssert:
		if s.outside(tuple.X) {
			return anyOf(x.Type(), want)
		}
		if _, isInterface := tuple.AssertedType.Underlying().(*types.Interface); x.Index == 1 && !isInterface && len(want) == 1 {
			op := token.EQL
			if fits(constant.MakeBool(false), want) == Possible {
				op = token.NEQ
			}
			return s.value(tuple.X, []test{{op: op, typ: tuple.AssertedType}})
		}
	}
	return give(Unclear)
}

// entry tells if a map in a field or a variable can have an entry for the key of lookup, or none.
func (s *sources) entry(lookup *ssa.Lookup, want []test) source {
	if s.exact {
		load, ok := lookup.X.(*ssa.UnOp)
		if !ok || !isExact(load.X) {
			return give(Unclear)
		}
		if _, kind := s.valuesAt(load); kind != otherObject && len(s.r.uses().puts[placeAt(load.X)]) > 0 {
			return give(Unclear) // the run possibly adds the entry
		}
	}
	if fits(constant.MakeBool(false), want) == Possible {
		if s.outside(lookup.Index) && !isUsedBefore(lookup) {
			return give(Possible) // the key can be a new one
		}
		return give(Unclear)
	}
	place := loadedPlace(lookup.X)
	found := give(Unclear)
	for _, put := range s.r.uses().puts[place] {
		if place != nil && (in(s, nil, func() bool { return s.outside(put.Key) }) || s.outside(lookup.Index) || sameConstant(put.Key, lookup.Index)) {
			value := s.passable(put)
			value.needs = append(slices.Clone(value.needs), Source{put, true})
			found = found.or(value)
		}
	}
	return found
}

func sameConstant(a, b ssa.Value) bool {
	x, okX := a.(*ssa.Const)
	y, okY := b.(*ssa.Const)
	return okX && okY && x.Value != nil && y.Value != nil && x.Value.Kind() == y.Value.Kind() && constant.Compare(x.Value, token.EQL, y.Value)
}

// result tells if the call can give such a value as the result with the index.
func (s *sources) result(call *ssa.Call, index int, want []test) source {
	if builtin, ok := call.Call.Value.(*ssa.Builtin); ok {
		if builtin.Name() == "len" {
			return s.length(call.Call.Args[0], want)
		}
		return give(Unclear)
	}
	callee := call.Call.StaticCallee()
	if own := s.calleesOf(call); len(own) > 0 {
		found := give(Impossible)
		for _, callee := range own {
			found = found.or(s.returned(call, callee, index, want))
		}
		return found
	}
	if atomicLoad(call) != nil {
		return s.atomic(call, want)
	}
	if index := textIndexes[nameOf(callee)]; index != nil {
		return s.textIndex(call, index, want)
	}
	if neverGivesNil(call) {
		return give(notNil(want))
	}
	if engine.SSAFuncIs(callee, "(time.Time).After", "(time.Time).Before", "(time.Time).Equal") {
		if s.areFree(call.Call.Args[0], call.Call.Args[1]) {
			return anyOf(call.Type(), want)
		}
		return give(Unclear)
	}
	t := typeOfResult(call, index)
	if !isError(t) && inputs.HasSSAFunc(callee) && slices.ContainsFunc(want, func(t test) bool { return t.value == nil }) {
		return give(Unclear) // flag.Int never gives nil, and os.ReadFile does this only with an error
	}
	reach, ok := s.reachOfCall(call, index)
	if !ok {
		return give(Unclear)
	}
	return anyIn(reach, t, want)
}

// parsesNumber reports whether the call gives a number from a text. Each number is then possible without an error.
func parsesNumber(call *ssa.Call) bool {
	return engine.SSAFuncIs(call.Call.StaticCallee(), "strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint")
}

// sizeOf returns the numbers that a function such as strconv.ParseInt can give. Its last argument is their size in bits. numbers is nil
// for each number of the type.
func sizeOf(call *ssa.Call) (numbers *interval, ok bool) {
	args := call.Call.Args
	if len(args) < 3 {
		return nil, true
	}
	size, ok := args[2].(*ssa.Const)
	if !ok {
		return nil, false
	}
	if bits := size.Int64(); bits > 0 && bits < 64 {
		numbers = new(integerType{int(bits), engine.SSAFuncIs(call.Call.StaticCallee(), "strconv.ParseUint")}.limits())
	}
	return numbers, true
}

// siblings returns what the way knows about the other results of the call.
func (s *sources) siblings(call ssa.Value, index int) []sibling {
	var others []sibling
	for _, other := range s.earlier {
		if other.index != index && sameExpression(other.call, call) {
			others = append(others, other)
		}
	}
	return others
}

// atomic tells if a function of sync/atomic, or the value at the start, gives the place such a value.
func (s *sources) atomic(call *ssa.Call, want []test) source {
	place := atomicLoad(call)
	u := s.r.uses()
	found, early := give(Impossible), false
	for _, change := range u.atomics[place] {
		runs := s.passable(change)
		if runs.can == Impossible || s.isTooLate(place, change, call) {
			continue
		}
		value := give(Unclear)
		name, args := engine.CalleeOf(&change.Call).Name(), change.Call.Args
		argument := func(i int) source { return s.given(held{args[i], change, nil}, want) }
		switch {
		case (strings.HasPrefix(name, "Store") || strings.HasPrefix(name, "Swap")) && len(args) == 2:
			value = argument(1)
		case strings.HasPrefix(name, "CompareAndSwap") && len(args) == 3:
			value = argument(2)
		case strings.HasPrefix(name, "Add") && len(args) == 2:
			value = argument(1) // the first change of a counter that starts with zero
		}
		if value = value.and(runs); value.can == Possible {
			value = s.under(value, s.r.around(change))
		}
		if value.can == Possible {
			value.needs = append(slices.Clone(value.needs), Source{change, true})
			value = s.seen(change, value)
		}
		found = found.or(value)
		early = early || u.isEarly(place, change.Parent())
	}
	if found.can != Possible && fits(zeroConstant(call.Type()), want) == Possible && !early && !isUsedBefore(call) {
		return give(Possible)
	}
	return found.or(give(Unclear)) // code can also change the variable without sync/atomic
}

// calleesOf returns the functions of the package that the call runs, if there is no other one.
func (s *sources) calleesOf(call *ssa.Call) []*ssa.Function {
	var callees []*ssa.Function
	seen := make(map[ssa.Value]bool)
	var add func(v ssa.Value) bool
	add = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Function:
			callees = append(callees, x)
			return len(x.Blocks) > 0 && x.Package() == s.r.prog.SSA.Pkg && !engine.CallsC(x)
		case *ssa.MakeClosure:
			return add(x.Fn)
		case *ssa.ChangeType:
			return add(x.X)
		case *ssa.UnOp, *ssa.Parameter:
			if param, ok := x.(*ssa.Parameter); ok {
				if arg, calls, ok := s.argument(param); ok {
					return arg != nil && in(s, calls, func() bool { return add(arg) })
				}
			}
			values, known := s.r.prog.ValuesOf(x)
			return known && len(values) > 0 && every(values, add)
		}
		return false
	}
	if !call.Call.IsInvoke() {
		if !add(call.Call.Value) {
			return nil
		}
		return callees
	}
	if !s.r.prog.KnowsCallees(call) {
		return nil
	}
	for _, callee := range s.r.prog.Callees(call) {
		if !add(callee) {
			return nil
		}
	}
	return callees
}

func typeOfResult(call *ssa.Call, index int) types.Type {
	if tuple, ok := call.Type().(*types.Tuple); ok {
		return tuple.At(index).Type()
	}
	return call.Type()
}

// length tells if v can have such a length.
func (s *sources) length(v ssa.Value, want []test) source {
	if k, ok := v.(*ssa.Const); ok && k.IsNil() {
		return give(fits(constant.MakeInt64(0), want))
	}
	if p, ok := v.(*ssa.Parameter); ok && s.exact {
		if arg, up, ok := s.argument(p); ok && arg != nil {
			return s.lengthAt(held{arg, s.calls.call, up}, want)
		}
	}
	if !s.r.hasLength(want) {
		return give(Impossible)
	}
	if x, ok := v.(*ssa.Extract); ok && s.isMissing(x) {
		return give(fits(constant.MakeInt64(0), want))
	}
	notEmpty := append(slices.Clone(want), test{op: token.GTR, value: constant.MakeInt64(0)})
	if splits(v) {
		if want = notEmpty; !s.r.hasLength(want) {
			return give(Impossible)
		}
		if s.outside(v.(*ssa.Call).Call.Args[0]) {
			return give(Possible)
		}
		return give(Unclear)
	}
	if result, ok := v.(*ssa.Extract); ok && fits(constant.MakeInt64(0), want) == Possible {
		if call, ok := result.Tuple.(*ssa.Call); ok && len(s.siblings(call, result.Index)) > 0 && !hasNumber(numbers{{1, 1}}, want) {
			return give(Unclear) // the other results tell if there is a value
		}
	}
	if call, ok := v.(*ssa.Call); ok && isAlwaysEmpty(call, nil) {
		return give(fits(constant.MakeInt64(0), want))
	}
	if size, ok := lengthOf(v); ok {
		return give(fits(constant.MakeInt64(size), want)) // []string{"a", "b"}
	}
	if list, ok := v.(*ssa.MakeSlice); ok {
		if size, ok := engine.ConstantLen(list.Len); ok {
			return give(fits(constant.MakeInt64(size), want))
		}
	}
	before := len(s.needs)
	if s.withText(textOfLength(v, want), func() bool { return s.aboutLength(func() bool { return s.outside(v) }) }) {
		if fits(constant.MakeInt64(0), want) != Possible || !slices.ContainsFunc(s.needs[before:], isProgramName) {
			return give(Possible)
		}
		// The arguments of the program always have its name, but the code can remove it.
		if s.r.hasLength(notEmpty) {
			return give(Possible)
		}
		if part, ok := v.(*ssa.Slice); ok && part.Low != nil && isArguments(part.X) {
			return give(Possible)
		}
		if isArguments(v) {
			return give(Impossible)
		}
		return give(Unclear)
	}
	switch v.Type().Underlying().(type) {
	case *types.Slice, *types.Map:
	default:
		return give(Unclear)
	}
	if place := loadedPlace(v); place != nil && fits(constant.MakeInt64(1), want) == Possible {
		if fits(constant.MakeInt64(0), want) != Possible && s.r.IsNeverSet(v) {
			return give(Impossible)
		}
		found := give(Unclear)
		for _, put := range s.r.uses().puts[place] {
			value := s.passable(put)
			value.needs = append(slices.Clone(value.needs), Source{put, true})
			found = found.or(value)
		}
		for _, store := range s.r.uses().stores[place] {
			if list, ok := store.Val.(*ssa.Slice); ok && s.length(list, want).can != Possible {
				continue
			}
			if hasElement(store.Val) {
				value := s.passable(store)
				value.needs = append(slices.Clone(value.needs), Source{store, true})
				found = found.or(value)
			}
		}
		return found
	}
	if x, ok := v.(*ssa.Parameter); ok {
		return s.lengthOfParameter(x, want)
	}
	if call, index := resultOf(v); call != nil {
		if callees := s.calleesOf(call); len(callees) > 0 {
			found := give(Impossible)
			for _, callee := range callees {
				found = found.or(s.anyReturn(call, callee, index, nil, func(h held) source { return s.lengthAt(h, want) }))
			}
			return found
		}
	}
	if fits(constant.MakeInt64(1), want) == Possible {
		if found := s.filled(v, make(map[ssa.Value]bool)); found.can == Possible || found.can == Impossible && fits(constant.MakeInt64(0), want) != Possible {
			return found
		}
	}
	if load, ok := v.(*ssa.UnOp); ok && fits(constant.MakeInt64(0), want) == Possible {
		if found := s.load(load, []test{{op: token.EQL}}); found.can == Possible {
			return found // the length of nil
		}
	}
	return give(Unclear)
}

// lengthAt is length for a list that the run uses at an instruction.
func (s *sources) lengthAt(h held, want []test) source {
	return in(s, h.calls, func() source {
		found := s.length(h.v, want)
		if _, ok := s.narrow(h.v, h.at, nil); s.exact && found.can == Possible && !ok {
			return give(Unclear)
		}
		return found
	})
}

// aboutLength runs f with a question about the length of a list.
func (s *sources) aboutLength(f func() bool) bool {
	before := s.ofLength
	s.ofLength = true
	defer func() { s.ofLength = before }()
	return f()
}

func isArray(t types.Type) bool {
	_, ok := t.Underlying().(*types.Array)
	return ok
}

// lengthOfParameter is length for a parameter, if the search does not know which call is on the way.
func (s *sources) lengthOfParameter(x *ssa.Parameter, want []test) source {
	calls, known := s.callsOf(x.Parent())
	if !known {
		return give(Unclear)
	}
	return s.remember(asked{v: x, want: "length " + testsText(want), in: s.calls, now: s.now}, func() source {
		return s.eachCall(x, calls, func(h held) source { return s.lengthAt(h, want) })
	})
}

// IsNeverSet reports whether v is the value of a field or a variable that is always nil, because no code sets it. It looks for no way,
// thus the search for failures can ask it.
func (r *Results) IsNeverSet(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	place := loadedPlace(v)
	if !ok || place == nil {
		return false
	}
	u := r.uses()
	if len(u.stores[place]) > 0 || u.given[place] || !r.prog.KnowsValues(load) {
		return false
	}
	key, isField := place.(engine.FieldKey)
	return !isField || !u.isDecoded(key) && !r.newSources().setsOutside(key, load)
}

// splits reports whether v is a list from strings.Split, which always has an element if the separator is not empty.
func splits(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok || !engine.SSAFuncIs(call.Call.StaticCallee(), "strings.Split", "strings.SplitAfter") {
		return false
	}
	separator, ok := constantString(call.Call.Args[1])
	return ok && separator != ""
}

// isProgramName reports whether the source is a use of os.Args.
func isProgramName(source Source) bool {
	load, ok := source.At.(*ssa.UnOp)
	return ok && isArguments(load)
}

// isArguments reports whether v is os.Args.
func isArguments(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return false
	}
	variable, ok := load.X.(*ssa.Global)
	return ok && variable.Name() == "Args" && variable.Pkg.Pkg.Path() == "os"
}

// isLength reports whether v is the length of a value, which is never negative.
func isLength(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	return ok && builtin.Name() == "len"
}

// hasLength reports whether a length can fulfill all the tests.
func (r *Results) hasLength(want []test) bool {
	return interval{constant.MakeInt64(0), r.endOfLengths()}.has(want)
}

// endOfLengths returns a number that is larger than each length. On a platform with 64 bits, the memory has no place for a list with 1<<48 elements, so
// len(list)+1 is never negative. Only elements without a size permit such a list.
func (r *Results) endOfLengths() constant.Value {
	if size := r.integerOf(types.Typ[types.Int]); size.bits < 64 {
		return size.limits().end
	}
	return powerOfTwo(48)
}

// hasNumberFor reports whether a number of the integer type t can fulfill all the tests. A test that is not about a number has no such number.
func hasNumberFor(t types.Type, want []test) bool {
	return every(want, func(t test) bool { return t.typ == nil && t.value != nil && t.value.Kind() == constant.Int }) &&
		limitsOf[types.Default(t).Underlying().(*types.Basic).Kind()].has(want)
}

// hasElement reports whether the code makes the list or the map v with an element, or adds one.
func hasElement(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Call:
		return isAppend(x)
	case *ssa.MakeMap:
		return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
			put, ok := ref.(*ssa.MapUpdate)
			return ok && put.Map == v && put.Block() == x.Block()
		})
	case *ssa.Slice:
		array, ok := engine.Deref(x.X.Type()).Underlying().(*types.Array)
		return ok && array.Len() > 0 && x.Low == nil && x.High == nil
	}
	return false
}

// filled tells if the local slice v can get an element from append. active has the values that lead to v: a cycle adds no other element.
func (s *sources) filled(v ssa.Value, active map[ssa.Value]bool) source {
	if active[v] {
		return give(Impossible)
	}
	if s.values++; s.values > maxValues {
		s.cycle = true
		return give(Unclear)
	}
	active[v] = true
	defer delete(active, v)
	from := func(list ssa.Value) source {
		if isEmptyList(list) {
			return give(Impossible)
		}
		if _, isPhi := list.(*ssa.Phi); isPhi || isAppend(list) {
			return s.filled(list, active)
		}
		return s.length(list, []test{{op: token.GTR, value: constant.MakeInt64(0)}})
	}
	switch x := v.(type) {
	case *ssa.Phi:
		found := give(Impossible)
		for i, edge := range x.Edges {
			value := from(edge)
			if value.can != Impossible {
				pred := x.Block().Preds[i]
				value = value.and(s.passable(pred.Instrs[len(pred.Instrs)-1]))
			}
			found = found.or(value)
		}
		return found
	case *ssa.Call:
		if isAppend(x) && len(x.Call.Args) == 2 {
			if list, ok := x.Call.Args[1].(*ssa.Slice); ok && len(variadicOf(list)) > 0 {
				return s.passable(x)
			}
			return from(x.Call.Args[0]).or(from(x.Call.Args[1]))
		}
	}
	return give(Unclear)
}

func isAppend(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	return ok && builtin.Name() == "append"
}

// returned tells if a function of the package can return such a value to the call.
func (s *sources) returned(call *ssa.Call, callee *ssa.Function, index int, want []test) source {
	return s.anyReturn(call, callee, index, want, func(h held) source { return s.valueOfHeld(h, want) })
}

// anyReturn tells if a run of callee can return a result to the call for which can gives Possible. want has the tests of the result, or is nil
// if can asks for something else.
func (s *sources) anyReturn(call *ssa.Call, callee *ssa.Function, index int, want []test, can func(held) source) source {
	calls, ok := s.enter(call, callee)
	if !ok {
		return give(Unclear)
	}
	others := s.siblings(call, index)
	defer func(calls *stack, earlier []sibling) { s.calls, s.earlier = calls, earlier }(s.calls, s.earlier)
	s.calls, s.earlier = calls, nil
	succeeds := slices.ContainsFunc(others, func(other sibling) bool {
		return isError(typeOfResult(call, other.index)) && fits(nil, other.want) == Possible
	})
	found := give(Impossible)
	for _, b := range callee.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == callee.Recover || index >= len(ret.Results) {
			continue
		}
		if s.earlier = nil; succeeds {
			s.earlier = s.passedOn(ret, others, index)
		}
		value := can(held{engine.ReturnedValue(ret, index), ret, calls})
		if value.can != Impossible {
			if !s.fitsOthers(ret, others, index, want) {
				value.can = min(value.can, Unclear)
			}
			for _, other := range others {
				if v := engine.ReturnedValue(ret, other.index); isError(v.Type()) && !engine.IsNilConst(v) {
					value = s.under(value, []premise{{v: v, want: other.want}})
				}
			}
			if value = value.and(s.passable(ret)); value.can == Possible {
				value = s.under(value, s.r.around(ret))
			}
			if succeeds {
				value.premises = slices.Clone(value.premises)
				for i := range value.premises {
					value.premises[i].with = call
				}
			}
		}
		found = found.or(value)
	}
	if found.can == Impossible && callee.Recover != nil {
		return give(Unclear)
	}
	return found
}

// isOptional reports whether tuple is the result of a type assertion, of a map lookup, or of a receive, with the bool that tells if there is a value.
func isOptional(tuple ssa.Value) bool {
	switch tuple.(type) {
	case *ssa.TypeAssert, *ssa.Lookup, *ssa.UnOp:
		return true
	}
	return false
}

// isMissing reports whether the way knows that there is no value for x, so that x is the zero value of its type: s, ok := v.(string), and ok is
// false.
func (s *sources) isMissing(x *ssa.Extract) bool {
	return x.Index == 0 && isOptional(x.Tuple) && slices.ContainsFunc(s.siblings(x.Tuple, 0), func(other sibling) bool {
		return fits(constant.MakeBool(true), other.want) != Possible
	})
}

// passedOn returns what others tells about the call of the package whose results ret returns, as in return open(name).
func (s *sources) passedOn(ret *ssa.Return, others []sibling, index int) []sibling {
	call, _ := resultOf(engine.ReturnedValue(ret, index))
	if call == nil || len(s.calleesOf(call)) == 0 {
		return nil
	}
	var passed []sibling
	for _, other := range others {
		if from, i := resultOf(engine.ReturnedValue(ret, other.index)); from == call {
			passed = append(passed, sibling{call, i, other.want})
		}
	}
	return passed
}

// fitsOthers reports whether the other results of ret can be those that others has, if the result with the index has the value want. It is
// false if a deferred call can change one of the results.
func (s *sources) fitsOthers(ret *ssa.Return, others []sibling, index int, want []test) bool {
	if engine.ChangesReturned(ret, index) {
		return false
	}
	return every(others, func(other sibling) bool {
		if engine.ChangesReturned(ret, other.index) {
			return false
		}
		v := engine.ReturnedValue(ret, other.index)
		if isError(v.Type()) {
			return engine.IsNilConst(v) && fits(nil, other.want) == Possible || len(s.passedOn(ret, []sibling{other}, index)) > 0 ||
				s.isWithSuccess(premise{v: engine.ReturnedValue(ret, index), want: want}, premise{v: v, want: other.want})
		}
		return s.value(v, other.want).can == Possible
	})
}

// outside reports whether something outside of the package selects v. Then v can be each value of its type, but an integer possibly only some
// of them; see reachOf.
func (s *sources) outside(v ssa.Value) bool {
	_, ok := s.reachOf(v)
	return ok
}

// reachOf is outside, and tells which numbers v surely can be. reach is nil for each value of the type of v:
//
//	int(b)  // 0 to 255 for a byte b
//	len(s)  // not a negative number
func (s *sources) reachOf(v ssa.Value) (reach *interval, ok bool) {
	return s.reached(func() bool { return s.wide(v, make(map[ssa.Value]bool)) })
}

// reachOfCall is reachOf for a result of a call of a function of another package.
func (s *sources) reachOfCall(call *ssa.Call, index int) (reach *interval, ok bool) {
	return s.reached(func() bool { return s.outsideCall(call, index, make(map[ssa.Value]bool)) && s.from(call) })
}

// reached returns the result of isWide, and the limits that it found.
func (s *sources) reached(isWide func() bool) (reach *interval, ok bool) {
	needs, before := s.needs, s.reach
	s.reach = nil
	if ok = isWide(); !ok {
		s.needs = needs
	}
	reach, s.reach = s.reach, before
	return reach, ok
}

// from notes that at gets data from outside.
func (s *sources) from(at ssa.Value) bool {
	s.needs = append(slices.Clone(s.needs), Source{At: at.(ssa.Node)})
	return true
}

func (s *sources) wide(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] || len(seen) > maxDepth || isRequest(v.Type()) || isError(v.Type()) || isUsedBefore(v) {
		return false
	}
	seen[v] = true
	is := func(v ssa.Value) bool { return s.wide(v, seen) }
	if s.text == nil && isCharacter(v) {
		defer func() { s.text = nil }()
		s.text = eachText
	}
	switch x := v.(type) {
	case *ssa.Parameter:
		if arg, up, ok := s.argument(x); ok {
			return arg != nil && s.isWideAt(held{arg, s.calls.call, up}, seen)
		}
		calls, known := s.callsOf(x.Parent())
		if !known && !(s.getsOutside(x) && s.from(x)) && len(calls) == 0 {
			return false
		}
		return s.wideArgument(x, calls, !known && s.getsOutside(x), seen)
	case *ssa.FreeVar:
		bound, ok := engine.CapturedValue(x)
		return ok && in(s, s.outer(x.Parent()), func() bool { return is(bound) })
	case *ssa.ChangeType:
		return is(x.X)
	case *ssa.ChangeInterface:
		return is(x.X)
	case *ssa.Convert:
		// float64(n) is never 0.5, and string(r) is never "ab".
		if !isInteger(x.Type()) || !isInteger(x.X.Type()) {
			return !isInteger(x.X.Type()) && is(x.X)
		}
		reach, ok := s.reached(func() bool { return is(x.X) })
		if !ok {
			return false
		}
		from, to := s.r.integerOf(x.X.Type().Underlying().(*types.Basic)), s.r.integerOf(x.Type().Underlying().(*types.Basic))
		if reach != nil || from.bits < to.bits {
			s.reach = new(from.limits().and(reach).converted(to)).and(s.reach)
		}
		return true
	case *ssa.Slice:
		if s.ofLength && x.High == nil && isArray(engine.Deref(x.X.Type())) {
			return false // the elements can have any value, but not the length
		}
		if s.ofLength && x.High != nil && !isCharacters(x.X.Type()) { // partOf knows the length of a text
			reach, ok := s.reached(func() bool { return is(x.High) })
			return ok && reach == nil && x.Low == nil && is(x.X)
		}
		return s.partOf(x, is)
	case *ssa.TypeAssert:
		return is(x.X)
	case *ssa.Lookup:
		return is(x.X)
	case *ssa.Field:
		return !isResponseField(fieldOfValue(x)) && is(x.X) || s.wideField(fieldOfValue(x), x, seen)
	case *ssa.Extract:
		if s.isMissing(x) {
			return false
		}
		switch tuple := x.Tuple.(type) {
		case *ssa.Call:
			if own := s.calleesOf(tuple); len(own) > 0 {
				return s.wideResult(tuple, own, x.Index, seen)
			}
			return s.outsideCall(tuple, x.Index, seen) && s.from(tuple)
		}
	case *ssa.Call:
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok {
			list := x.Call.Args[0]
			if builtin.Name() != "len" || !s.aboutLength(func() bool { return is(list) }) {
				return false
			}
			least := int64(0)
			if splits(list) || isArguments(list) {
				least = 1 // see length
			}
			s.reach = interval{constant.MakeInt64(least), s.r.endOfLengths()}.and(s.reach)
			return true
		}
		if own := s.calleesOf(x); len(own) > 0 {
			return s.wideResult(x, own, 0, seen)
		}
		return s.outsideCall(x, 0, seen) && s.from(x)
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			return is(x.X)
		}
		if x.Op != token.MUL {
			return false
		}
		if s.exact && isExact(x.X) {
			switch values, kind := s.valuesAt(x); kind {
			case unclearObject:
				return false
			case ownObject:
				return every(values, func(h held) bool { return s.isWideAt(h, seen) })
			}
		}
		switch addr := x.X.(type) {
		case *ssa.FieldAddr:
			if key, ok := engine.ResolveFieldKey(addr); isRequest(addr.X.Type()) || ok && isResponseField(key) && key.FieldName != "Body" {
				return false
			}
			if local, ok := addr.X.(*ssa.Alloc); ok {
				values, _ := valuesOf(local)
				return len(values) > 0 && every(values, is) || s.isDecodedLocal(local, addr) && s.from(addr)
			}
			key, ok := engine.ResolveFieldKey(addr)
			return ok && s.wideField(key, x, seen)
		case *ssa.Global:
			if addr.Pkg != s.r.prog.SSA.Pkg {
				return addr.Pkg.Pkg.Path() == "os" && addr.Name() == "Args" && s.from(x)
			}
			return (s.r.uses().given[addr] || token.IsExported(addr.Name()) && s.r.pass.Pkg.Name() != "main") && s.from(x) || s.wideStore(addr, seen)
		case *ssa.Alloc, *ssa.FreeVar:
			variable, ok := engine.Variable(addr)
			if !ok {
				return false
			}
			values, known := valuesOf(variable)
			return s.isGiven(variable) && s.from(x) || known && len(values) > 0 && every(values, is)
		case *ssa.IndexAddr:
			return is(addr.X)
		}
		return is(x.X)
	}
	return false
}

// isWideAt is wide for a value that the run uses at an instruction. In an exact search, no condition around the instruction may tell something
// about it.
func (s *sources) isWideAt(h held, seen map[ssa.Value]bool) bool {
	return in(s, h.calls, func() bool {
		if !s.exact {
			return s.wide(h.v, seen)
		}
		all, ok := s.narrowNow(h, nil)
		return ok && len(all) == 0 && s.wide(h.v, seen)
	})
}

// wideArgument reports whether each of the calls gives the parameter x a value from outside. isOpen tells that other code also calls the
// function, with each number.
//
// The run has only one call. Its numbers are sufficient if x is the only integer that the function gets. Else a different condition possibly
// needs a different call, and only the numbers of all calls are sure.
func (s *sources) wideArgument(x *ssa.Parameter, calls []ssa.CallInstruction, isOpen bool, seen map[ssa.Value]bool) bool {
	params := x.Parent().Params
	var common *interval
	reaches := make([]*interval, len(calls))
	for i, call := range calls {
		args := call.Common().Args
		if len(args) != len(params) {
			return false
		}
		reach, ok := s.reached(func() bool {
			return s.isWideAt(held{args[slices.Index(params, x)], call, s.startOf(call.Parent())}, seen)
		})
		if !ok {
			return false
		}
		if reaches[i] = reach; reach != nil {
			common = reach.and(common)
		}
	}
	if isOpen || common == nil {
		return true
	}
	if !slices.ContainsFunc(params, func(p *ssa.Parameter) bool { return p != x && isInteger(p.Type()) }) {
		for i, call := range calls {
			if common.isLess(reaches[i]) && s.passable(call).can == Possible {
				common = reaches[i]
			}
			if common == nil {
				return true
			}
		}
	}
	s.reach = common.and(s.reach)
	return true
}

// widest reports whether isWide is true for one of the alternatives, and keeps the numbers of the one that has the most. Each alternative is
// possible in a run of its own, or at a different time. The numbers of two alternatives can have a gap between them, so it does not join them.
func widest[T any](s *sources, alternatives []T, isWide func(T) bool) bool {
	var best *interval
	found, before, needs := false, s.needs, s.needs
	for _, x := range alternatives {
		s.needs = before
		reach, ok := s.reached(func() bool { return isWide(x) })
		if !ok || found && !best.isLess(reach) {
			continue
		}
		found, best, needs = true, reach, s.needs
		if best == nil {
			break
		}
	}
	if s.needs = needs; best != nil {
		s.reach = best.and(s.reach)
	}
	return found
}

// wideResult reports whether one of the callees can return a value from outside as the result with the index.
func (s *sources) wideResult(call *ssa.Call, callees []*ssa.Function, index int, seen map[ssa.Value]bool) bool {
	return widest(s, callees, func(callee *ssa.Function) bool {
		calls, ok := s.enter(call, callee)
		return ok && in(s, calls, func() bool {
			return widest(s, callee.Blocks, func(b *ssa.BasicBlock) bool {
				ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
				return ok && b != callee.Recover && index < len(ret.Results) && (!s.exact && s.wide(engine.ReturnedValue(ret, index), seen) || s.exact && s.isWideAt(held{engine.ReturnedValue(ret, index), ret, calls}, seen)) &&
					s.fitsOthers(ret, s.siblings(call, index), index, nil) && s.passable(ret).can == Possible
			})
		})
	})
}

func (s *sources) wideField(key engine.FieldKey, load ssa.Value, seen map[ssa.Value]bool) bool {
	if key == (engine.FieldKey{}) || isResponseField(key) && key.FieldName != "Body" {
		return false
	}
	u := s.r.uses()
	isSet := u.given[key] || u.isDecoded(key) || s.setsOutside(key, load)
	return isSet && s.hasEachValue(key, load, seen) && s.from(load) || s.wideStore(key, seen)
}

// hasEachValue reports whether a field that code of other packages sets can have each value. The other package selects the value of a field of
// its own types, thus the value is limited if the package also makes the object:
//
//	t := time.NewTimer(time.Second) // t.C is never nil
//
// The value has no limit if the object itself comes from outside.
func (s *sources) hasEachValue(key engine.FieldKey, load ssa.Value, seen map[ssa.Value]bool) bool {
	if u := s.r.uses(); key.PkgPath == s.r.pass.Pkg.Path() || u.given[key] || u.isDecoded(key) {
		return true
	}
	if x, ok := load.(*ssa.Field); ok {
		return s.wide(x.X, seen)
	}
	object := load.(*ssa.UnOp).X
	for {
		switch addr := object.(type) {
		case *ssa.FieldAddr:
			object = addr.X
			continue
		case *ssa.IndexAddr: // an element of a list
			object = addr.X
			continue
		}
		return s.wide(object, seen)
	}
}

// wideStore reports whether a store gives the place a value from outside.
func (s *sources) wideStore(place any, seen map[ssa.Value]bool) bool {
	return widest(s, s.r.uses().stores[place], func(store *ssa.Store) bool {
		if !in(s, s.startOf(store.Parent()), func() bool { return s.wide(store.Val, seen) }) || s.passable(store).can != Possible {
			return false
		}
		s.needs = append(slices.Clone(s.needs), Source{store, true})
		return true
	})
}

// inputs has the functions of the standard library that give data from outside of the program, and whose result can have each value of its type.
// A function with a limited result is not here: time.Now().Month() is never 13. Also not here are the functions with a reader, because the
// reader possibly has a fixed text. The functions of package flag give a pointer to the value.
var inputs = engine.NewFuncSet(map[string]string{
	"os":   "Getenv LookupEnv ReadFile",
	"flag": "Arg String Bool Int Int64 Uint Uint64 Float64 Duration",
})

// neverGivesNil reports whether the call never gives nil: the function panics if it has no object, or it always makes a list. template.Must
// gives its first argument.
func neverGivesNil(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if engine.SSAFuncIs(callee, "html/template.Must", "text/template.Must") {
		parsed, index := resultOf(call.Call.Args[0])
		return parsed != nil && index == 0 && fromStandard(parsed.Call.StaticCallee())
	}
	return engine.SSAFuncIs(callee, "regexp.MustCompile", "regexp.MustCompilePOSIX", "strings.Split", "strings.SplitAfter", "strings.Fields")
}

// outsideCall reports whether the result of the call with the index can have each value, because the function reads it from outside, or
// calculates it from an argument from outside in a way that the search knows. seen has the values that the search examines now, because an
// argument can depend on the call.
func (s *sources) outsideCall(call *ssa.Call, index int, seen map[ssa.Value]bool) bool {
	if slices.ContainsFunc(call.Call.Args, isFromRequest) {
		return false // see isAboutRequest
	}
	for _, other := range s.siblings(call, index) {
		// Without a success, the call gives no value. The way knows about the success only from a test of the last result.
		success := constant.Value(nil)
		if !isError(typeOfResult(call, other.index)) {
			success = constant.MakeBool(true)
		}
		if index > 0 || fits(success, other.want) != Possible {
			return false
		}
	}
	switch callee := call.Call.StaticCallee(); {
	case inputs.HasSSAFunc(callee):
		return true
	case parsesNumber(call):
		numbers, ok := sizeOf(call)
		if !ok || !s.wide(call.Call.Args[0], seen) {
			return false
		}
		if numbers != nil {
			s.reach = numbers.and(s.reach)
		}
		return true
	case nameOf(callee) == "strconv.ParseBool":
		return s.wide(call.Call.Args[0], seen)
	case call.Call.IsInvoke() && engine.TypeIs(call.Call.Value.Type(), "context.Context"):
		return s.wide(call.Call.Value, seen)
	}
	return s.textCall(call, seen)
}

// isFromRequest reports whether the code calculates v from an HTTP request.
func isFromRequest(v ssa.Value) bool {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] || len(seen) > maxDepth {
			return false
		}
		seen[v] = true
		if call, ok := v.(*ssa.Call); ok && !isRequest(v.Type()) {
			if callee := call.Call.StaticCallee(); callee != nil && len(callee.Blocks) > 0 && callee.Package() == call.Parent().Package() {
				return false // the search examines the code of the function
			}
		}
		return isRequest(v.Type()) || slices.ContainsFunc(operandsOf(v), visit)
	}
	return visit(v)
}

// passable tells if a run gets to instr, a place in a function of the package.
func (s *sources) passable(instr ssa.Instruction) source {
	fn := instr.Parent()
	if fn.Name() == "init" && fn.Synthetic != "" {
		return give(Possible) // the start values of the package variables
	}
	if s.r.prog.IsUnused(fn) {
		if s.r.uses().makes[fn] {
			return give(Unclear) // no code uses the objects that fn makes, thus the way that needs the value is possibly also unused
		}
		return give(Impossible)
	}
	b := instr.Block()
	key := asked{block: b}
	if s.calls != nil && s.calls.fn == fn {
		key.in = s.calls
	}
	known, ok := s.known(key)
	if !ok {
		if s.level <= 0 {
			s.setLow()
			return give(Unclear)
		}
		known = s.wayTo(b, key.in)
		s.keep(key, known)
	}
	if known.low {
		s.setLow()
	}
	return known.source
}

// wayTo looks for a run that gets to b, which starts with one of the calls of the function, or with the last of the calls in.
func (s *sources) wayTo(b *ssa.BasicBlock, calls *stack) costed {
	fn := b.Parent()
	if s.brief && len(fn.Blocks) > maxBrief {
		return costed{source: give(Unclear)}
	}
	found := give(Possible)
	inner := &sources{r: s.r, active: make(map[asked]bool), exact: s.exact, now: calls, level: s.level - 2, calls: calls, brief: s.brief, ofStore: s.ofStore}
	if b.Index != 0 {
		if s.exact && inner.hasWay(Place{fn.Blocks[0], 0}, func(instr ssa.Instruction) bool { return instr == b.Instrs[0] }, nil) {
			found.can = Possible
		} else {
			found.can, _ = inner.getsTo(b)
		}
		if found.can == Possible {
			found.needs = inner.needs
		}
	}
	// A call that no run makes, or that is possible only if something is unclear.
	if calls, known := s.r.prog.CallsOf(fn); known && found.can != Impossible && inner.calls == nil {
		inner.level = s.level - 1
		way := give(Impossible)
		for _, call := range calls {
			if call.Parent() != fn {
				way = way.or(inner.passable(call))
			}
		}
		found = found.and(way)
	}
	return costed{source: found, low: inner.low}
}
