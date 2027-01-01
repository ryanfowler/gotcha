package outcome

import (
	"encoding/binary"
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells what a way through a function knows. A way that took one side of a branch excludes some sides of later branches:
//
//	if err == nil {
//		return f.Close()
//	}
//	if err != nil { // always true here
//		return f.Close()
//	}
//	return nil // no run gets here
//
// The conditions are about terms. A term is a value of the code, or something that the code calculates from values and that is the
// same each time, such as the length of a slice, the status of a response, or the answer of errors.Is(err, io.EOF). The way also
// knows which term each phi and each variable holds, because it knows from where it came.
//
// If a condition examines a value in a way that this file does not know, the way marks the value. A later condition about the same
// value then possibly always has the same result.

// Known is what a way knows at the start of a block. Two ways of one search that know the same have the same *Known.
type Known struct {
	holds table[int]  // the term whose value a phi, a variable, or a load holds
	facts table[fact] // by term
}

// fact is what a way knows about one term. The zero value tells nothing.
type fact struct {
	truth answer  // yes: the bool is true, or the value is nil
	nums  numbers // that the integer can be, or nil if the way knows nothing more than at the start
	text  int     // the term of the constant text or value that is equal, or 0
	not   []int   // the terms of the constants that are not equal
	// marked is true if a condition examined the term in a way that later conditions cannot relate to it.
	marked bool
}

func (f fact) empty() bool {
	return f.truth == unknown && f.nums == nil && f.text == 0 && len(f.not) == 0 && !f.marked
}

type answer int8

const (
	unknown answer = 0
	yes     answer = 1
	no      answer = -1
)

func answerOf(b bool) answer {
	if b {
		return yes
	}
	return no
}

// termKey identifies a term. a and b are other terms.
type termKey struct {
	op   operation
	v    ssa.Value
	a, b int
	s    string
}

type operation uint8

const (
	opValue   operation = iota // v
	opContent                  // the value in the variable v
	opConst                    // the constant s, or nil
	opError                    // the error in the package variable v, or in the variable s of the standard library, such as io.EOF
	opField                    // the field with the path s of the variable v, which does not change
	opStatus                   // the status of the response a
	opLen                      // the length of a
	opLess                     // a < b
	opEqual                    // a == b
	opIs                       // errors.Is(a, b)
	opAs                       // errors.As(a, v)
	opKind                     // the function s of package os about the error a
	opAnswer                   // the function s, whose answer depends only on its arguments
	opRequest                  // the part s of the request a; see requestPart
)

type termInfo struct {
	key    termKey
	value  constant.Value // of a constant that is not nil
	leaves []int          // the values from which the code calculates the term
	start  fact           // what each way knows
}

// memory finds and compares what the ways of one search know. Only one goroutine can use it.
type memory struct {
	*shape
	outcomes *Results // can be nil
	terms    []termInfo
	byKey    map[termKey]int
	known    map[string]*Known
	answers  map[string]*ssa.Call // the first call of each term with opAnswer
	endings  map[endingKey]*ending
	purpose  purpose
	arrivals map[*ssa.BasicBlock]arrival // of a briefSearch; see getsTo
}

// purpose tells which search uses a memory.
type purpose uint8

const (
	completeSearch purpose = iota
	// innerSearch is a search in a callee, which tells about a call on the way of a different search. Such a search does not start one more
	// for each call that it finds: a function that calls itself has no end of them.
	innerSearch
	// briefSearch is a search that does not examine if a function of the package can succeed; see Results.ShortDoubtAt.
	briefSearch
	// briefInnerSearch is a briefSearch for a value that a different briefSearch needs.
	briefInnerSearch
	purposes // the number of them
)

func newMemory(outcomes *Results, s *shape) *memory {
	m := &memory{shape: s, outcomes: outcomes, byKey: make(map[termKey]int), known: make(map[string]*Known), answers: make(map[string]*ssa.Call)}
	m.endings = make(map[endingKey]*ending)
	m.termOf(termKey{op: opConst}, nil) // the term 0 is no term
	return m
}

// memoryOf returns a memory for a search in fn: the one that the last search used, if it was in the same function and no other search
// uses the memory now. The caller must call keepMemory after the search. r can be nil. See purpose.
func (r *Results) memoryOf(fn *ssa.Function, purpose purpose) *memory {
	s := r.shape(fn)
	if r != nil {
		if m := r.last[purpose].Swap(nil); m != nil && m.shape == s {
			return m
		}
	}
	m := newMemory(r, s)
	m.purpose, m.arrivals = purpose, make(map[*ssa.BasicBlock]arrival)
	return m
}

func (r *Results) keepMemory(m *memory) {
	if r != nil {
		r.last[m.purpose].Store(m)
	}
}

// draft is a Known that changes.
type draft struct {
	*memory
	holds table[int]
	facts table[fact]
	// parts has the terms of the calls, the sums and the differences that the current call of term already examined.
	parts map[ssa.Value]int
}

func (m *memory) draftOf(k *Known) *draft {
	return &draft{memory: m, holds: k.holds.clone(), facts: k.facts.clone()}
}

func (d *draft) clone() *draft {
	return &draft{memory: d.memory, holds: d.holds.clone(), facts: d.facts.clone()}
}

// finish returns the Known of d.
func (d *draft) finish() *Known {
	d.facts.deleteFunc(func(_ int, f fact) bool { return f.empty() })
	k := &Known{d.holds.clone(), d.facts.clone()}
	key := binary.AppendVarint(nil, int64(len(k.holds.entries)))
	number := func(n int64) { key = binary.AppendVarint(key, n) }
	for _, h := range k.holds.entries {
		number(int64(h.key))
		number(int64(h.value))
	}
	for _, f := range k.facts.entries {
		number(int64(f.key))
		number(int64(f.value.truth))
		number(int64(f.value.text))
		flags := int64(0)
		if f.value.marked {
			flags = 1
		}
		number(flags)
		number(int64(len(f.value.nums)))
		for _, s := range f.value.nums {
			number(s.low)
			number(s.high)
		}
		number(int64(len(f.value.not)))
		for _, t := range f.value.not {
			number(int64(t))
		}
	}
	if same, ok := d.known[string(key)]; ok {
		return same
	}
	d.known[string(key)] = k
	return k
}

// termOf returns the term with the given key. args are terms from which the code calculates it, and that are not in the key.
func (m *memory) termOf(key termKey, value constant.Value, args ...int) int {
	if t, ok := m.byKey[key]; ok {
		return t
	}
	info := termInfo{key: key, value: value}
	add := func(leaves ...int) {
		for _, i := range leaves {
			if !slices.Contains(info.leaves, i) {
				info.leaves = append(info.leaves, i)
			}
		}
	}
	if key.v != nil {
		for _, leaf := range leavesOf(key.v) {
			if i, ok := m.index[leaf]; ok {
				add(i)
			}
		}
	}
	for _, part := range append(args, key.a, key.b) {
		if part != 0 {
			add(m.terms[part].leaves...)
		}
	}
	info.start = m.startOf(key)
	t := len(m.terms)
	m.terms = append(m.terms, info)
	m.byKey[key] = t
	return t
}

// startOf returns what each way knows about a term.
func (m *memory) startOf(key termKey) fact {
	switch key.op {
	case opLen:
		return fact{nums: numbers{{0, math.MaxInt64}}}
	case opValue:
	default:
		return fact{}
	}
	switch x := key.v.(type) {
	case *ssa.Call:
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok && (builtin.Name() == "len" || builtin.Name() == "cap") {
			return fact{nums: numbers{{0, math.MaxInt64}}}
		}
		if callee := x.Call.StaticCallee(); callee != nil && len(callee.Blocks) > 0 && isBool(x.Type()) {
			if canBeTrue, canBeFalse := boolsOf(callee); canBeTrue != canBeFalse {
				return fact{truth: answerOf(canBeTrue)}
			}
		}
	case *ssa.Extract:
		switch tuple := x.Tuple.(type) {
		case *ssa.Select:
			if x.Index == 0 {
				return fact{nums: casesOf(tuple)}
			}
		case *ssa.UnOp:
			if tuple.Op == token.ARROW && x.Index == 1 {
				if always, never := received(tuple); always || never {
					return fact{truth: answerOf(always)}
				}
			}
		case *ssa.TypeAssert:
			if x.Index == 1 && engine.TypeIs(tuple.AssertedType, "*net.TCPAddr") && isTCPAddress(tuple.X) {
				return fact{truth: yes}
			}
		case *ssa.Next:
			if source, ok := tuple.Iter.(*ssa.Range); ok && x.Index == 0 && neverHasEntry(source.X) {
				return fact{truth: no}
			}
		}
	}
	if nums := numbersOf(key.v.Type()); !nums.equal(allNumbers) {
		return fact{nums: nums}
	}
	return fact{}
}

// casesOf returns the indexes that sel can give.
func casesOf(sel *ssa.Select) numbers {
	var cases numbers
	surely := false
	for i, state := range sel.States {
		if !NeverReady(sel, state) {
			cases = append(cases, span{int64(i), int64(i)})
		}
		surely = surely || !sel.Blocking && surelyReady(sel, state)
	}
	if !sel.Blocking && !surely {
		cases = append(numbers{{-1, -1}}, cases...)
	}
	joined := numbers{} // not nil: without a case, the select statement waits forever
	for _, s := range cases {
		if last := len(joined) - 1; last >= 0 && joined[last].high+1 == s.low {
			joined[last].high = s.high
		} else {
			joined = append(joined, s)
		}
	}
	return joined
}

// neverHasEntry reports whether the map or the text v never has an entry.
func neverHasEntry(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return x.Value == nil || engine.IsConstString(x, true)
	case *ssa.MakeMap:
		return !slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
			switch ref := ref.(type) {
			case *ssa.DebugRef, *ssa.Lookup, *ssa.Range:
				return false
			case *ssa.Call:
				builtin, ok := ref.Call.Value.(*ssa.Builtin)
				return !ok || builtin.Name() != "len" && builtin.Name() != "delete" && builtin.Name() != "clear"
			}
			return true
		})
	}
	return false
}

// maxBoolFuncs is the number of functions in which boolsOf looks for a result.
const maxBoolFuncs = 40

// boolsOf tells which results fn can give, if its only result is a bool. The block fn.Recover also returns.
func boolsOf(fn *ssa.Function) (canBeTrue, canBeFalse bool) {
	seen := make(map[ssa.Value]bool) // a function, or a value, adds its results one time
	funcs := 0
	var add func(v ssa.Value)
	var visit func(fn *ssa.Function)
	visit = func(fn *ssa.Function) {
		if seen[fn] {
			return
		}
		seen[fn] = true
		if funcs++; funcs > maxBoolFuncs {
			canBeTrue, canBeFalse = true, true
		}
		for _, b := range fn.Blocks {
			if canBeTrue && canBeFalse {
				return
			}
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
				add(ret.Results[0]) // a deferred function can change a variable with the result
			}
		}
	}
	add = func(v ssa.Value) {
		if seen[v] {
			return
		}
		seen[v] = true
		isTrue, isFalse := true, true
		switch x := v.(type) {
		case *ssa.Const:
			isTrue = constant.BoolVal(x.Value)
			isFalse = !isTrue
		case *ssa.Call:
			if callee := x.Call.StaticCallee(); callee != nil && len(callee.Blocks) > 0 {
				visit(callee)
				return
			}
		case *ssa.UnOp:
			variable, ok := variableOf(x)
			if !ok || slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
				store, isStore := ref.(*ssa.Store)
				return !engine.OnlyLoads(ref) && !(isStore && store.Addr == variable)
			}) {
				break
			}
			for _, ref := range *variable.Referrers() {
				if store, ok := ref.(*ssa.Store); ok {
					if _, isLoad := store.Val.(*ssa.UnOp); !isLoad {
						add(store.Val)
					} else {
						canBeTrue, canBeFalse = true, true
					}
				}
			}
			isTrue = false // the value at the start
		}
		canBeTrue, canBeFalse = canBeTrue || isTrue, canBeFalse || isFalse
	}
	visit(fn)
	return canBeTrue, canBeFalse
}

// lengthOf returns the length of the slice v, if the code tells it.
func lengthOf(v ssa.Value) (int64, bool) {
	x, ok := v.(*ssa.Slice)
	if !ok || x.Low != nil {
		return 0, false
	}
	if x.High != nil {
		return engine.ConstantLen(x.High)
	}
	if pointer, ok := x.X.Type().Underlying().(*types.Pointer); ok {
		if array, ok := pointer.Elem().Underlying().(*types.Array); ok {
			return array.Len(), true
		}
	}
	return 0, false
}

// constTerm returns the term of a constant, or of nil if value is nil. typ is "" for a constant that has the type of the values
// that the code compares with it.
func (m *memory) constTerm(value constant.Value, typ string) int {
	if value == nil {
		return m.termOf(termKey{op: opConst, s: "nil"}, nil)
	}
	return m.termOf(termKey{op: opConst, s: typ + " " + strconv.Itoa(int(value.Kind())) + " " + value.ExactString()}, value)
}

func (m *memory) number(n int64) int { return m.constTerm(constant.MakeInt64(n), "") }

// originalOf returns the value, and the path of fields in it, from which the code copied the fields of a variable that does not change: after
// a := c and b := c, a.mode and b.mode are both c.mode. leavesOf has the same values.
func originalOf(variable *ssa.Alloc, fields []int) (ssa.Value, []int) {
	for range maxCopies {
		copied := storedStruct(variable)
		if copied == nil {
			break
		}
		original, outer, ok := engine.UnchangedVariable(copied)
		if !ok {
			if _, isLoad := copied.(*ssa.UnOp); isLoad {
				break // each load of a variable that changes is a different value
			}
			return copied, fields
		}
		variable, fields = original, slices.Concat(fields, outer)
	}
	return variable, fields
}

// storedStruct returns the struct that the code stores in the variable, or nil.
func storedStruct(variable *ssa.Alloc) ssa.Value {
	if _, isStruct := engine.Deref(variable.Type()).Underlying().(*types.Struct); !isStruct {
		return nil
	}
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == variable {
			if _, isConst := store.Val.(*ssa.Const); !isConst {
				return store.Val
			}
		}
	}
	return nil
}

// maxCopies is the number of copies that originalOf follows.
const maxCopies = 8

// term returns the term of v at this place of the way.
func (d *draft) term(v ssa.Value) int {
	switch x := v.(type) {
	case *ssa.Call:
	case *ssa.BinOp:
		if x.Op != token.ADD && x.Op != token.SUB {
			return d.findTerm(v)
		}
	default:
		return d.findTerm(v)
	}
	// The code can use the result of each calculation two times for the next one.
	t, ok := d.parts[v]
	if ok {
		return t
	}
	if d.parts == nil {
		d.parts = make(map[ssa.Value]int)
		defer func() { d.parts = nil }() // the way changes the terms
	}
	t = d.findTerm(v)
	d.parts[v] = t
	return t
}

// findTerm is term without the memory of the current call.
func (d *draft) findTerm(v ssa.Value) int {
	if _, ok := v.(*ssa.Alloc); ok {
		return d.termOf(termKey{op: opValue, v: v}, nil) // the address
	}
	if i, ok := d.index[v]; ok {
		if t, ok := d.holds.get(i); ok {
			return t
		}
	}
	if key, ok := d.requestPart(v); ok {
		return d.termOf(key, nil)
	}
	switch x := v.(type) {
	case *ssa.Const:
		return d.constTerm(x.Value, "")
	case *ssa.ChangeType:
		return d.term(x.X)
	case *ssa.ChangeInterface:
		return d.term(x.X)
	case *ssa.MakeInterface:
		if k, ok := x.X.(*ssa.Const); ok && k.Value != nil {
			return d.constTerm(k.Value, typeName(k.Type()))
		}
	case *ssa.UnOp:
		if x.Op != token.MUL {
			break
		}
		if global := engine.SentinelError(x); global != nil {
			return d.termOf(errorKey(global), nil)
		}
		if variable, fields, ok := engine.UnchangedVariable(x); ok && (len(fields) > 0 || !tracked(variable)) {
			original, fields := originalOf(variable, fields)
			path := ""
			for _, field := range fields {
				path += "." + strconv.Itoa(field)
			}
			return d.termOf(termKey{op: opField, v: original, s: path}, nil)
		}
		if field, ok := x.X.(*ssa.FieldAddr); ok && engine.TypeIs(field.X.Type(), "*net/http.Response") {
			if variable, ok := engine.FieldVar(field); ok && variable.Name() == "StatusCode" && !d.setsStatus {
				return d.termOf(termKey{op: opStatus, a: d.term(field.X)}, nil)
			}
		}
	case *ssa.Call:
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "len" {
			if t, ok := d.length(x.Call.Args[0]); ok {
				return t
			}
		}
		if engine.ExaminesArguments(x) && d.outcomes.IsPure(x.Call.StaticCallee()) {
			s := x.Call.StaticCallee().String()
			var args []int
			for _, arg := range x.Call.Args {
				args = append(args, d.term(arg))
				s += " " + strconv.Itoa(args[len(args)-1])
			}
			if d.answers[s] == nil {
				d.answers[s] = x
			}
			return d.termOf(termKey{op: opAnswer, v: d.answers[s], s: s}, nil, args...)
		}
	case *ssa.BinOp:
		if x.Op == token.ADD || x.Op == token.SUB {
			a, okA := constant.Int64Val(d.integer(d.term(x.X)))
			b, okB := constant.Int64Val(d.integer(d.term(x.Y)))
			if x.Op == token.SUB {
				b = -b
			}
			// Each integer type can hold these numbers. A different one can overflow.
			if okA && okB && min(a, b, a+b) >= -math.MaxInt8 && max(a, b, a+b) <= math.MaxInt8 && isInteger(x.Type()) && (a+b >= 0 || !isUnsigned(x.Type())) {
				return d.number(a + b)
			}
		}
	}
	return d.termOf(termKey{op: opValue, v: v}, nil)
}

// own returns the term of a phi or a variable whose value has no other name.
func (m *memory) own(value int) int {
	if _, ok := m.values[value].(*ssa.Alloc); ok {
		return m.termOf(termKey{op: opContent, v: m.values[value]}, nil)
	}
	return m.termOf(termKey{op: opValue, v: m.values[value]}, nil)
}

// content returns the term of the value in a variable at this place of the way.
func (d *draft) content(variable int) int {
	if t, ok := d.holds.get(variable); ok {
		return t
	}
	return d.own(variable)
}

// part returns the term of a value from which the code calculates a term; see leavesOf.
func (d *draft) part(leaf int) int {
	if variable, ok := d.values[leaf].(*ssa.Alloc); ok && tracked(variable) {
		return d.content(leaf)
	}
	return d.term(d.values[leaf])
}

// typeName returns a name that only identical types have.
func typeName(t types.Type) string {
	if basic, ok := types.Unalias(t).(*types.Basic); ok {
		return types.Typ[basic.Kind()].Name() // byte is uint8
	}
	return types.TypeString(t, nil)
}

// isEqualToItself reports whether v == v is true for each v of the type t. An interface or a struct can have the number NaN.
func isEqualToItself(t types.Type) bool {
	switch t := t.Underlying().(type) {
	case *types.Basic:
		return t.Info()&(types.IsFloat|types.IsComplex) == 0
	case *types.Pointer, *types.Chan:
		return true
	}
	return isError(t)
}

// integer returns the value of a constant that is an integer. If the term has a different value, the result is not exact.
func (m *memory) integer(t int) constant.Value {
	if value := m.terms[t].value; value != nil && value.Kind() == constant.Int {
		return value
	}
	return constant.MakeUnknown()
}

func isInteger(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsInteger != 0
}

func isUnsigned(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsUnsigned != 0
}

// errorKey returns the key of the error in a package variable. The package os has other names for the errors of io/fs.
func errorKey(global *ssa.Global) termKey {
	pkg := global.Pkg.Pkg.Path()
	if !engine.IsStdlibPkg(pkg) {
		return termKey{op: opError, v: global}
	}
	if pkg == "os" {
		switch global.Name() {
		case "ErrInvalid", "ErrPermission", "ErrExist", "ErrNotExist", "ErrClosed":
			pkg = "io/fs"
		}
	}
	return termKey{op: opError, s: pkg + "." + global.Name()}
}

// length returns the term of the length of v. ok is false for a map or a channel, whose length can change.
func (d *draft) length(v ssa.Value) (t int, ok bool) {
	switch v.Type().Underlying().(type) {
	case *types.Slice, *types.Basic:
	default:
		return 0, false
	}
	of := d.term(v)
	if d.terms[of].key.op == opConst {
		if value := d.terms[of].value; value != nil {
			return d.number(int64(len(constant.StringVal(value)))), true
		}
		return d.number(0), true
	}
	if n, ok := lengthOf(engine.Origin(d.terms[of].key.v)); ok {
		return d.number(n), true
	}
	return d.termOf(termKey{op: opLen, a: of}, nil), true
}

// get returns what the way knows about t.
func (d *draft) get(t int) fact {
	f, ok := d.facts.get(t)
	if !ok {
		return d.terms[t].start
	}
	start := d.terms[t].start
	if f.truth == unknown {
		f.truth = start.truth
	}
	if f.nums == nil {
		f.nums = start.nums
	}
	return f
}

func (d *draft) update(t int, change func(*fact)) {
	f, _ := d.facts.get(t)
	change(&f)
	d.facts.set(t, f)
}

// numbers returns the integers that t can be.
func (d *draft) numbers(t int) numbers {
	info := d.terms[t]
	if info.key.op == opConst {
		value := d.integer(t)
		if n, exact := constant.Int64Val(value); exact {
			return numbers{{n, n}}
		}
		if value.Kind() == constant.Int {
			return numbers{{math.MaxInt64, math.MaxInt64}} // no type has a smaller number than an int64
		}
		return allNumbers
	}
	nums := d.get(t).nums
	if nums == nil {
		return allNumbers
	}
	if info.key.op == opLen {
		if of, _ := d.facts.get(info.key.a); slices.ContainsFunc(of.not, d.isEmptyText) {
			return nums.and(numbers{{1, math.MaxInt64}})
		}
	}
	return nums
}

// question is a condition about terms. The condition is true if the answer is yes.
type question struct {
	ask     asks
	inverse bool // the condition is true if the answer is no
	about   int  // a term
	nums    numbers
	text    int    // a term
	known   answer // if the code tells the answer. Then, the other fields have no meaning.
}

type asks uint8

const (
	asksTruth  asks = iota // is about true?
	asksNil                // is about nil?
	asksNumber             // is about one of nums?
	asksEqual              // is about equal to the constant text?
)

func settled(b bool) question { return question{known: answerOf(b)} }

// not returns the opposite question.
func (q question) not() question {
	q.inverse, q.known = !q.inverse, -q.known
	return q
}

// question returns the question of the bool v.
func (d *draft) question(v ssa.Value) question {
	t := d.term(v)
	key := d.terms[t].key
	if key.op == opConst {
		return settled(constant.BoolVal(d.terms[t].value))
	}
	if key.op != opValue {
		return question{about: t}
	}
	switch x := key.v.(type) {
	case *ssa.UnOp:
		if x.Op == token.NOT {
			return d.question(x.X).not()
		}
	case *ssa.BinOp:
		if q, ok := d.comparison(x); ok {
			return q
		}
	case *ssa.Call:
		if q, ok := d.errorQuestion(x); ok {
			return q
		}
	}
	return question{about: t}
}

// errorQuestion returns the question of a call that examines an error.
func (d *draft) errorQuestion(call *ssa.Call) (question, bool) {
	callee := call.Call.StaticCallee()
	switch {
	case engine.SSAFuncIs(callee, "errors.Is"):
		err, target := d.term(call.Call.Args[0]), d.term(call.Call.Args[1])
		if d.isNil(target) == yes {
			return question{ask: asksNil, about: err}, true
		}
		return question{about: d.termOf(termKey{op: opIs, a: err, b: target}, nil)}, true
	case engine.SSAFuncIs(callee, "errors.As"):
		return question{about: d.termOf(termKey{op: opAs, a: d.term(call.Call.Args[0]), s: types.TypeString(typeOfTarget(call.Call.Args[1]), nil)}, nil)}, true
	case engine.SSAFuncIs(callee, "os.IsNotExist", "os.IsExist", "os.IsPermission", "os.IsTimeout"):
		return question{about: d.termOf(termKey{op: opKind, a: d.term(call.Call.Args[0]), s: callee.Name()}, nil)}, true
	}
	return question{}, false
}

func typeOfTarget(v ssa.Value) types.Type {
	if made, ok := v.(*ssa.MakeInterface); ok {
		return made.X.Type()
	}
	return v.Type()
}

// comparison returns the question of a comparison. ok is false if the values have no order, as floating-point numbers.
func (d *draft) comparison(x *ssa.BinOp) (q question, ok bool) {
	if q, ok := d.comparesTexts(x); ok {
		return q, true
	}
	a, b, op, inverse := d.term(x.X), d.term(x.Y), x.Op, false
	switch op {
	case token.EQL, token.LSS:
	case token.NEQ:
		op, inverse = token.EQL, true
	case token.GEQ:
		op, inverse = token.LSS, true
	case token.GTR:
		a, b, op = b, a, token.LSS
	case token.LEQ:
		a, b, op, inverse = b, a, token.LSS, true
	default:
		return question{}, false
	}
	if basic, isBasic := x.X.Type().Underlying().(*types.Basic); isBasic && basic.Info()&(types.IsFloat|types.IsComplex) != 0 {
		return question{}, false
	}
	if q, ok = d.compare(op, a, b, x); ok && inverse {
		q = q.not()
	}
	return q, ok
}

// comparesTexts returns the question of a comparison of a text with a constant such as strings.Compare(op, "read") == 0.
func (d *draft) comparesTexts(x *ssa.BinOp) (question, bool) {
	call, ok := x.X.(*ssa.Call)
	if !ok || x.Op != token.EQL && x.Op != token.NEQ || !engine.SSAFuncIs(call.Call.StaticCallee(), "strings.Compare") {
		return question{}, false
	}
	a, b := d.term(call.Call.Args[0]), d.term(call.Call.Args[1])
	if n, ok := d.numbers(d.term(x.Y)).one(); !ok || n != 0 || d.terms[b].key.op != opConst || d.terms[a].key.op == opConst {
		return question{}, false
	}
	q := question{ask: asksEqual, about: a, text: b}
	if x.Op == token.NEQ {
		q = q.not()
	}
	return q, true
}

func (d *draft) compare(op token.Token, a, b int, x *ssa.BinOp) (question, bool) {
	constA, constB := d.terms[a].key.op == opConst, d.terms[b].key.op == opConst
	switch {
	case constA && constB:
		valueA, valueB := d.terms[a].value, d.terms[b].value
		if valueA == nil || valueB == nil {
			return settled(valueA == nil && valueB == nil), true
		}
		if valueA.Kind() != valueB.Kind() {
			return question{}, false
		}
		if op == token.EQL {
			return settled(a == b), true
		}
		return settled(constant.Compare(valueA, op, valueB)), true
	case isInteger(x.X.Type()):
		return d.compareNumbers(op, a, b, x), true
	case op == token.LSS:
		return question{about: d.termOf(termKey{op: opLess, a: a, b: b}, nil)}, true
	case a == b && isEqualToItself(x.X.Type()):
		return settled(true), true
	case constA:
		a, b = b, a
		fallthrough
	case constB:
		switch value := d.terms[b].value; {
		case value == nil:
			return question{ask: asksNil, about: a}, true
		case value.Kind() == constant.Bool && isBool(x.X.Type()):
			v := x.X
			if d.terms[d.term(v)].key.op == opConst {
				v = x.Y
			}
			q := d.question(v)
			if !constant.BoolVal(value) {
				q = q.not()
			}
			return q, true
		}
		return question{ask: asksEqual, about: a, text: b}, true
	}
	if d.terms[a].key.op == opError || a > b && d.terms[b].key.op != opError {
		a, b = b, a
	}
	return question{about: d.termOf(termKey{op: opEqual, a: a, b: b}, nil)}, true
}

func (d *draft) compareNumbers(op token.Token, a, b int, x *ssa.BinOp) question {
	if a == b {
		return settled(op == token.EQL)
	}
	if n, ok := d.numbers(b).one(); ok {
		return d.asksNumber(a, compared(op, n))
	}
	if n, ok := d.numbers(a).one(); ok {
		if op == token.LSS {
			op = token.GTR
		}
		return d.asksNumber(b, compared(op, n))
	}
	numsA, numsB := d.numbers(a), d.numbers(b)
	if len(numsA) > 0 && len(numsB) > 0 {
		lowA, highA := numsA[0].low, numsA[len(numsA)-1].high
		lowB, highB := numsB[0].low, numsB[len(numsB)-1].high
		if highA < lowB {
			return settled(op == token.LSS)
		}
		if op == token.LSS && lowA >= highB && highB < math.MaxInt64 || op == token.EQL && lowA > highB {
			return settled(false)
		}
	}
	if op == token.EQL {
		return question{about: d.termOf(termKey{op: opEqual, a: min(a, b), b: max(a, b)}, nil)}
	}
	return question{about: d.termOf(termKey{op: opLess, a: a, b: b}, nil)}
}

// asksNumber returns the question whether the integer t is one of nums. For a quotient such as status/100, it is a question about
// the dividend.
func (d *draft) asksNumber(t int, nums numbers) question {
	if quotient, ok := d.terms[t].key.v.(*ssa.BinOp); ok && d.terms[t].key.op == opValue && quotient.Op == token.QUO {
		if divisor, exact := constant.Int64Val(d.integer(d.term(quotient.Y))); exact && divisor > 0 {
			if dividends, ok := nums.dividedBy(divisor); ok {
				return d.asksNumber(d.term(quotient.X), dividends)
			}
		}
	}
	return question{ask: asksNumber, about: t, nums: nums}
}

// answer returns the answer of the condition with the question q.
func (d *draft) answer(q question) answer {
	a := q.known
	if a == unknown {
		switch q.ask {
		case asksTruth:
			a = d.isTrue(q.about)
		case asksNil:
			a = d.isNil(q.about)
		case asksNumber:
			nums := d.numbers(q.about)
			both := nums.and(q.nums)
			switch {
			case len(both) == 0:
				a = no
			case both.equal(nums):
				a = yes
			}
		case asksEqual:
			a = d.isEqual(q.about, q.text)
		}
		if q.inverse {
			a = -a
		}
	}
	return a
}

func (d *draft) isEqual(t, text int) answer {
	f := d.get(t)
	key := d.terms[t].key
	switch {
	case f.text != 0:
		return answerOf(f.text == text)
	case slices.Contains(f.not, text), f.truth == yes, key.op == opValue && engine.IsNotEmpty(key.v) && d.isEmptyText(text):
		return no
	}
	if value := d.terms[text].value; value.Kind() == constant.String {
		length := int64(len(constant.StringVal(value)))
		of, ok := d.byKey[termKey{op: opLen, a: t}]
		if ok && len(d.numbers(of).and(numbers{{length, length}})) == 0 {
			return no
		}
		if ok && length == 0 && d.numbers(of).equal(numbers{{0, 0}}) {
			return yes
		}
	}
	return unknown
}

func (d *draft) isEmptyText(t int) bool {
	value := d.terms[t].value
	return value != nil && value.Kind() == constant.String && constant.StringVal(value) == ""
}

func (d *draft) isTrue(t int) answer {
	if f := d.get(t); f.truth != unknown {
		return f.truth
	}
	key := d.terms[t].key
	find := func(key termKey) answer {
		if other, ok := d.byKey[key]; ok {
			return d.get(other).truth
		}
		return unknown
	}
	switch key.op {
	case opIs, opAs, opKind:
		if d.isNil(key.a) == yes && !d.canFindNil(key) {
			return no
		}
		if key.op != opIs {
			return unknown
		}
		if find(termKey{op: opEqual, a: key.a, b: key.b}) == yes {
			return yes
		}
	case opEqual:
		if find(termKey{op: opIs, a: key.a, b: key.b}) == no || find(termKey{op: opLess, a: key.a, b: key.b}) == yes || find(termKey{op: opLess, a: key.b, b: key.a}) == yes {
			return no
		}
		if d.isNil(key.a)*d.isNil(key.b) == -1 {
			return no
		}
		if d.terms[key.b].key.op == opError {
			if d.terms[key.a].key.op == opError {
				return d.sameError(key.a, key.b)
			}
			for other, f := range d.facts.all() {
				if k := d.terms[other].key; k.op == opEqual && k.a == key.a && f.truth == yes && d.terms[k.b].key.op == opError {
					return d.sameError(k.b, key.b)
				}
			}
		}
	case opLess:
		if find(termKey{op: opLess, a: key.b, b: key.a}) == yes || find(termKey{op: opEqual, a: min(key.a, key.b), b: max(key.a, key.b)}) == yes {
			return no
		}
	}
	return unknown
}

// canFindNil reports whether the function of a term about an error possibly gives true for a nil error: errors.Is does if its target is nil.
func (d *draft) canFindNil(key termKey) bool { return key.op == opIs && d.isNil(key.b) != no }

// sameError reports whether two package variables have the same error. They have different ones only if each of them has its own error, and
// not, for example, the error of the other one.
func (d *draft) sameError(a, b int) answer {
	if a == b {
		return yes
	}
	hasOwn := func(t int) bool {
		global, ok := d.terms[t].key.v.(*ssa.Global)
		return !ok || d.outcomes.makesError(global) // most variables of the standard library have their own error
	}
	if !hasOwn(a) || !hasOwn(b) {
		return unknown
	}
	if nameA, nameB := d.terms[a].key.s, d.terms[b].key.s; nameA != "" && path.Ext(nameA) == path.Ext(nameB) {
		return unknown // net/http and net/http/httputil have one ErrLineTooLong
	}
	return no
}

// makesError reports whether the declaration of a package variable makes its error, and no code of the package, such as a function init,
// replaces it. The error wraps no other one.
func (r *Results) makesError(global *ssa.Global) bool {
	if r == nil {
		return false
	}
	values := r.failures.globals[place{base: global}]
	if len(values) != 1 {
		return false
	}
	call, ok := values[0].(*ssa.Call)
	return ok && (engine.SSAFuncIs(call.Call.StaticCallee(), "errors.New") ||
		engine.SSAFuncIs(call.Call.StaticCallee(), "fmt.Errorf") && wrapsOnly(&call.Call, func(ssa.Value) bool { return false }))
}

func (d *draft) isNil(t int) answer {
	info := d.terms[t]
	switch info.key.op {
	case opConst:
		return answerOf(info.value == nil && info.key.s != "")
	case opError:
		return no
	case opValue:
		switch x := info.key.v.(type) {
		case *ssa.MakeInterface, *ssa.Alloc, *ssa.MakeClosure, *ssa.Function, *ssa.Global, *ssa.FieldAddr, *ssa.IndexAddr, *ssa.MakeMap,
			*ssa.MakeChan, *ssa.MakeSlice:
			return no
		case *ssa.Call:
			if engine.SSAFuncIs(x.Call.StaticCallee(), "errors.New", "fmt.Errorf") {
				return no
			}
			if slices.ContainsFunc(completeReads(x), func(err ssa.Value) bool { return d.isNil(d.term(err)) == yes }) {
				return yes
			}
		}
		if engine.IsAlwaysNil(info.key.v) {
			return yes
		}
	}
	if f := d.get(t); f.truth != unknown {
		return f.truth
	}
	if length, ok := d.byKey[termKey{op: opLen, a: t}]; ok && len(d.numbers(length).and(numbers{{0, 0}})) == 0 {
		return no
	}
	return unknown
}

// completeReads returns the errors of the calls that read all data of a gzip.Reader, if call closes it. Close only gives the error of an
// earlier read, thus its error is nil if one of them is nil:
//
//	_, err = io.Copy(&buf, gz)
//	closeErr := gz.Close()
//	if err != nil {
//		return err
//	}
//	if closeErr != nil { // no run gets here
func completeReads(call *ssa.Call) (errs []ssa.Value) {
	if !engine.SSAFuncIs(call.Call.StaticCallee(), "(*compress/gzip.Reader).Close") {
		return nil
	}
	for _, ref := range *call.Call.Args[0].Referrers() {
		switch x := ref.(type) {
		case *ssa.Call:
			if engine.SSAFuncIs(x.Call.StaticCallee(), "(*compress/gzip.Reader).Reset") {
				return nil // the code can read other data after this
			}
		case *ssa.MakeInterface:
			for _, use := range *x.Referrers() {
				read, ok := use.(*ssa.Call)
				if !ok || !engine.SSAFuncIs(read.Call.StaticCallee(), "io.Copy", "io.ReadAll", "io/ioutil.ReadAll") {
					continue
				}
				for _, result := range *read.Referrers() {
					if err, ok := result.(*ssa.Extract); ok && err.Index == 1 {
						errs = append(errs, err)
					}
				}
			}
		}
	}
	return errs
}

// learn adds that the condition with the question q is holds. It returns false if this is not possible.
func (d *draft) learn(q question, holds bool) bool {
	if a := d.answer(q); a != unknown {
		return a == answerOf(holds)
	}
	t, holds := q.about, holds != q.inverse
	switch q.ask {
	case asksTruth:
		d.update(t, func(f *fact) { f.truth = answerOf(holds) })
		switch key := d.terms[t].key; key.op {
		case opIs, opAs, opKind:
			if holds && !d.canFindNil(key) {
				return d.learn(question{ask: asksNil, about: key.a}, false)
			}
		case opEqual:
			// The other one is a package variable with an error, or a value that is not nil.
			if holds && d.isNil(key.b) == no {
				return d.learn(question{ask: asksNil, about: key.a}, false)
			}
		}
	case asksNil:
		for other, f := range d.facts.all() {
			if key := d.terms[other].key; holds && f.truth == yes && key.a == t && (key.op == opIs || key.op == opAs || key.op == opKind) && !d.canFindNil(key) {
				return false
			}
		}
		d.update(t, func(f *fact) { f.truth = answerOf(holds) })
		if length, ok := d.byKey[termKey{op: opLen, a: t}]; ok && holds {
			return d.learn(question{ask: asksNumber, about: length, nums: numbers{{0, 0}}}, true)
		}
		if count, data := countOf(d.terms[t].key.v); holds && count != nil {
			if length, ok := d.length(data); ok {
				return d.learn(d.compareNumbers(token.EQL, d.term(count), length, nil), true)
			}
		}
	case asksNumber:
		nums := q.nums
		if !holds {
			nums = nums.others()
		}
		if nums = d.numbers(t).and(nums); len(nums) <= maxSpans {
			d.update(t, func(f *fact) { f.nums = nums })
		} else {
			d.update(t, func(f *fact) { f.marked = true })
		}
	case asksEqual:
		d.update(t, func(f *fact) {
			if holds {
				f.text, f.not = q.text, nil
			} else {
				f.not = append(slices.Clone(f.not), q.text)
				slices.Sort(f.not)
			}
		})
	}
	return d.learnArguments(t) && d.fitsHelpers()
}

// learnArguments adds what the result of a helper function tells about its arguments: a bool that the way knows, or an error that is nil or
// not nil. If the helper cannot give this result for an argument that is nil, the argument is not nil, and the reverse:
//
//	func isOpen(f *os.File) bool { return f != nil }
//
// A result that the code of the helper does not decide is possible, and thus tells nothing. t is the term of the result. The function returns
// false if no run has this result.
func (d *draft) learnArguments(t int) bool {
	call, result := d.helperResult(t)
	if call == nil {
		return true
	}
	fn := call.Call.StaticCallee()
	for i, arg := range call.Call.Args {
		if i >= len(fn.Params) || !comparesWithNil(fn.Params[i]) || d.isNil(d.term(arg)) != unknown {
			continue
		}
		p := fn.Params[i]
		known := d.argumentsOf(call)
		for _, isNil := range []bool{true, false} {
			known[p] = []comparison{{p, nil, isNil}}
			if canGive(fn, result, known) {
				continue
			}
			if !d.learn(question{ask: asksNil, about: d.term(arg)}, !isNil) {
				return false
			}
			break
		}
	}
	return true
}

// fitsHelpers reports whether the helper functions of the conditions can give the results that the way knows, with the arguments
// that it knows.
func (d *draft) fitsHelpers() bool {
	for t := range d.facts.all() {
		call, result := d.helperResult(t)
		if call == nil {
			continue
		}
		if known := d.argumentsOf(call); len(known) > 0 && !canGive(call.Call.StaticCallee(), result, known) {
			return false
		}
	}
	return true
}

// helperResult returns the call of a helper function with the result t, and what the way knows about this result. call is nil if t is no such
// result, if the way knows nothing about it, or if the code of the helper does not tell its results.
func (d *draft) helperResult(t int) (call *ssa.Call, result wanted) {
	call, ok := d.terms[t].key.v.(*ssa.Call)
	if op := d.terms[t].key.op; !ok || op != opValue && op != opAnswer {
		return nil, wanted{}
	}
	f, _ := d.facts.get(t)
	fn := call.Call.StaticCallee()
	if f.truth == unknown || fn == nil || len(fn.Blocks) == 0 || fn.Recover != nil {
		return nil, wanted{}
	}
	return call, wanted{isBool: isBool(call.Type()), value: f.truth == yes}
}

// argumentsOf returns what the way knows about the arguments of call as comparisons of the parameters.
func (d *draft) argumentsOf(call *ssa.Call) map[ssa.Value][]comparison {
	known := make(map[ssa.Value][]comparison)
	params := call.Call.StaticCallee().Params
	for i, arg := range call.Call.Args {
		if i >= len(params) {
			break
		}
		about := d.comparisons(d.term(arg), params[i])
		if isNil := d.isNil(d.term(arg)); isNil != unknown && comparesWithNil(params[i]) {
			about = append(about, comparison{params[i], nil, isNil == yes})
		}
		if len(about) > 0 {
			known[params[i]] = about
		}
	}
	return known
}

// comparisons returns what the way knows about t as comparisons of the parameter p.
func (d *draft) comparisons(t int, p *ssa.Parameter) []comparison {
	var out []comparison
	if value := d.terms[t].value; value != nil {
		return []comparison{{p, value, true}}
	}
	f := d.get(t)
	if f.text != 0 {
		return []comparison{{p, d.terms[f.text].value, true}}
	}
	for _, other := range f.not {
		out = append(out, comparison{p, d.terms[other].value, false})
	}
	if n, ok := f.nums.one(); ok {
		return []comparison{{p, constant.MakeInt64(n), true}}
	}
	return out
}

// mark notes the values that the condition with the question q examines in a way that learn does not keep.
func (d *draft) mark(q question) {
	if q.known != unknown {
		return
	}
	info := d.terms[q.about]
	kept := []int{q.about}
	switch info.key.op {
	case opIs, opAs, opKind, opStatus, opRequest:
		kept = append(kept, info.key.a)
	case opLen:
		kept = append(kept, info.key.a)
	case opEqual:
		if d.terms[info.key.b].key.op == opError {
			kept = append(kept, info.key.a)
		}
	}
	note := func(t int) {
		if op := d.terms[t].key.op; op != opConst && op != opError && !slices.Contains(kept, t) {
			d.update(t, func(f *fact) { f.marked = true })
		}
	}
	for _, i := range info.leaves {
		leaf := d.values[i]
		if part := d.part(i); !d.isRequest(part) || d.usesRequest(q.about) {
			note(part)
		}
		if load, ok := leaf.(*ssa.UnOp); ok {
			if variable, ok := variableOf(load); ok {
				for _, err := range errorsBehind(variable) {
					note(d.term(err))
				}
			}
		}
	}
	for _, i := range info.leaves {
		results := []ssa.Value{d.values[i]}
		if variable, ok := d.values[i].(*ssa.Alloc); ok {
			results = storedTo(variable)
		}
		for _, v := range results {
			// The number that a method such as Read gives does not tell if there is an error. See the documentation of io.Reader.
			if result, ok := v.(*ssa.Extract); ok && !(q.ask == asksNumber && givesCount(result)) {
				d.markErrors(result)
			}
		}
	}
}

// givesCount reports whether result is the first result, a number, of a function without source here, and does not tell if there is an error.
// A function that writes, or that reads a given number of bytes, gives an error exactly if the number is too small.
func givesCount(result *ssa.Extract) bool {
	call, ok := result.Tuple.(*ssa.Call)
	if !ok || result.Index != 0 || !isInteger(result.Type()) {
		return false
	}
	name := engine.CalleeOf(&call.Call)
	if name == nil || strings.HasPrefix(name.Name(), "Write") || engine.FuncIs(name, "io.ReadFull", "io.ReadAtLeast", "io.CopyN") {
		return false
	}
	return call.Call.IsInvoke() || fromStandard(call.Call.StaticCallee())
}

// countOf returns the number that a call gives together with the error err, and the data whose length this number surely is if err is nil:
//
//	n, err := f.ReadAt(buf, 0)
//	if err != nil {
//		return err
//	}
//	if n < len(buf) { // no run gets here
//
// The documentation of io.ReaderAt, io.Writer, io.WriterAt, and io.ReadFull tells this. A method of a different interface possibly does not
// follow it.
func countOf(err ssa.Value) (count *ssa.Extract, data ssa.Value) {
	last, ok := err.(*ssa.Extract)
	if !ok || last.Index != 1 {
		return nil, nil
	}
	call, ok := last.Tuple.(*ssa.Call)
	if !ok {
		return nil, nil
	}
	callee := engine.CalleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil || !engine.IsStdlibPkg(callee.Pkg().Path()) {
		return nil, nil
	}
	args, isMethod := call.Call.Args, callee.Signature().Recv() != nil // syscall.Write can write less without an error
	switch name := callee.Name(); {
	case isMethod && (name == "ReadAt" || name == "WriteAt"):
		data = args[len(args)-2]
	case isMethod && name == "Write", engine.FuncIs(callee, "io.ReadFull"):
		data = args[len(args)-1]
	default:
		return nil, nil
	}
	for _, ref := range *call.Referrers() {
		if first, ok := ref.(*ssa.Extract); ok && first.Index == 0 && isInteger(first.Type()) {
			return first, data
		}
	}
	return nil, nil
}

// markErrors marks the errors of the call that gives result: its other results often tell if there is an error.
func (d *draft) markErrors(result *ssa.Extract) {
	call, ok := result.Tuple.(*ssa.Call)
	if !ok {
		return
	}
	for _, ref := range *call.Referrers() {
		if other, ok := ref.(*ssa.Extract); ok && other != result && isError(other.Type()) {
			d.update(d.term(other), func(f *fact) { f.marked = true })
		}
	}
}

// errorsBehind returns the errors from which a call such as errors.As(err, &target) gives variable its value.
func errorsBehind(variable *ssa.Alloc) []ssa.Value {
	var errs []ssa.Value
	for _, ref := range *variable.Referrers() {
		target, ok := ref.(*ssa.MakeInterface)
		if !ok {
			continue
		}
		for _, use := range *target.Referrers() {
			if call, ok := use.(*ssa.Call); ok {
				for _, arg := range call.Call.Args {
					if isError(arg.Type()) {
						errs = append(errs, arg)
					}
				}
			}
		}
	}
	return errs
}

// isFree reports whether no earlier condition of the way can decide the question q: the way knows all that the earlier conditions
// told about its value, and this does not relate to q.
func (d *draft) isFree(q question) bool {
	key := d.terms[q.about].key
	for _, t := range []int{q.about, key.a, key.b} {
		// The conditions about a different part of the request tell nothing about a field of the body, which the code decodes only one
		// time.
		if f, _ := d.facts.get(t); f.marked && !(t == key.a && key.op == opRequest && strings.HasPrefix(key.s, partBody)) {
			return false
		}
	}
	if key.op != opIs && key.op != opAs && key.op != opKind && (key.op != opEqual || d.terms[key.b].key.op != opError) {
		return true
	}
	for t, f := range d.facts.all() {
		other := d.terms[t].key
		if other.a != key.a || other.op != opIs && other.op != opAs && other.op != opKind && other.op != opEqual || f.truth == unknown {
			continue
		}
		// Two different errors can exclude each other, one can contain the other one, and two variables can have one error.
		if f.truth == yes || other.op == opKind || key.op == opKind || other.op != opAs && key.op != opAs && !d.differ(other.b, key.b) {
			return false
		}
	}
	return true
}

// differ reports whether two terms are surely two different errors.
func (d *draft) differ(a, b int) bool {
	return d.terms[a].key.op == opError && d.terms[b].key.op == opError && d.sameError(a, b) == no
}

// isExamined reports whether an earlier condition of the way examined the term t, or one of the values from which the code calculates
// t. Without itself, the function ignores the conditions about t.
func (d *draft) isExamined(t int, itself bool) bool {
	seen := map[int]bool{t: true}
	var partIs func(t int) bool
	examined := func(t int) bool {
		if f, ok := d.facts.get(t); ok && (f.marked || f.truth != unknown || f.nums != nil || f.text != 0 || len(f.not) > 0) {
			return true
		}
		for other := range d.facts.all() {
			if key := d.terms[other].key; key.a == t || key.b == t {
				return true
			}
		}
		return false
	}
	partIs = func(t int) bool {
		return slices.ContainsFunc(d.terms[t].leaves, func(leaf int) bool {
			part := d.part(leaf)
			if seen[part] {
				return false
			}
			seen[part] = true
			return examined(part) || partIs(part)
		})
	}
	return itself && examined(t) || partIs(t)
}
