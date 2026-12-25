package inspect

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Fact is what the code knows after it takes one side of a branch. If op is
// token.EQL or token.LSS, the fact is about the comparison "x op y". If not, it
// is about the bool x.
type Fact struct {
	op    token.Token
	X, Y  ssa.Value // y is nil if the fact is about a bool
	Holds bool
}

// FactAfter returns the fact that is true after a step from one block to the
// next. It returns false if the step is not one side of a branch, or if the
// branch compares floating-point numbers, which can be unordered.
func FactAfter(from, to *ssa.BasicBlock) (Fact, bool) {
	if len(from.Instrs) == 0 || len(from.Succs) != 2 || from.Succs[0] == from.Succs[1] {
		return Fact{}, false
	}
	branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
	if !ok {
		return Fact{}, false
	}
	return FactOf(branch.Cond, to == from.Succs[0])
}

// FactOf returns the fact that the bool cond has the value holds.
func FactOf(cond ssa.Value, holds bool) (Fact, bool) {
	cond, holds = engine.PeelNot(cond, holds)
	if cmp, ok := cond.(*ssa.BinOp); ok && !isFloat(cmp.X.Type()) && !isFloat(cmp.Y.Type()) {
		if (engine.IsNilConst(cmp.X) || isConstString(cmp.X, true)) && (cmp.Op == token.EQL || cmp.Op == token.NEQ) {
			return Fact{token.EQL, cmp.Y, cmp.X, holds == (cmp.Op == token.EQL)}, true
		}
		switch cmp.Op {
		case token.EQL:
			return Fact{token.EQL, cmp.X, cmp.Y, holds}, true
		case token.NEQ:
			return Fact{token.EQL, cmp.X, cmp.Y, !holds}, true
		case token.LSS:
			return Fact{token.LSS, cmp.X, cmp.Y, holds}, true
		case token.GEQ:
			return Fact{token.LSS, cmp.X, cmp.Y, !holds}, true
		case token.GTR:
			return Fact{token.LSS, cmp.Y, cmp.X, holds}, true
		case token.LEQ:
			return Fact{token.LSS, cmp.Y, cmp.X, !holds}, true
		}
	}
	return Fact{X: cond, Holds: holds}, true
}

// Mirrored returns the comparison operator with its operands swapped.
func Mirrored(op token.Token) token.Token {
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

// Negated returns the logical negation of a comparison operator.
func Negated(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GEQ
	case token.LEQ:
		return token.GTR
	case token.GTR:
		return token.LEQ
	case token.GEQ:
		return token.LSS
	case token.EQL:
		return token.NEQ
	case token.NEQ:
		return token.EQL
	}
	return op
}

func isFloat(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsFloat != 0
}

// Contradicts reports whether f and g cannot both be true.
func (f Fact) Contradicts(g Fact) bool {
	return f.Holds != g.Holds && f.sameQuestion(g)
}

// sameQuestion reports whether f and g are about the same comparison or bool.
func (f Fact) sameQuestion(g Fact) bool {
	if f.op != g.op {
		return false
	}
	if f.Y == nil || g.Y == nil {
		return f.Y == g.Y && sameValue(f.X, g.X)
	}
	return sameValue(f.X, g.X) && sameValue(f.Y, g.Y) ||
		f.op == token.EQL && sameValue(f.X, g.Y) && sameValue(f.Y, g.X)
}

// IsNilCheck reports whether f is about the comparison "x == nil".
func (f Fact) IsNilCheck() bool {
	return f.op == token.EQL && engine.IsNilConst(f.Y)
}

// isZeroCheck reports whether f is about the comparison of x with nil or with the
// empty string.
func (f Fact) isZeroCheck() bool {
	return f.op == token.EQL && (engine.IsNilConst(f.Y) || isConstString(f.Y, true))
}

// isConstString reports whether v is a constant string that is empty, or that is not.
func isConstString(v ssa.Value, empty bool) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && k.Value.Kind() == constant.String && (constant.StringVal(k.Value) == "") == empty
}

// truthOf returns the fact that is true if v is true, nil, or the empty string. It
// returns false if v can be none of them.
func truthOf(v ssa.Value) (Fact, bool) {
	if IsBasic(v.Type(), types.IsBoolean) {
		return FactOf(v, true)
	}
	if IsBasic(v.Type(), types.IsString) {
		return Fact{op: token.EQL, X: v, Y: ssa.NewConst(constant.MakeString(""), v.Type()), Holds: true}, true
	}
	switch v.Type().Underlying().(type) {
	case *types.Pointer, *types.Interface:
		return Fact{op: token.EQL, X: v, Y: ssa.NewConst(nil, v.Type()), Holds: true}, true
	}
	return Fact{}, false
}

// PhiFacts holds what a path knows about each phi of TestedPhis: that it is
// true, nil, or the empty string, or that it is not. It is comparable, and is thus a part of the
// state of a path.
type PhiFacts struct{ yes, no uint32 }

const maxTestedPhis = 32

func (p PhiFacts) forget(i int) PhiFacts {
	return PhiFacts{p.yes &^ (1 << i), p.no &^ (1 << i)}
}

func (p PhiFacts) learn(i int, truth bool) PhiFacts {
	if truth {
		p.yes |= 1 << i
	} else {
		p.no |= 1 << i
	}
	return p
}

// LearnAtStep returns what a path knows about the tested phis after the step e. The
// function answer tells what the path knows before the step. If paths meet, the
// answer is that of the first one.
func LearnAtStep(phis PhiFacts, tested []testedPhi, e Edge, answer func(Fact) (holds, known bool)) PhiFacts {
	after, branches := FactAfter(e[0], e[1])
	next := phis
	for i, t := range tested {
		phi := t.phi
		if !t.live[e[1].Index] {
			next = next.forget(i)
			continue
		}
		if phi.Block() != e[1] {
			continue
		}
		next = next.forget(i)
		f, ok := truthOf(phi.Edges[slices.Index(e[1].Preds, e[0])])
		if !ok || e[0].Succs[0] == e[0].Succs[len(e[0].Succs)-1] && len(e[0].Succs) > 1 {
			continue
		}
		holds, known := after.Holds, branches && after.sameQuestion(f)
		if !known {
			holds, known = answer(f)
		}
		if known {
			next = next.learn(i, holds == f.Holds)
		}
	}
	return next
}

// TestedPhis returns the phis that a branch of fn compares with nil or the empty
// string, or uses as a bool, and the phis that give them a value. A path that knows which edge set
// such a phi knows which side of the branch comes next:
//
//	if err == nil {
//		err = f.Close()
//	}
//	if err != nil { ... } // f can be open
func TestedPhis(fn *ssa.Function) []testedPhi {
	var phis []testedPhi
	// use records that the fact f, which a branch in b or a phi after b uses, can
	// be about a phi.
	use := func(f Fact, b *ssa.BasicBlock) {
		phi, ok := f.X.(*ssa.Phi)
		if !ok || f.Y != nil && !f.isZeroCheck() {
			return
		}
		i := slices.IndexFunc(phis, func(t testedPhi) bool { return t.phi == phi })
		if i < 0 {
			if len(phis) == maxTestedPhis {
				return
			}
			i = len(phis)
			phis = append(phis, testedPhi{phi, make([]bool, len(fn.Blocks))})
		}
		for work := []*ssa.BasicBlock{b}; len(work) > 0; {
			b := work[len(work)-1]
			work = work[:len(work)-1]
			if !phis[i].live[b.Index] {
				phis[i].live[b.Index] = true
				work = append(work, b.Preds...)
			}
		}
	}
	for _, b := range fn.Blocks {
		if len(b.Succs) == 2 {
			if f, ok := FactAfter(b, b.Succs[0]); ok {
				use(f, b)
			}
		}
	}
	for i := 0; i < len(phis); i++ {
		phi := phis[i].phi
		for j, v := range phi.Edges {
			if f, ok := truthOf(v); ok {
				use(f, phi.Block().Preds[j])
			}
		}
	}
	return phis
}

// testedPhi is a phi whose value a branch examines.
type testedPhi struct {
	phi *ssa.Phi
	// live holds, by block index, the blocks from which the function can get to
	// such a branch. After them, the value is of no interest, and paths that differ
	// only in it are the same.
	live []bool
}

// Answer returns whether the comparison or bool of f is true, without regard to
// f.holds, if its operands or the known phis tell.
func (f Fact) Answer(phis PhiFacts, tested []testedPhi) (holds, known bool) {
	if f.Y != nil && !f.isZeroCheck() {
		return false, false
	}
	switch x := f.X.(type) {
	case *ssa.Const:
		if f.Y == nil {
			return BoolConstVal(x)
		}
		return x.IsNil() || isConstString(x, true), true
	case *ssa.BinOp:
		return false, isNotEmpty(x)
	case *ssa.UnOp:
		flag, ok := x.X.(*ssa.Global)
		return false, f.Y == nil && ok && x.Op == token.MUL && engine.NamesTest(flag.Name())
	case *ssa.Phi:
		if i := slices.IndexFunc(tested, func(t testedPhi) bool { return t.phi == x }); i >= 0 {
			return phis.yes&(1<<i) != 0, (phis.yes|phis.no)&(1<<i) != 0
		}
	case *ssa.MakeInterface, *ssa.Alloc, *ssa.MakeClosure, *ssa.Function, *ssa.Global, *ssa.FieldAddr:
		return false, f.Y != nil
	case *ssa.Call:
		if callee := x.Call.StaticCallee(); callee != nil && f.Y != nil {
			switch callee.RelString(nil) {
			case "errors.New", "fmt.Errorf":
				return false, true
			}
		}
	}
	if f.Y != nil && IsAlwaysNil(f.X) {
		return true, true
	}
	return false, false
}

// isNotEmpty reports whether v is a string with a constant part, such as "a" + b + c.
func isNotEmpty(v ssa.Value) bool {
	if sum, ok := v.(*ssa.BinOp); ok && sum.Op == token.ADD {
		return isNotEmpty(sum.X) || isNotEmpty(sum.Y)
	}
	return isConstString(v, false)
}

// IsAlwaysNil reports whether v is the last result of a call of a function that always gives
// nil for it. Generated code has such functions, for example a validation with nothing to
// examine. A function also has such an error if it only satisfies an interface.
func IsAlwaysNil(v ssa.Value) bool {
	call, _ := v.(*ssa.Call)
	if result, ok := v.(*ssa.Extract); ok {
		if result.Index != result.Tuple.Type().(*types.Tuple).Len()-1 {
			return false
		}
		call, _ = result.Tuple.(*ssa.Call)
	}
	if call == nil {
		return false
	}
	callee := call.Call.StaticCallee()
	return callee != nil && lastIsNil(callee)
}

// lastIsNil reports whether each return of fn gives the constant nil as its last result.
func lastIsNil(fn *ssa.Function) bool {
	returns := false
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			if len(ret.Results) == 0 || !engine.IsNilConst(ret.Results[len(ret.Results)-1]) {
				return false
			}
			returns = true
		}
	}
	return returns
}

// implied returns a fact about the last operand of "a || b" or "a && b", if f
// tells its value:
//
//	either := a || b
//	if !either { ... } // b is false
func (f Fact) implied() (Fact, bool) {
	phi, ok := f.X.(*ssa.Phi)
	if !ok || f.Y != nil {
		return Fact{}, false
	}
	// The other operands end the evaluation with a constant.
	var last ssa.Value
	for _, v := range phi.Edges {
		if known, ok := BoolConstVal(v); ok {
			if known == f.Holds {
				return Fact{}, false
			}
		} else if last != nil {
			return Fact{}, false
		} else {
			last = v
		}
	}
	if last == nil {
		return Fact{}, false
	}
	return FactOf(last, f.Holds)
}

// operands returns the values that decide the fact. For a call that only
// examines its arguments, these are the arguments. A variable that never changes
// is not included.
func (f Fact) operands() []ssa.Value {
	var out []ssa.Value
	for _, v := range []ssa.Value{f.X, f.Y} {
		if _, _, ok := unchangedVariable(v); ok || sentinelError(v) != nil {
			continue
		}
		if call, ok := v.(*ssa.Call); ok && examinesArguments(call) {
			out = append(out, call.Call.Args...)
		} else if v != nil {
			out = append(out, v)
		}
	}
	return out
}

// newIn reports whether b gives a new value to an operand of the fact.
func (f Fact) newIn(b *ssa.BasicBlock) bool {
	for _, v := range f.operands() {
		if def, ok := v.(ssa.Instruction); ok && def.Block() == b {
			return true
		}
	}
	return false
}

// Fixed reports whether the operands of the fact keep one value while the
// function runs. An operand that a loop calculates again does not.
func (f Fact) Fixed() bool {
	for _, v := range f.operands() {
		if def, ok := v.(ssa.Instruction); ok && Repeats(def) {
			return false
		}
	}
	return true
}

// sameValue reports whether a and b are always equal: the same value, equal
// constants, two loads of a variable that does not change, or two calls that
// examine the same arguments.
func sameValue(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	switch a := a.(type) {
	case *ssa.Const:
		b, ok := b.(*ssa.Const)
		if !ok || !types.Identical(a.Type(), b.Type()) {
			return false
		}
		if a.Value == nil || b.Value == nil {
			return a.Value == nil && b.Value == nil
		}
		return constant.Compare(a.Value, token.EQL, b.Value)
	case *ssa.UnOp:
		if sentinel := sentinelError(a); sentinel != nil {
			return sentinel == sentinelError(b)
		}
		x, xFields, ok := unchangedVariable(a)
		y, yFields, ok2 := unchangedVariable(b)
		return ok && ok2 && x == y && slices.Equal(xFields, yFields)
	case *ssa.Call:
		b, ok := b.(*ssa.Call)
		if !ok || !examinesArguments(a) || a.Call.StaticCallee() != b.Call.StaticCallee() {
			return false
		}
		for i, arg := range a.Call.Args {
			if _, nested := arg.(*ssa.Call); arg != b.Call.Args[i] && (nested || !sameValue(arg, b.Call.Args[i])) {
				return false
			}
		}
		return true
	}
	return false
}

// statusTest is a comparison of the status of an HTTP response with a constant. Code
// that gets a response does not change its status, so two equal tests have one result.
type statusTest struct {
	resp    ssa.Value
	op      token.Token
	number  string
	divisor string // such as "100" for resp.StatusCode/100 == 2, or ""
	right   bool   // the status is the right operand of an operator with an order
}

// statusTest returns the comparison of f, if it examines the status of a response.
func (f Fact) statusTest() (statusTest, bool) {
	if f.Y == nil {
		return statusTest{}, false
	}
	t := statusTest{op: f.op}
	status, number := f.X, f.Y
	if _, ok := status.(*ssa.Const); ok {
		status, number = number, status
		t.right = f.op != token.EQL
	}
	if quotient, ok := status.(*ssa.BinOp); ok && quotient.Op == token.QUO {
		divisor, ok := quotient.Y.(*ssa.Const)
		if !ok {
			return statusTest{}, false
		}
		status, t.divisor = quotient.X, divisor.Name()
	}
	load, ok := status.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return statusTest{}, false
	}
	field, ok := load.X.(*ssa.FieldAddr)
	if !ok || !engine.TypeIs(field.X.Type(), "*net/http.Response") {
		return statusTest{}, false
	}
	variable, ok := engine.FieldVar(field)
	constant, isConst := number.(*ssa.Const)
	if !ok || !isConst || variable.Name() != "StatusCode" {
		return statusTest{}, false
	}
	t.resp, t.number = field.X, constant.Name()
	return t, true
}

// sentinelError returns the package variable that v is loaded from, if it is a sentinel
// error, such as io.EOF, or nil. By convention, code does not change such a variable. The
// name shows a sentinel of another package. A variable of this package must also get its
// value in its declaration, because a variable without a value is nil.
func sentinelError(v ssa.Value) *ssa.Global {
	global := ErrorGlobal(v)
	if global == nil || !strings.HasPrefix(strings.ToLower(global.Name()), "err") && global.Name() != "EOF" {
		return nil
	}
	return global
}

// ErrorGlobal returns the package variable of type error that v is loaded from, or nil. It
// ignores a variable of the same package that has no value in its declaration.
func ErrorGlobal(v ssa.Value) *ssa.Global {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL || !types.Identical(load.Type(), types.Universe.Lookup("error").Type()) {
		return nil
	}
	global, _ := load.X.(*ssa.Global)
	if global == nil || global.Pkg == load.Parent().Pkg && !declaredWithValue(global) {
		return nil
	}
	return global
}

// declaredWithValue reports whether the declaration of a package variable gives it a
// value that is not nil.
func declaredWithValue(global *ssa.Global) bool {
	return slices.ContainsFunc(global.Pkg.Func("init").Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			return ok && store.Addr == global && !engine.IsNilConst(store.Val)
		})
	})
}

// unchangedVariable returns the local variable, and the path of fields in it, that
// v is loaded from. It returns false if the variable can get another value: the
// function must store to it one time, before the load, and must not give its
// address to other code. A closure that only reads the variable is correct.
func unchangedVariable(v ssa.Value) (*ssa.Alloc, []int, bool) {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil, nil, false
	}
	var fields []int
	addr := load.X
	for {
		field, ok := addr.(*ssa.FieldAddr)
		if !ok {
			break
		}
		fields = append(fields, field.Field)
		addr = field.X
	}
	variable, ok := addr.(*ssa.Alloc)
	if !ok {
		return nil, nil, false
	}
	var store *ssa.Store
	for _, ref := range *variable.Referrers() {
		if s, ok := ref.(*ssa.Store); ok && s.Addr == variable && store == nil {
			store = s
		} else if closure, ok := ref.(*ssa.MakeClosure); ok && OnlyReads(closure, variable) {
			continue
		} else if !OnlyLoads(ref) {
			return nil, nil, false
		}
	}
	if store == nil || !engine.Dominates(store, load) || Repeats(store) {
		return nil, nil, false
	}
	return variable, fields, true
}

// changingVariable returns the local variable that v is loaded from, if it can get
// more than one value. A closure that captures a variable keeps it in memory:
//
//	defer func() { log(err) }()
//	f, err := os.Open(name) // stores to err
//	if err != nil { ... }   // loads err
func changingVariable(v ssa.Value) (*ssa.UnOp, *ssa.Alloc, bool) {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil, nil, false
	}
	variable, ok := load.X.(*ssa.Alloc)
	if !ok {
		return nil, nil, false
	}
	_, _, unchanged := unchangedVariable(v)
	return load, variable, !unchanged
}

// ChangesOf returns a function that reports whether an instruction can give the
// variable a new value: a store, or, if other code has the address of the variable, a
// call or an operation that waits for another goroutine. A closure that only a defer statement uses does not run before the
// function returns.
func ChangesOf(variable *ssa.Alloc) func(ssa.Instruction) bool {
	private := true
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			private = private && x.Val != variable
		case *ssa.MakeClosure:
			private = private && (OnlyDeferred(x) || OnlyReads(x, variable))
		default:
			private = private && OnlyLoads(ref)
		}
	}
	return func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Store:
			return x.Addr == variable
		case *ssa.Call:
			_, builtin := x.Call.Value.(*ssa.Builtin)
			return !private && !builtin
		case *ssa.Select, *ssa.Send:
			return !private
		case *ssa.UnOp:
			return !private && x.Op == token.ARROW
		case *ssa.RunDefers:
			return true
		}
		return false
	}
}

// OnlyDeferred reports whether only defer statements use the closure.
func OnlyDeferred(closure *ssa.MakeClosure) bool {
	return !slices.ContainsFunc(*closure.Referrers(), func(ref ssa.Instruction) bool {
		switch ref.(type) {
		case *ssa.Defer, *ssa.DebugRef:
			return false
		}
		return true
	})
}

// OnlyReads reports whether the closure only loads the variable that it captures.
func OnlyReads(closure *ssa.MakeClosure, variable *ssa.Alloc) bool {
	for i, captured := range closure.Bindings {
		if captured != variable {
			continue
		}
		uses := *closure.Fn.(*ssa.Function).FreeVars[i].Referrers()
		if slices.ContainsFunc(uses, func(ref ssa.Instruction) bool { return !OnlyLoads(ref) }) {
			return false
		}
	}
	return true
}

// lastChange returns the last of the instructions that changes reports, or nil.
func lastChange(instrs []ssa.Instruction, changes func(ssa.Instruction) bool) ssa.Instruction {
	for _, instr := range slices.Backward(instrs) {
		if changes(instr) {
			return instr
		}
	}
	return nil
}

// examinesLast reports whether f, the fact after a branch at the end of b, is
// about the value that the variable has at the end of b.
func (f Fact) examinesLast(variable *ssa.Alloc, b *ssa.BasicBlock, changes func(ssa.Instruction) bool) bool {
	load, ok := f.X.(*ssa.UnOp)
	if !ok || load.Op != token.MUL || load.X != variable || load.Block() != b {
		return false
	}
	after := b.Instrs[slices.Index(b.Instrs, ssa.Instruction(load)):]
	return lastChange(after, changes) == nil
}

// OnlyLoads reports whether ref, which uses the address of a variable, only loads
// the variable or a field of it.
func OnlyLoads(ref ssa.Instruction) bool {
	switch x := ref.(type) {
	case *ssa.UnOp, *ssa.DebugRef:
		return true
	case *ssa.FieldAddr:
		return !slices.ContainsFunc(*x.Referrers(), func(r ssa.Instruction) bool { return !OnlyLoads(r) })
	}
	return false
}

// examinesArguments reports whether a call is a question about its arguments,
// such as isArchive(path): a function that gets only strings, numbers, and
// bools, and returns a bool. Such a function is taken to give the same answer
// each time.
func examinesArguments(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil || len(call.Call.Args) == 0 || len(callee.FreeVars) > 0 || !IsBasic(call.Type(), types.IsBoolean) {
		return false
	}
	for _, arg := range call.Call.Args {
		if !IsBasic(arg.Type(), types.IsBoolean|types.IsNumeric|types.IsString) {
			return false
		}
	}
	return true
}

// factsBefore returns the facts after each side of each branch that instr can
// come after.
func factsBefore(instr ssa.Instruction) []Fact {
	var out []Fact
	seen := map[*ssa.BasicBlock]bool{}
	for work := slices.Clone(instr.Block().Preds); len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] {
			continue
		}
		seen[b] = true
		work = append(work, b.Preds...)
		for _, succ := range b.Succs {
			for f, ok := FactAfter(b, succ); ok; f, ok = f.implied() {
				out = append(out, f)
			}
		}
	}
	return out
}

// possibleBefore reports whether the function can get to instr if the facts are
// true. The operands of each fact must be fixed.
func possibleBefore(instr ssa.Instruction, facts []Fact) bool {
	entry := instr.Parent().Blocks[0]
	seen := map[*ssa.BasicBlock]bool{entry: true}
	for work := []*ssa.BasicBlock{entry}; len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if b == instr.Block() {
			return true
		}
	next:
		for _, succ := range b.Succs {
			if seen[succ] {
				continue
			}
			for after, ok := FactAfter(b, succ); ok; after, ok = after.implied() {
				for _, f := range facts {
					if f.Contradicts(after) {
						continue next
					}
				}
			}
			seen[succ] = true
			work = append(work, succ)
		}
	}
	return false
}

// loopsThatStart returns the headers of the loops that execute instr in each
// iteration and that do not contain outside. A loop that starts goroutines, one
// for each worker, is written to have an iteration.
func loopsThatStart(instr, outside ssa.Instruction) []*ssa.BasicBlock {
	var headers []*ssa.BasicBlock
	for h := instr.Block(); h != nil; h = h.Idom() {
		if h.Dominates(outside.Block()) {
			break
		}
		for _, p := range h.Preds {
			if instr.Block().Dominates(p) {
				headers = append(headers, h)
				break
			}
		}
	}
	return headers
}
