package engine

import (
	"go/constant"
	"go/token"
	"go/types"
	"iter"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// AnyInstr reports whether any instruction in fn satisfies match.
func AnyInstr(fn *ssa.Function, match func(ssa.Instruction) bool) bool {
	Work(fn, len(fn.Blocks))
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool { return slices.ContainsFunc(b.Instrs, match) })
}

// TakenAddresses calls visit for each address of a field or a package variable that instr gives to other code: other code can
// then change the variable. A load, a store, and the selection of a part do not do this.
func TakenAddresses(instr ssa.Instruction, visit func(addr ssa.Value)) {
	taken := func(v ssa.Value) {
		switch v.(type) {
		case *ssa.FieldAddr, *ssa.Global:
			visit(v)
		}
	}
	switch x := instr.(type) {
	case *ssa.UnOp, *ssa.FieldAddr, *ssa.IndexAddr, *ssa.DebugRef:
	case *ssa.Store:
		taken(x.Val)
	default:
		var buf [8]*ssa.Value
		for _, v := range instr.Operands(buf[:0]) {
			if *v != nil {
				taken(*v)
			}
		}
	}
}

// Declared returns the generic origin of fn if it is an instantiation, or fn itself.
func Declared(fn *ssa.Function) *ssa.Function {
	if fn != nil {
		if orig := fn.Origin(); orig != nil {
			return orig
		}
	}
	return fn
}

// Dominates reports whether every path to instruction b runs instruction a
// first. Both belong to one function.
func Dominates(a, b ssa.Instruction) bool {
	if a.Block() == b.Block() {
		return isEarlier(a, b)
	}
	return a.Block().Dominates(b.Block())
}

// minIndexedBlock is the number of instructions in a block above which isEarlier
// caches each instruction's index in the block for the lifetime of the package.
const minIndexedBlock = 64

// isEarlier reports whether a comes before b in the block of both.
func isEarlier(a, b ssa.Instruction) bool {
	if a == b {
		return false
	}
	blk := a.Block()
	if len(blk.Instrs) >= minIndexedBlock {
		if m := meterOf(blk.Parent()); m != nil {
			v, ok := m.instrOrder.Load(blk)
			if !ok {
				idx := make(map[ssa.Instruction]int, len(blk.Instrs))
				for i, instr := range blk.Instrs {
					idx[instr] = i
				}
				v, _ = m.instrOrder.LoadOrStore(blk, idx)
			}
			idx := v.(map[ssa.Instruction]int)
			ia, oka := idx[a]
			ib, okb := idx[b]
			return oka && okb && ia < ib
		}
	}
	for _, instr := range blk.Instrs {
		if instr == a || instr == b {
			return instr == a
		}
	}
	return false
}

// DominatesAll reports whether instr dominates every instruction in ends.
func DominatesAll[T ssa.Instruction](instr ssa.Instruction, ends []T) bool {
	for _, end := range ends {
		if !Dominates(instr, end) {
			return false
		}
	}
	return true
}

// NeverTaken reports whether block b does not go to its successor i, because the condition
// is a constant, as in if debug, or because the step is a case of a select statement whose channel is always nil.
func NeverTaken(b *ssa.BasicBlock, i int) bool {
	branch, ok := lastInstr(b).(*ssa.If)
	if !ok {
		return false
	}
	if state := SelectedCase(b, b.Succs[i]); state != nil && IsNilConst(state.Chan) {
		return true
	}
	cond, ok := branch.Cond.(*ssa.Const)
	return ok && cond.Value != nil && constant.BoolVal(cond.Value) == (i == 1)
}

// Conditions calls visit for each if statement that has one known result
// whenever instr runs, because instr is in one branch of it. holds is that
// result.
func Conditions(instr ssa.Instruction, visit func(branch *ssa.If, holds bool)) {
	VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		visit(branch, holds)
		return true
	})
}

// blockCond holds the entry condition of a basic block, whether it is excluded,
// and the index of the nearest dominating block that has an entry condition.
type blockCond struct {
	branch   *ssa.If
	prev     int32 // -1 if no dominating block has an entry condition
	holds    bool
	excluded bool
}

// minIndexedCondsBlocks is the number of blocks from which condsOf keeps the conditions of a function.
const minIndexedCondsBlocks = 16

// condsOf returns the conditions of the blocks of fn, by the index of the block. A search through the dominators then visits only the blocks
// with a condition. It returns nil for a small function, and if no analysis of its package runs: the meter keeps the result.
func condsOf(fn *ssa.Function) []blockCond {
	if fn == nil || len(fn.Blocks) < minIndexedCondsBlocks {
		return nil
	}
	m := meterOf(fn)
	if m == nil {
		return nil
	}
	if v, ok := m.conds.Load(fn); ok {
		return v.([]blockCond)
	}
	out := make([]blockCond, len(fn.Blocks))
	done := make([]bool, len(fn.Blocks))
	var fill func(*ssa.BasicBlock)
	fill = func(b *ssa.BasicBlock) {
		if done[b.Index] {
			return
		}
		done[b.Index] = true
		prev := int32(-1)
		excl := blockDirectlyExcluded(b)
		if idom := b.Idom(); idom != nil && idom != b {
			fill(idom)
			p := &out[idom.Index]
			excl = excl || p.excluded
			if p.branch != nil {
				prev = int32(idom.Index)
			} else {
				prev = p.prev
			}
		}
		branch, holds := entryCondition(b)
		out[b.Index] = blockCond{branch: branch, prev: prev, holds: holds, excluded: excl}
	}
	for _, b := range fn.Blocks {
		fill(b)
	}
	v, _ := m.conds.LoadOrStore(fn, out)
	return v.([]blockCond)
}

// VisitConditions is like Conditions, but stops early if yield returns false.
func VisitConditions(instr ssa.Instruction, yield func(branch *ssa.If, holds bool) bool) {
	b := instr.Block()
	if b == nil {
		return
	}
	if fc := condsOf(b.Parent()); fc != nil {
		Work(b.Parent(), 1)
		for idx := int32(b.Index); idx >= 0; idx = fc[idx].prev {
			if c := &fc[idx]; c.branch != nil && !yield(c.branch, c.holds) {
				return
			}
		}
		return
	}
	visitConditions(instr, yield, entryCondition)
}

// VisitEntryConditions is like VisitConditions, but also gives a condition that has the known result only when a loop around instr starts:
//
//	if n == 2 {
//		for { // this block also comes after the end of the loop
//
// It also gives the test that a loop such as for range n has before its first iteration.
func VisitEntryConditions(instr ssa.Instruction, yield func(branch *ssa.If, holds bool) bool) {
	visitConditions(instr, yield, startCondition)
}

func visitConditions(instr ssa.Instruction, yield func(*ssa.If, bool) bool, conditionOf func(b *ssa.BasicBlock) (branch *ssa.If, holds bool)) {
	b := instr.Block()
	if b == nil {
		return
	}
	Work(b.Parent(), 1)
	for ; b != nil; b = b.Idom() {
		if branch, holds := conditionOf(b); branch != nil && !yield(branch, holds) {
			return
		}
	}
}

// entryCondition returns the if statement that has b as one of its two branches, and the result that leads to b. It returns nil if there is
// also a different way to b.
func entryCondition(b *ssa.BasicBlock) (branch *ssa.If, holds bool) {
	if len(b.Preds) != 1 {
		return nil, false
	}
	return startCondition(b)
}

// startCondition is like entryCondition, but ignores the end of a loop that starts at b: a run gets there only through b.
func startCondition(b *ssa.BasicBlock) (branch *ssa.If, holds bool) {
	var pred *ssa.BasicBlock
	for _, p := range b.Preds {
		if b.Dominates(p) {
			continue
		}
		if pred != nil {
			return nil, false
		}
		pred = p
	}
	if pred == nil {
		return nil, false
	}
	branch, ok := lastInstr(pred).(*ssa.If)
	if !ok || pred.Succs[0] == pred.Succs[1] {
		return nil, false
	}
	return branch, pred.Succs[0] == b
}

// PeelNot removes leading ! operators from cond, inverting holds for each one.
func PeelNot(cond ssa.Value, holds bool) (ssa.Value, bool) {
	for {
		un, ok := cond.(*ssa.UnOp)
		if !ok || un.Op != token.NOT {
			return cond, holds
		}
		cond, holds = un.X, !holds
	}
}

// NilTest returns the value that cond compares to nil, and whether it is nil if cond has the result holds.
func NilTest(cond ssa.Value, holds bool) (v ssa.Value, isNil, ok bool) {
	cond, holds = PeelNot(cond, holds)
	test, ok := cond.(*ssa.BinOp)
	if !ok || test.Op != token.EQL && test.Op != token.NEQ {
		return nil, false, false
	}
	isNil = holds == (test.Op == token.EQL)
	switch {
	case IsNilConst(test.Y):
		return test.X, isNil, true
	case IsNilConst(test.X):
		return test.Y, isNil, true
	}
	return nil, false, false
}

// SuccessTest returns the value that tells whether a call was successful, if cond tests such a value: a boolean value, or an error. success is
// true if the call was successful when cond has the result holds.
func SuccessTest(cond ssa.Value, holds bool) (v ssa.Value, success bool) {
	if err, isNil, ok := NilTest(cond, holds); ok {
		return err, isNil
	}
	return PeelNot(cond, holds)
}

// ResultOf returns the call that v is a result of, and the index of the result. The call is nil if v is something else.
func ResultOf(v ssa.Value) (call *ssa.Call, i int) {
	if x, ok := v.(*ssa.Extract); ok {
		v, i = x.Tuple, x.Index
	}
	call, _ = v.(*ssa.Call)
	return call, i
}

// TellsSuccess reports whether a result of type t can tell that a call was successful: it is a boolean value or an error.
func TellsSuccess(t types.Type) (isBool, isError bool) {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Kind() == types.Bool, types.Identical(t, types.Universe.Lookup("error").Type())
}

// OtherValue returns the type for which instr runs only with a value that is none of the declared constants, as in the default branch of a
// switch over all of them. It returns nil if there is no such type. The last of the numbers can be missing in the switch, because it is often
// only the number of the constants:
//
//	const (
//		red color = iota
//		green
//		numColors
//	)
func OtherValue(instr ssa.Instruction) (other *types.Named) {
	excluded := make(map[ssa.Value][]constant.Value)
	VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		cond, holds := PeelNot(branch.Cond, holds)
		test, ok := cond.(*ssa.BinOp)
		if !ok || test.Op != token.EQL && test.Op != token.NEQ || holds == (test.Op == token.EQL) {
			return true
		}
		k, isConst := test.Y.(*ssa.Const)
		named, isNamed := types.Unalias(test.X.Type()).(*types.Named)
		if isConst && isNamed && k.Value != nil {
			excluded[test.X] = append(excluded[test.X], k.Value)
			if excludesAll(named, excluded[test.X]) {
				other = named
			}
		}
		return other == nil
	})
	return other
}

// excludesAll reports whether values has each constant of the type t, or all without the last number. It must have two of them: one constant is
// often only a special value, and a type without constants does not tell which values are usual.
func excludesAll(t *types.Named, values []constant.Value) bool {
	pkg := t.Obj().Pkg()
	if len(values) < 2 || pkg == nil {
		return false
	}
	var excluded []constant.Value // the values that are constants of t
	for _, name := range pkg.Scope().Names() {
		k, ok := pkg.Scope().Lookup(name).(*types.Const)
		if !ok || !types.Identical(k.Type(), t) {
			continue
		}
		same := func(v constant.Value) bool { return constant.Compare(v, token.EQL, k.Val()) }
		switch {
		case slices.ContainsFunc(values, same):
			if !slices.ContainsFunc(excluded, same) {
				excluded = append(excluded, k.Val())
			}
		case k.Val().Kind() != constant.Int || !same(constant.MakeInt64(int64(len(values)))):
			return false
		}
	}
	return len(excluded) >= 2
}

// CaseEdge returns the CFG edge that enters case i of sel, or nil, nil if the
// dispatch has no distinct edge for that case.
func CaseEdge(sel *ssa.Select, i int) (from, to *ssa.BasicBlock) {
	for _, b := range sel.Parent().Blocks {
		if len(b.Succs) > 0 && SelectedCase(b, b.Succs[0]) == sel.States[i] {
			return b, b.Succs[0]
		}
	}
	return nil, nil
}

// SelectedCase returns the case of a select statement whose body the edge
// enters, or nil.
func SelectedCase(from, to *ssa.BasicBlock) *ssa.SelectState {
	_, state := Selected(from, to)
	return state
}

// Selected is like SelectedCase. It also returns the select statement.
func Selected(from, to *ssa.BasicBlock) (*ssa.Select, *ssa.SelectState) {
	branch, ok := lastInstr(from).(*ssa.If)
	if !ok || from.Succs[0] != to || from.Succs[1] == to {
		return nil, nil
	}
	cond, ok := branch.Cond.(*ssa.BinOp)
	if !ok || cond.Op != token.EQL {
		return nil, nil
	}
	index, ok := cond.X.(*ssa.Extract)
	if !ok || index.Index != 0 {
		return nil, nil
	}
	sel, ok := index.Tuple.(*ssa.Select)
	if !ok {
		return nil, nil
	}
	k, ok := cond.Y.(*ssa.Const)
	if !ok || k.Int64() < 0 || k.Int64() >= int64(len(sel.States)) {
		return nil, nil
	}
	return sel, sel.States[k.Int64()]
}

// Sources returns the loads and the calls that give v its value, through
// arithmetic, comparisons, and the paths that join.
func Sources(v ssa.Value) []ssa.Value {
	var out []ssa.Value
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if seen[v] {
			return
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.UnOp:
			if x.Op == token.MUL {
				out = append(out, x)
			} else {
				visit(x.X)
			}
		case *ssa.BinOp:
			visit(x.X)
			visit(x.Y)
		case *ssa.Convert:
			visit(x.X)
		case *ssa.ChangeType:
			visit(x.X)
		case *ssa.Extract:
			visit(x.Tuple)
		case *ssa.Phi:
			for _, edge := range x.Edges {
				visit(edge)
			}
		case *ssa.Call:
			out = append(out, x)
		}
	}
	visit(v)
	return out
}

// ReturnedValue returns result i of ret. A function with deferred calls
// keeps its results in variables: the value is then the last one that the
// block of ret assigns. ReturnedValue ignores the deferred calls: see
// ChangesAfterReturn.
func ReturnedValue(ret *ssa.Return, i int) ssa.Value {
	v := ret.Results[i]
	if load, ok := v.(*ssa.UnOp); ok && load.Block() == ret.Block() {
		return lastValue(load, false)
	}
	return v
}

// ChangesAfterReturn reports whether a deferred call can change the result i of the function of ret.
func ChangesAfterReturn(ret *ssa.Return, i int) bool {
	return changesResult(ret, i, func(*ssa.Store) bool { return true })
}

// ChangesReturned is ChangesAfterReturn for a run that gets to ret. A change that only follows a panic does not count.
func ChangesReturned(ret *ssa.Return, i int) bool {
	return changesResult(ret, i, func(store *ssa.Store) bool { return !isAfterPanic(store) })
}

// changesResult is ChangesAfterReturn for the stores of a closure for which counts is true.
func changesResult(ret *ssa.Return, i int, counts func(store *ssa.Store) bool) bool {
	load, ok := ret.Results[i].(*ssa.UnOp)
	if !ok {
		return false
	}
	variable, ok := load.X.(*ssa.Alloc)
	if !ok {
		return false
	}
	changes := func(ref ssa.Instruction) bool {
		store, isStore := ref.(*ssa.Store)
		return !OnlyLoads(ref) && (!isStore || counts(store))
	}
	return slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.MakeClosure:
			for i, captured := range x.Bindings {
				if captured == variable && slices.ContainsFunc(*x.Fn.(*ssa.Function).FreeVars[i].Referrers(), changes) {
					return true
				}
			}
			return false
		}
		return givesAddress(variable, ref) && defersCode(variable.Parent())
	})
}

// givesAddress reports whether instr, a use of the address addr, gives it to other code or keeps it: it is not a load, a store to addr, or
// such a use of a part.
func givesAddress(addr ssa.Value, instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.DebugRef:
		return false
	case *ssa.Store:
		return x.Val == addr
	case *ssa.UnOp:
		return x.Op != token.MUL
	case *ssa.FieldAddr, *ssa.IndexAddr:
		part := x.(ssa.Value)
		return slices.ContainsFunc(*part.Referrers(), func(use ssa.Instruction) bool { return givesAddress(part, use) })
	}
	return true
}

// defersCode reports whether fn has a deferred call that can change a variable whose address other code has. A method of the standard library
// without an argument, such as Unlock or Close of a file, does not do this.
func defersCode(fn *ssa.Function) bool {
	return AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Defer)
		if !ok {
			return false
		}
		if builtin, ok := call.Call.Value.(*ssa.Builtin); ok {
			return builtin.Name() != "close" && builtin.Name() != "delete"
		}
		callee := call.Call.StaticCallee()
		return callee == nil || callee.Signature.Recv() == nil || len(call.Call.Args) != 1 || callee.Pkg == nil || !IsStdlibPkg(callee.Pkg.Pkg.Path())
	})
}

// isAfterPanic reports whether instr runs only if a call of recover gives the value of a panic.
func isAfterPanic(instr ssa.Instruction) bool {
	found := false
	Conditions(instr, func(branch *ssa.If, holds bool) {
		cond, holds := PeelNot(branch.Cond, holds)
		test, ok := cond.(*ssa.BinOp)
		if !ok || !IsNilConst(test.Y) || holds != (test.Op == token.NEQ) {
			return
		}
		if call, ok := test.X.(*ssa.Call); ok {
			builtin, ok := call.Call.Value.(*ssa.Builtin)
			found = found || ok && builtin.Name() == "recover"
		}
	})
	return found
}

// Recovers reports whether a deferred call of fn can recover from a panic. The function can then return although it panicked. Only the
// deferred function itself can recover, and not a function that it calls. A function whose code is not known possibly does.
func Recovers(fn *ssa.Function) bool {
	if AnyInstr(fn, func(instr ssa.Instruction) bool {
		deferred, ok := instr.(*ssa.Defer)
		return ok && mayRecover(deferred)
	}) {
		return true
	}
	// A defer statement in the body of a loop over a function belongs to fn.
	return slices.ContainsFunc(fn.AnonFuncs, func(body *ssa.Function) bool {
		return body.Synthetic == "range-over-func yield" && Recovers(body)
	})
}

func mayRecover(deferred *ssa.Defer) bool {
	if _, ok := deferred.Call.Value.(*ssa.Builtin); ok {
		return false
	}
	fn := FuncValue(deferred.Call.Value)
	if fn == nil {
		return true
	}
	if len(fn.Blocks) == 0 || fn.Synthetic != "" {
		obj := Declared(fn).Object()
		return obj == nil || obj.Pkg() == nil || !IsStdlibPkg(obj.Pkg().Path())
	}
	return AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		builtin, ok := call.Call.Value.(*ssa.Builtin)
		return ok && builtin.Name() == "recover"
	})
}

// LastValue returns the value that v loads, if the block of v stores this value before the load, and nothing between them can change
// the variable. Otherwise, it returns v.
func LastValue(v ssa.Value) ssa.Value { return lastValue(v, true) }

// lastValue is LastValue. If defers is false, it ignores the deferred calls.
func lastValue(v ssa.Value, defers bool) ssa.Value {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return v
	}
	before := load.Block().Instrs[:slices.Index(load.Block().Instrs, ssa.Instruction(load))]
	for i, instr := range slices.Backward(before) {
		store, ok := instr.(*ssa.Store)
		if !ok || store.Addr != load.X {
			continue
		}
		changes := ChangesOf(load.X)
		if slices.ContainsFunc(before[i+1:], func(instr ssa.Instruction) bool {
			_, runsDefers := instr.(*ssa.RunDefers)
			return (defers || !runsDefers) && changes(instr)
		}) {
			return v
		}
		return store.Val
	}
	return v
}

// NonNilResults yields each non-nil result i returned by fn outside its recover block.
func NonNilResults(fn *ssa.Function, i int) iter.Seq2[*ssa.Return, ssa.Value] {
	return func(yield func(*ssa.Return, ssa.Value) bool) {
		for _, b := range fn.Blocks {
			if b == fn.Recover {
				continue
			}
			ret, ok := lastInstr(b).(*ssa.Return)
			if !ok || i < 0 || i >= len(ret.Results) {
				continue
			}
			v := ReturnedValue(ret, i)
			if IsNilConst(v) {
				continue
			}
			if !yield(ret, v) {
				return
			}
		}
	}
}

// NamesTest reports whether name is that of a flag that only tests set, such as isUnderTest or testing, and
// not latest.
func NamesTest(name string) bool {
	for i := 1; i < len(name); i++ {
		rest, ok := strings.CutPrefix(name[i:], "est")
		if !ok || !startsWord(name, i-1) {
			continue
		}
		for _, end := range []string{"", "s", "ing", "Mode"} {
			if after, ok := strings.CutPrefix(rest, end); ok && (after == "" || after[0] < 'a' || after[0] > 'z') {
				return true
			}
		}
	}
	return false
}

// startsWord reports whether the character t or T with the index i is the start of a word in name.
func startsWord(name string, i int) bool {
	if name[i] == 't' {
		return i == 0 || name[i-1] == '_'
	}
	return name[i] == 'T' && (i == 0 || name[i-1] < 'A' || name[i-1] > 'Z')
}

// Origin follows the copies of a value to variables that are assigned once, also
// from a closure to the function that makes it.
func Origin(v ssa.Value) ssa.Value {
	if v != nil {
		Work(v.Parent(), 1)
	}
	for range MaxSteps {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.FreeVar:
			if bound, ok := CapturedValue(x); ok {
				v = bound
				continue
			}
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if value, ok := SoleValue(x.X); ok {
					v = value
					continue
				}
			}
		}
		break
	}
	return v
}

// FreeCheck returns the instruction that reads the variable of store, if store runs only if the variable was false.
func FreeCheck(store *ssa.Store) (read ssa.Instruction) {
	field, ok := store.Addr.(*ssa.FieldAddr)
	if !ok {
		return nil
	}
	Conditions(store, func(branch *ssa.If, holds bool) {
		load, ok := branch.Cond.(*ssa.UnOp)
		if !ok || holds || load.Op != token.MUL {
			return
		}
		if from, ok := load.X.(*ssa.FieldAddr); ok && from.X == field.X && from.Field == field.Field {
			read = load
		}
	})
	return read
}

// IsTrue reports whether v is the constant true.
func IsTrue(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.Value != nil && c.Value.Kind() == constant.Bool && constant.BoolVal(c.Value)
}
