package engine

import (
	"go/token"
	"iter"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// AnyInstr reports whether any instruction in fn satisfies match.
func AnyInstr(fn *ssa.Function, match func(ssa.Instruction) bool) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool { return slices.ContainsFunc(b.Instrs, match) })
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
		instrs := a.Block().Instrs
		return slices.Index(instrs, a) < slices.Index(instrs, b)
	}
	return a.Block().Dominates(b.Block())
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

// Conditions calls visit for each if statement that has one known result
// whenever instr runs, because instr is in one branch of it. holds is that
// result.
func Conditions(instr ssa.Instruction, visit func(branch *ssa.If, holds bool)) {
	VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		visit(branch, holds)
		return true
	})
}

// VisitConditions is like Conditions, but stops early if yield returns false.
func VisitConditions(instr ssa.Instruction, yield func(branch *ssa.If, holds bool) bool) {
	for b := instr.Block(); b != nil; b = b.Idom() {
		if len(b.Preds) != 1 {
			continue
		}
		pred := b.Preds[0]
		branch, ok := lastInstr(pred).(*ssa.If)
		if ok && pred.Succs[0] != pred.Succs[1] {
			if !yield(branch, pred.Succs[0] == b) {
				return
			}
		}
	}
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
// block of ret assigns.
func ReturnedValue(ret *ssa.Return, i int) ssa.Value {
	v := ret.Results[i]
	if load, ok := v.(*ssa.UnOp); ok && load.Block() == ret.Block() {
		return LastValue(load)
	}
	return v
}

// LastValue returns the value that v loads, if the block of v stores this
// value before the load. Otherwise, it returns v.
func LastValue(v ssa.Value) ssa.Value {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return v
	}
	for _, instr := range load.Block().Instrs {
		if instr == ssa.Instruction(load) {
			break
		}
		if store, ok := instr.(*ssa.Store); ok && store.Addr == load.X {
			v = store.Val
		}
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

// FuncValue returns the function behind a function literal or function name, or nil.
func FuncValue(v ssa.Value) *ssa.Function {
	switch x := v.(type) {
	case *ssa.Function:
		return x
	case *ssa.MakeClosure:
		fn, _ := x.Fn.(*ssa.Function)
		return fn
	}
	return nil
}

// SameAddress reports whether a and b address the same variable by fields and loads.
// It does not check for a change between separate loads.
func SameAddress(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	switch x := a.(type) {
	case *ssa.FieldAddr:
		y, ok := b.(*ssa.FieldAddr)
		return ok && x.Field == y.Field && SameAddress(x.X, y.X)
	case *ssa.UnOp:
		y, ok := b.(*ssa.UnOp)
		return ok && isLoad(x) && isLoad(y) && SameAddress(x.X, y.X)
	}
	return false
}

// OnlyGo reports whether closure fn is only ever launched directly via a go
// statement (never called synchronously, deferred, stored, or passed as a value).
func OnlyGo(fn *ssa.Function) bool {
	if fn.Parent() == nil || fn.Referrers() == nil {
		return false
	}
	foundGo := false
	checkRefs := func(v ssa.Value) bool {
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.Go:
				if r.Call.Value == v {
					foundGo = true
					continue
				}
				return false
			default:
				return false
			}
		}
		return true
	}
	for _, ref := range *fn.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.MakeClosure:
			if !checkRefs(r) {
				return false
			}
		case *ssa.Go:
			if r.Call.Value == fn {
				foundGo = true
				continue
			}
			return false
		default:
			return false
		}
	}
	return foundGo
}
