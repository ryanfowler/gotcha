package engine

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Dominates reports whether every path to instruction b runs instruction a
// first. Both belong to one function.
func Dominates(a, b ssa.Instruction) bool {
	if a.Block() == b.Block() {
		instrs := a.Block().Instrs
		return slices.Index(instrs, a) < slices.Index(instrs, b)
	}
	return a.Block().Dominates(b.Block())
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
		branch, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If)
		if ok && pred.Succs[0] != pred.Succs[1] {
			if !yield(branch, pred.Succs[0] == b) {
				return
			}
		}
	}
}

// SelectedCase returns the case of a select statement whose body the edge
// enters, or nil.
func SelectedCase(from, to *ssa.BasicBlock) *ssa.SelectState {
	_, state := Selected(from, to)
	return state
}

// Selected is like SelectedCase. It also returns the select statement.
func Selected(from, to *ssa.BasicBlock) (*ssa.Select, *ssa.SelectState) {
	branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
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
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL || load.Block() != ret.Block() {
		return v
	}
	for _, instr := range ret.Block().Instrs {
		if instr == load {
			break
		}
		if store, ok := instr.(*ssa.Store); ok && store.Addr == load.X {
			v = store.Val
		}
	}
	return v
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
