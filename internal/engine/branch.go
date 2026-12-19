package engine

import (
	"go/token"
	"slices"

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
	if !ok || load.Op != token.MUL {
		return v
	}
	for _, instr := range ret.Block().Instrs {
		if store, ok := instr.(*ssa.Store); ok && store.Addr == load.X {
			v = store.Val
		}
	}
	return v
}
