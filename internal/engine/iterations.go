package engine

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// Unlimited is the result of Iterations if the number has no known limit.
const Unlimited = 1 << 20

// manyRuns is a number of runs that no small loop has.
const manyRuns = 100

// RunsMany reports whether the loops of a function run instr many times: they have no known limit, or a large one.
func RunsMany(instr ssa.Instruction) bool { return Iterations(instr, nil) >= manyRuns }

// Iterations returns how many times the loops of a function run instr, or Unlimited if that is not known. A loop for
// whose body the function skip returns true does not count; skip can be nil.
func Iterations(instr ssa.Instruction, skip func(body map[*ssa.BasicBlock]bool) bool) int {
	n := 1
	for hdr := instr.Block(); hdr != nil; hdr = hdr.Idom() {
		if !slices.ContainsFunc(hdr.Preds, func(p *ssa.BasicBlock) bool { return hdr.Dominates(p) }) {
			continue
		}
		body, backEdges := NaturalLoop(hdr)
		if !body[instr.Block()] || skip != nil && skip(body) {
			continue
		}
		most := Unlimited
		for b := range body {
			if !slices.ContainsFunc(backEdges, func(end *ssa.BasicBlock) bool { return !b.Dominates(end) }) {
				most = min(most, limitOf(b, instr, hdr, body))
			}
		}
		n = min(n*most, Unlimited)
	}
	return n
}

// limitOf returns how many times a loop runs instr before the branch at the end of the block test
// ends the loop. It returns Unlimited if the loop does not count from one constant to another, and 1
// if it does this in steps that are not 1.
func limitOf(test *ssa.BasicBlock, instr ssa.Instruction, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) int {
	branch, ok := test.Instrs[len(test.Instrs)-1].(*ssa.If)
	if !ok || !body[test.Succs[0]] || body[test.Succs[1]] {
		return Unlimited
	}
	if next, ok := branch.Cond.(*ssa.Extract); ok {
		return entriesOf(next)
	}
	compare, ok := branch.Cond.(*ssa.BinOp)
	if !ok {
		return Unlimited
	}
	limit, ok := ConstantLen(compare.Y)
	if !ok {
		return Unlimited
	}
	first, step, ok := Counter(compare.X, hdr, body)
	if !ok {
		return Unlimited
	}
	n := int64(1)
	switch {
	case step == 1 && (compare.Op == token.LSS || compare.Op == token.NEQ):
		n = limit - first
	case step == 1 && compare.Op == token.LEQ:
		n = limit - first + 1
	case step == -1 && (compare.Op == token.GTR || compare.Op == token.NEQ):
		n = first - limit
	case step == -1 && compare.Op == token.GEQ:
		n = first - limit + 1
	}
	n = max(n, 0)
	if instr.Block().Dominates(test) {
		n++ // instr runs before the first test
	}
	return int(min(n, Unlimited))
}

// entriesOf returns the number of entries of the map literal that a range statement reads, or
// Unlimited.
func entriesOf(next *ssa.Extract) int {
	step, ok := next.Tuple.(*ssa.Next)
	if !ok {
		return Unlimited
	}
	made, ok := step.Iter.(*ssa.Range).X.(*ssa.MakeMap)
	if !ok {
		return Unlimited
	}
	n := 0
	for _, ref := range *made.Referrers() {
		switch x := ref.(type) {
		case *ssa.MapUpdate:
			if x.Block() != made.Block() {
				return Unlimited
			}
			n++
		case *ssa.Range, *ssa.DebugRef:
		default:
			return Unlimited
		}
	}
	return n
}

// Counter returns the first value of the loop variable v, and the change after each iteration. The
// loop can change the variable before it examines it, as in a loop with range. The change is 0 if
// it is not known, and ok is false if the first value is not a constant.
func Counter(v ssa.Value, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) (first, step int64, ok bool) {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		return capturedCounter(load.X, hdr, body)
	}
	phi, _ := v.(*ssa.Phi)
	next, before := v.(*ssa.BinOp)
	if before {
		phi, _ = next.X.(*ssa.Phi)
	}
	if phi == nil || phi.Block() != hdr {
		return 0, 0, false
	}
	for i, edge := range phi.Edges {
		if !body[hdr.Preds[i]] {
			if first, ok = ConstantLen(edge); !ok {
				return 0, 0, false
			}
		} else if change, isChange := edge.(*ssa.BinOp); isChange && change.X == phi {
			step = stepOf(change)
		}
	}
	if before {
		first += step
	}
	return first, step, true
}

// stepOf returns the constant that change adds to a variable, or 0.
func stepOf(change *ssa.BinOp) int64 {
	by, ok := ConstantLen(change.Y)
	switch {
	case ok && change.Op == token.ADD:
		return by
	case ok && change.Op == token.SUB:
		return -by
	}
	return 0
}

// capturedCounter is like Counter, for a loop variable that a function literal captures. Each
// iteration then has its own variable, and the last statement of the iteration copies it.
func capturedCounter(v ssa.Value, hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) (first, step int64, ok bool) {
	phi, isPhi := v.(*ssa.Phi)
	if !isPhi || phi.Block() != hdr {
		return 0, 0, false
	}
	for i, edge := range phi.Edges {
		variable, isAlloc := edge.(*ssa.Alloc)
		if !isAlloc {
			return 0, 0, false
		}
		var last ssa.Value
		for _, instr := range variable.Block().Instrs {
			if store, isStore := instr.(*ssa.Store); isStore && store.Addr == variable {
				last = store.Val
			}
		}
		if !body[hdr.Preds[i]] {
			if first, ok = ConstantLen(last); !ok {
				return 0, 0, false
			}
		} else if change, isChange := last.(*ssa.BinOp); isChange {
			if load, isLoad := change.X.(*ssa.UnOp); isLoad && load.X == variable {
				step = stepOf(change)
			}
		}
	}
	return first, step, true
}

// ConstantLen returns the value of v if it is a constant, or the length of a slice literal or of a
// slice that make gives.
func ConstantLen(v ssa.Value) (int64, bool) {
	switch x := v.(type) {
	case *ssa.Const:
		if x.Value != nil && x.Value.Kind() == constant.Int {
			return constant.Int64Val(x.Value)
		}
	case *ssa.Call:
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "len" {
			if part, ok := Origin(x.Call.Args[0]).(*ssa.Slice); ok && part.Low == nil {
				if part.High != nil {
					return ConstantLen(part.High)
				}
				if array, ok := types.Unalias(part.X.Type()).Underlying().(*types.Pointer); ok {
					if array, ok := array.Elem().Underlying().(*types.Array); ok {
						return array.Len(), true
					}
				}
			}
		}
	}
	return 0, false
}
