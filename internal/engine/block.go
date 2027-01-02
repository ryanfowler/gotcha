package engine

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// IsNilConst reports whether v is the constant nil.
func IsNilConst(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.IsNil()
}

// lastInstr returns the last instruction of b, or nil if b is empty.
func lastInstr(b *ssa.BasicBlock) ssa.Instruction {
	if len(b.Instrs) == 0 {
		return nil
	}
	return b.Instrs[len(b.Instrs)-1]
}

// ReturnPos returns the position of the return instruction that ends b, or token.NoPos.
func ReturnPos(b *ssa.BasicBlock) token.Pos {
	if b == nil {
		return token.NoPos
	}
	if ret, ok := lastInstr(b).(*ssa.Return); ok {
		return ret.Pos()
	}
	return token.NoPos
}

// Excluded reports whether block b never runs, because the only step to it, or to a block that dominates it, is one for
// which NeverTaken is true. An example is the code for another word size:
//
//	if unsafe.Sizeof(uintptr(0)) == 4 { ... }
func Excluded(b *ssa.BasicBlock) bool {
	if b == nil {
		return false
	}
	Work(b.Parent(), 1)
	if fc := condsOf(b.Parent()); fc != nil {
		return fc[b.Index].excluded
	}
	for ; b != nil; b = b.Idom() {
		if blockDirectlyExcluded(b) {
			return true
		}
	}
	return false
}

// blockDirectlyExcluded reports whether no run takes the only edge to b.
func blockDirectlyExcluded(b *ssa.BasicBlock) bool {
	if len(b.Preds) != 1 {
		return false
	}
	pred := b.Preds[0]
	return len(pred.Succs) == 2 && pred.Succs[0] != pred.Succs[1] && NeverTaken(pred, slices.Index(pred.Succs, b))
}
