package engine

import (
	"go/constant"
	"go/token"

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

// Excluded reports whether a constant condition excludes block b, as in the code
// for another word size:
//
//	if unsafe.Sizeof(uintptr(0)) == 4 { ... }
func Excluded(b *ssa.BasicBlock) bool {
	for ; b != nil; b = b.Idom() {
		if len(b.Preds) != 1 {
			continue
		}
		pred := b.Preds[0]
		branch, ok := lastInstr(pred).(*ssa.If)
		if !ok || pred.Succs[0] == pred.Succs[1] {
			continue
		}
		if cond, ok := branch.Cond.(*ssa.Const); ok && cond.Value != nil && constant.BoolVal(cond.Value) != (pred.Succs[0] == b) {
			return true
		}
	}
	return false
}
