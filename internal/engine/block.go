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
	fn := b.Parent()
	Work(fn, 1)
	if m := meterOf(fn); m != nil && len(fn.Blocks) >= 16 {
		if v, ok := m.excluded.Load(fn); ok {
			return v.([]bool)[b.Index]
		}
		excl := computeExcluded(fn)
		v, _ := m.excluded.LoadOrStore(fn, excl)
		return v.([]bool)[b.Index]
	}
	for ; b != nil; b = b.Idom() {
		if blockDirectlyExcluded(b) {
			return true
		}
	}
	return false
}

func blockDirectlyExcluded(b *ssa.BasicBlock) bool {
	if len(b.Preds) != 1 {
		return false
	}
	pred := b.Preds[0]
	return len(pred.Succs) == 2 && pred.Succs[0] != pred.Succs[1] && NeverTaken(pred, slices.Index(pred.Succs, b))
}

func computeExcluded(fn *ssa.Function) []bool {
	state := make([]uint8, len(fn.Blocks)) // 0: unknown, 1: false, 2: true
	var check func(*ssa.BasicBlock) bool
	check = func(b *ssa.BasicBlock) bool {
		if b == nil {
			return false
		}
		if s := state[b.Index]; s != 0 {
			return s == 2
		}
		if blockDirectlyExcluded(b) || check(b.Idom()) {
			state[b.Index] = 2
			return true
		}
		state[b.Index] = 1
		return false
	}
	excl := make([]bool, len(fn.Blocks))
	for _, b := range fn.Blocks {
		excl[b.Index] = check(b)
	}
	return excl
}
