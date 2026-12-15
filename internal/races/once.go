package races

import (
	"go/constant"
	"go/token"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// once reports whether instr runs at most once in one call of its
// function, because a local flag guards it, as in
//
//	started := false
//	for {
//		if !started {
//			started = true
//			go run()
//		}
//	}
//
// The branch that leads to instr runs only while the flag is false. Each
// path from that branch through instr back to the branch sets the flag to
// true, and no code sets it to false after instr. A closure that the
// function calls can set the flag.
func (c *checker) once(instr ssa.Instruction) bool {
	if instr.Block().Index == 0 {
		return false
	}
	if res, ok := c.onceAt[instr]; ok {
		return res
	}
	res := false
	engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		// side is the successor of the branch that leads to instr.
		side := branch.Block().Succs[1]
		if holds {
			side = branch.Block().Succs[0]
		}
		cond := branch.Cond
		for {
			not, ok := cond.(*ssa.UnOp)
			if !ok || not.Op != token.NOT {
				break
			}
			cond, holds = not.X, !holds
		}
		if holds {
			return true
		}
		// fromSide reports whether a path leads from the branch, through
		// side, to b. The path ends at an instruction for which stop
		// returns true.
		fromSide := func(b ssa.Instruction, stop func(ssa.Instruction) bool) bool {
			return engine.Reaches(branch, b, stop, func(from, to *ssa.BasicBlock) bool {
				return from == branch.Block() && to != side
			})
		}
		switch x := cond.(type) {
		case *ssa.Phi:
			res = phiSetOnce(x, branch, fromSide)
		case *ssa.UnOp:
			if alloc, ok := x.X.(*ssa.Alloc); ok && isLoad(x) {
				res = cellSetOnce(alloc, x, instr, branch, fromSide)
			}
		}
		return !res
	})
	if c.onceAt == nil {
		c.onceAt = make(map[ssa.Instruction]bool)
	}
	c.onceAt[instr] = res
	return res
}

// phiSetOnce reports whether the flag phi is true each time the branch
// runs again after it takes the side to instr. Each path from the branch
// back to the branch must pass the block of phi, and each edge of phi on
// such a path must carry the constant true.
func phiSetOnce(phi *ssa.Phi, branch *ssa.If, fromSide func(ssa.Instruction, func(ssa.Instruction) bool) bool) bool {
	atPhi := func(x ssa.Instruction) bool { return x == phi }
	if fromSide(branch, atPhi) {
		return false
	}
	// isTrue reports whether v is true on each path from the side of the
	// branch that reaches it. A cycle of phis carries no other value.
	seen := make(map[*ssa.Phi]bool)
	var isTrue func(v ssa.Value) bool
	isTrue = func(v ssa.Value) bool {
		switch x := v.(type) {
		case *ssa.Const:
			return isTrueConst(x)
		case *ssa.Phi:
			if x == phi {
				return false
			}
			if seen[x] {
				return true
			}
			seen[x] = true
			for i, e := range x.Edges {
				pred := x.Block().Preds[i]
				if fromSide(pred.Instrs[len(pred.Instrs)-1], atPhi) && !isTrue(e) {
					return false
				}
			}
			return true
		}
		return false
	}
	reached := false
	for i, e := range phi.Edges {
		pred := phi.Block().Preds[i]
		if !fromSide(pred.Instrs[len(pred.Instrs)-1], atPhi) {
			continue
		}
		reached = true
		if !isTrue(e) {
			return false
		}
	}
	return reached
}

// cellSetOnce reports whether the local variable alloc is true each time
// the branch runs again after it takes the side to instr. The function or
// a closure that it calls must store true to alloc on each path from the
// branch through instr back to the branch, and then load it again. No code can store
// another value to alloc after instr.
func cellSetOnce(alloc *ssa.Alloc, load *ssa.UnOp, instr ssa.Instruction, branch *ssa.If, fromSide func(ssa.Instruction, func(ssa.Instruction) bool) bool) bool {
	// A new flag in each pass of the loop does not limit it.
	if engine.MayPrecede(instr, alloc, nil) {
		return false
	}
	// setters holds the closures that always set the flag.
	setters := make(map[ssa.Value]bool)
	var stores []*ssa.Store
	for _, ref := range *alloc.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != alloc {
				return false
			}
			stores = append(stores, x)
		case *ssa.UnOp:
			if !isLoad(x) {
				return false
			}
		case *ssa.MakeClosure:
			fn := x.Fn.(*ssa.Function)
			always, ok := closureSets(fn, x, alloc)
			if !ok {
				return false
			}
			if always {
				setters[x] = true
			}
		case *ssa.DebugRef:
		default:
			return false
		}
	}
	for _, st := range stores {
		if !isTrueValue(st.Val) && engine.MayPrecede(instr, st, nil) {
			return false
		}
	}
	sets := func(x ssa.Instruction) bool {
		switch x := x.(type) {
		case *ssa.Store:
			return x.Addr == alloc && isTrueValue(x.Val)
		case *ssa.Call:
			return setters[x.Call.Value]
		}
		return false
	}
	// Each path from the branch through instr back to the branch must
	// set the flag, before or after instr.
	before := !fromSide(instr, sets)
	after := sets(instr) || !engine.Reaches(instr, branch, sets, nil)
	if !before && !after {
		return false
	}
	// After each setter, the function must load the flag again before
	// the branch.
	for _, b := range alloc.Parent().Blocks {
		for _, x := range b.Instrs {
			if sets(x) && engine.Reaches(x, branch, func(y ssa.Instruction) bool { return y == load }, nil) {
				return false
			}
		}
	}
	return true
}

// closureSets checks the uses of alloc in the closure fn that mc makes.
// ok is false if the closure can store another value than true to alloc,
// or can pass it on. always is true if each return of the closure comes
// after a store of true.
func closureSets(fn *ssa.Function, mc *ssa.MakeClosure, alloc *ssa.Alloc) (always, ok bool) {
	ok = true
	for i, b := range mc.Bindings {
		if b != alloc {
			continue
		}
		fv := fn.FreeVars[i]
		for _, ref := range *fv.Referrers() {
			switch x := ref.(type) {
			case *ssa.Store:
				if x.Addr != fv || !isTrueValue(x.Val) {
					return false, false
				}
				if setsBeforeReturn(fn, x) {
					always = true
				}
			case *ssa.UnOp:
				if !isLoad(x) {
					return false, false
				}
			case *ssa.DebugRef:
			default:
				return false, false
			}
		}
	}
	return always, ok
}

// setsBeforeReturn reports whether the store runs before each return of
// fn.
func setsBeforeReturn(fn *ssa.Function, st *ssa.Store) bool {
	for _, b := range fn.Blocks {
		if _, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && !st.Block().Dominates(b) {
			return false
		}
	}
	return true
}

func isTrueValue(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && isTrueConst(k)
}

func isTrueConst(k *ssa.Const) bool {
	return k.Value != nil && k.Value.Kind() == constant.Bool && constant.BoolVal(k.Value)
}
