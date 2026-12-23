package locks

import (
	"fmt"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkRepeatedLocks reports a lock that one iteration of a loop still holds when it ends, and
// that the next iteration acquires again:
//
//	for _, k := range keys {
//		s.mu.Lock()
//		defer s.mu.Unlock() // runs only when the function returns
//		...
//	}
//
// An iteration that ends with a continue statement before the call of Unlock has the same
// result. The name of a lock starts at a parameter or a package variable, thus it is the same
// lock in each iteration.
func (ds *deadlockState) checkRepeatedLocks(fi *lockset.FuncInfo) {
	for _, repeat := range fi.Repeats {
		for _, acq := range fi.Acquires {
			if acq.InTest && !ds.r.cfg.IncludeTests || !ds.locksAgain(fi, repeat, acq) {
				continue
			}
			name := lockDisplayName(fi.Fn, acq.Key)
			held := report.Evidence{Pos: endOf(repeat.From), Label: "the iteration ends here and still holds the lock"}
			why := "an iteration of the loop can end without a release of the lock"
			if release := deferredRelease(fi, repeat, acq); release != nil {
				held = report.Evidence{Pos: release.Pos, Label: "this call runs only when the function returns"}
				why = fmt.Sprintf("the deferred release at %s runs only when the function returns, not at the end of the iteration", ds.r.atPos(release.Pos))
			} else if held.Pos.IsValid() {
				why = fmt.Sprintf("the iteration that ends at %s does not release the lock", ds.r.atPos(held.Pos))
			}
			ds.emit(fi.Fn, report.RuleSelfDeadlock, acq.Pos, name, fmt.Sprintf("%s is locked again in the next iteration", name),
				fmt.Sprintf("lock %s is acquired in a loop, and the next iteration acquires it again while it is held: %s", name, why),
				[]report.Evidence{{Pos: acq.Pos, Label: fmt.Sprintf("%s acquired here in each iteration", name), Kind: report.StepConflict}, held})
		}
	}
}

// locksAgain reports whether the iteration after repeat always blocks at acq, if it does not
// leave the loop first.
func (ds *deadlockState) locksAgain(fi *lockset.FuncInfo, repeat *lockset.LoopRepeat, acq *lockset.LockAcquire) bool {
	mode, held := repeat.HeldState().LocalMode(acq.Key)
	if !held || mode == facts.LockShared && acq.Mode == facts.LockShared {
		return false
	}
	body, ends := engine.NaturalLoop(repeat.Header)
	if !body[acq.Instr.Block()] || slices.ContainsFunc(ends, func(end *ssa.BasicBlock) bool { return !acq.Instr.Block().Dominates(end) }) {
		return false // an iteration can continue without this call
	}
	return !ds.isHandoffLock(fi.Fn, acq.Key) && !ds.hasReassignedLink(acq.Recv) &&
		!setsState(repeat) && !releasedElsewhere(fi, acq)
}

// setsState reports whether the end of an iteration gives a variable of the loop a constant.
// The next iteration can examine such a variable and leave the loop:
//
//	for !done {
//		mu.Lock()
//		done = true
//	}
func setsState(repeat *lockset.LoopRepeat) bool {
	from := slices.Index(repeat.Header.Preds, repeat.From)
	return slices.ContainsFunc(repeat.Header.Instrs, func(instr ssa.Instruction) bool {
		phi, ok := instr.(*ssa.Phi)
		if !ok {
			return false
		}
		_, constant := phi.Edges[from].(*ssa.Const)
		return constant
	})
}

// releasedElsewhere reports whether a different part of the function can release the lock that acq
// took, such as code after the loop, or code before acq in the next iteration. The code then
// keeps the lock on purpose at the end of an iteration.
func releasedElsewhere(fi *lockset.FuncInfo, acq *lockset.LockAcquire) bool {
	elsewhere := func(rel *lockset.LockRelease) bool {
		return rel.Key == acq.Key && !engine.Dominates(acq.Instr, rel.Instr) && engine.MayPrecede(acq.Instr, rel.Instr, nil)
	}
	return slices.ContainsFunc(fi.Releases, elsewhere) || slices.ContainsFunc(fi.InterfaceReleases, elsewhere)
}

// deferredRelease returns the deferred release of the lock of acq in the iteration of repeat, or
// nil.
func deferredRelease(fi *lockset.FuncInfo, repeat *lockset.LoopRepeat, acq *lockset.LockAcquire) *lockset.LockRelease {
	for _, rel := range fi.Releases {
		if rel.IsDefer && rel.Key == acq.Key && rel.Instr.Block().Dominates(repeat.From) {
			return rel
		}
	}
	return nil
}

// endOf returns the position of the last statement of a block, or of the condition that leads to
// it if the block has no position.
func endOf(b *ssa.BasicBlock) token.Pos {
	for ; b != nil; b = b.Idom() {
		for _, instr := range slices.Backward(b.Instrs) {
			if branch, ok := instr.(*ssa.If); ok {
				instr, _ = branch.Cond.(ssa.Instruction)
			}
			if instr != nil && instr.Pos().IsValid() {
				return instr.Pos()
			}
		}
	}
	return token.NoPos
}
