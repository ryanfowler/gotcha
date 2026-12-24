package locks

import (
	"fmt"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkDeferredLocks reports a deferred call of Lock after a call of Lock, if no code releases the lock between them.
// The author probably wanted to defer Unlock:
//
//	s.mu.Lock()
//	defer s.mu.Lock() // waits forever when the function returns
//
// A deferred Lock after an Unlock is correct: the function then gives up the lock only for some time.
func (ds *deadlockState) checkDeferredLocks(fi *lockset.FuncInfo) {
	for _, acq := range fi.Acquires {
		if acq.InTest && !ds.r.cfg.IncludeTests || !ds.heldAtReturn(fi, acq) {
			continue
		}
		for _, instr := range acq.Instr.Block().Instrs {
			again, ok := instr.(*ssa.Defer)
			if !ok || !engine.Dominates(acq.Instr, again) || !locksSame(again, acq) {
				continue
			}
			name := lockDisplayName(fi.Fn, acq.Key)
			ds.emit(fi.Fn, report.RuleSelfDeadlock, again.Pos(), name, fmt.Sprintf("the deferred call locks %s again", name),
				fmt.Sprintf("the deferred call acquires lock %s again when the function returns, and does not release it; defer the call of Unlock or RUnlock", name),
				[]report.Evidence{
					{Pos: again.Pos(), Label: "this call locks and does not unlock", Kind: report.StepConflict},
					{Pos: acq.Pos, Label: fmt.Sprintf("%s acquired here, and no code releases it", name)},
				})
			break
		}
	}
}

// locksSame reports whether the deferred call locks the lock that acq took.
func locksSame(d *ssa.Defer, acq *lockset.LockAcquire) bool {
	callee := d.Call.StaticCallee()
	if callee == nil || !lockset.IsLockOp(&d.Call) || callee.Name() != "Lock" && callee.Name() != "RLock" || len(d.Call.Args) == 0 {
		return false
	}
	key, ok := engine.ResolveLockKey(d.Call.Args[0], d.Parent())
	return ok && key == acq.Key
}

// heldAtReturn reports whether the function returns with the lock that acq took, and no code can release this lock
// before the return: not the function, not its closures, and not the functions that it calls.
func (ds *deadlockState) heldAtReturn(fi *lockset.FuncInfo, acq *lockset.LockAcquire) bool {
	if funcHasInvokeLockOp(fi.Fn) || ds.nestedClosureTouchesLock(fi.Fn, make(map[*ssa.Function]bool)) ||
		slices.ContainsFunc(fi.Releases, func(rel *lockset.LockRelease) bool { return rel.Key == acq.Key }) {
		return false
	}
	for _, call := range fi.Calls {
		for _, callee := range call.Callees {
			if ds.releasesForCaller(callee) {
				return false
			}
		}
	}
	held := false
	for _, ret := range fi.Returns {
		if ds.hasInterveningPossibleUnlock(fi, acq, ret.Ret) {
			return false
		}
		held = held || ret.HeldState().StrictLocal(acq.Key)
	}
	return held
}

// releasesForCaller reports whether fn releases a lock that it does not acquire.
func (ds *deadlockState) releasesForCaller(fn *ssa.Function) bool {
	fi := ds.byFunc[fn]
	return fi != nil && slices.ContainsFunc(fi.Releases, func(rel *lockset.LockRelease) bool {
		return !slices.ContainsFunc(fi.Acquires, func(acq *lockset.LockAcquire) bool { return acq.Key == rel.Key })
	})
}
