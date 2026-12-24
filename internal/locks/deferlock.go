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
		if acq.InTest && !ds.r.cfg.IncludeTests || releasedAfter(fi, acq) {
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

// releasedAfter reports whether the function can release the lock after acq took it.
func releasedAfter(fi *lockset.FuncInfo, acq *lockset.LockAcquire) bool {
	after := func(rel *lockset.LockRelease) bool {
		return rel.Key == acq.Key && engine.MayPrecede(acq.Instr, rel.Instr, nil)
	}
	return slices.ContainsFunc(fi.Releases, after) || slices.ContainsFunc(fi.InterfaceReleases, after)
}
