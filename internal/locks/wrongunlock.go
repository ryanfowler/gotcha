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

func (ds *deadlockState) skipRelease(fi *lockset.FuncInfo, rel *lockset.LockRelease) bool {
	if rel.InTest && !ds.r.cfg.IncludeTests {
		return true
	}
	if rel.MaybeDefer || engine.Excluded(rel.At.Block()) {
		return true
	}
	return ds.isHandoffLock(fi.Fn, rel.Key) || ds.hasReassignedLink(rel.Recv)
}

func (ds *deadlockState) checkMismatchedUnlocks() {
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || len(fi.Releases) == 0 || len(fi.Acquires) == 0 {
			continue
		}
		for _, rel := range fi.Releases {
			if ds.skipRelease(fi, rel) {
				continue
			}
			heldMode, ok := rel.HeldState().LocalMode(rel.Key)
			if !ok || heldMode == rel.Mode {
				continue
			}
			acq := dominatingAcquire(fi.Acquires, rel.Key, rel.At)
			if acq == nil || acq.Mode != heldMode {
				continue
			}
			if ds.hasInterveningLockTouch(fi, acq.Instr, rel.At) {
				continue
			}
			name := lockDisplayName(fi.Fn, rel.Key)
			msg := mismatchedUnlockMsg(name, heldMode, rel.Mode)
			evidence := []report.Evidence{
				{
					Pos:   acq.Pos,
					Label: fmt.Sprintf("%s acquired with %s here", name, lockOpName(heldMode, true)),
				},
				{
					Pos:   rel.Pos,
					Label: fmt.Sprintf("%s released with %s here", name, lockOpName(rel.Mode, false)),
					Kind:  report.StepConflict,
				},
			}
			if rel.IsDefer {
				if retPos := engine.ReturnPos(rel.At.Block()); retPos.IsValid() && retPos != rel.Pos {
					evidence = append(evidence, report.Evidence{
						Pos:   retPos,
						Label: fmt.Sprintf("deferred %s runs here", lockOpName(rel.Mode, false)),
					})
				}
			}
			steps := []ssa.Instruction{rel.Instr}
			if len(fi.Releases) > 1 {
				steps = append(steps, rel.At) // possibly, another return releases the lock correctly
			}
			ds.emitTogether(acq, steps, report.RuleMismatchedUnlock, rel.Pos, name,
				fmt.Sprintf("%s is released with %s instead of %s", name, lockOpName(rel.Mode, false), lockOpName(heldMode, false)),
				msg, evidence)
		}
	}
}

func (ds *deadlockState) checkDoubleUnlocks() {
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || len(fi.Releases) < 2 || len(fi.Acquires) == 0 {
			continue
		}
		for i, rel := range fi.Releases {
			if ds.skipRelease(fi, rel) {
				continue
			}
			if !rel.HeldState().DefinitelyNotLocal(rel.Key) {
				continue
			}
			acq := dominatingAcquire(fi.Acquires, rel.Key, rel.At)
			if acq == nil || rel.Mode == facts.LockShared && readsAgain(fi.Acquires, acq, rel) {
				continue
			}
			var prev *lockset.LockRelease
			for j, cand := range fi.Releases {
				if j == i || cand.Key != rel.Key {
					continue
				}
				if cand.At == rel.At {
					if j < i {
						prev = cand
						break
					}
					continue
				}
				if engine.MayPrecede(acq.Instr, cand.At, nil) && engine.MayPrecede(cand.At, rel.At, nil) {
					prev = cand
					break
				}
			}
			if prev == nil || takenByPointer(fi, prev, rel) || ds.hasInterveningLockTouch(fi, acq.Instr, rel.At) {
				continue
			}
			name := lockDisplayName(fi.Fn, rel.Key)
			pos := rel.Pos
			var retPos token.Pos
			if rel.IsDefer && prev.At != rel.At {
				if rp := engine.ReturnPos(rel.At.Block()); rp.IsValid() {
					retPos = rp
					pos = rp
				}
			}
			var msg string
			evidence := []report.Evidence{
				{Pos: acq.Pos, Label: fmt.Sprintf("%s acquired here", name)},
				{Pos: prev.Pos, Label: fmt.Sprintf("%s already unlocked here", name), Kind: report.StepConflict},
			}
			if rel.IsDefer {
				msg = fmt.Sprintf("lock %s is unlocked again by deferred %s at %s after already being unlocked at %s",
					name, lockOpName(rel.Mode, false), ds.r.atPos(rel.Pos), ds.r.atPos(prev.Pos))
				evidence = append(evidence, report.Evidence{
					Pos:   rel.Pos,
					Label: fmt.Sprintf("deferred %s registered here", lockOpName(rel.Mode, false)),
				})
				if retPos.IsValid() {
					evidence = append(evidence, report.Evidence{
						Pos:   retPos,
						Label: fmt.Sprintf("deferred %s runs again here", lockOpName(rel.Mode, false)),
						Kind:  report.StepConflict,
					})
				}
			} else {
				msg = fmt.Sprintf("lock %s is unlocked again with %s after already being unlocked at %s",
					name, lockOpName(rel.Mode, false), ds.r.atPos(prev.Pos))
				evidence = append(evidence, report.Evidence{
					Pos:   rel.Pos,
					Label: fmt.Sprintf("%s unlocked again here", name),
					Kind:  report.StepConflict,
				})
			}
			ds.emitTogether(acq, []ssa.Instruction{rel.Instr, rel.At}, report.RuleDoubleUnlock, pos, name,
				fmt.Sprintf("%s is unlocked more than once", name),
				msg, evidence)
		}
	}
}

// takenByPointer reports whether the function possibly takes the lock again between the two releases, under a different name:
//
//	p := &mu
//	mu.Unlock()
//	p.Lock()
//	mu.Unlock()
func takenByPointer(fi *lockset.FuncInfo, first, second *lockset.LockRelease) bool {
	return slices.ContainsFunc(fi.Acquires, func(acq *lockset.LockAcquire) bool {
		return second.HeldState().HoldsByPointer(acq.Key, second.Key) &&
			engine.MayPrecede(first.At, acq.Instr, nil) && engine.MayPrecede(acq.Instr, second.At, nil)
	})
}

// readsAgain reports whether the function takes the read lock of acq again before
// rel, when it already holds this lock. The function then releases the lock two
// times. This is no double unlock: the rule self-deadlock reports it.
func readsAgain(acquires []*lockset.LockAcquire, acq *lockset.LockAcquire, rel *lockset.LockRelease) bool {
	return slices.ContainsFunc(acquires, func(other *lockset.LockAcquire) bool {
		return other.Key == acq.Key && other.Mode == facts.LockShared && other.HeldState().MustLocal(other.Key) &&
			(other == acq || engine.MayPrecede(acq.Instr, other.Instr, nil)) && engine.MayPrecede(other.Instr, rel.At, nil)
	})
}

func mismatchedUnlockMsg(name string, heldMode, relMode facts.LockMode) string {
	return fmt.Sprintf("lock %s is released with %s while held with %s; use %s instead",
		name, lockOpName(relMode, false), lockOpName(heldMode, true), lockOpName(heldMode, false))
}
