package locks

import (
	"fmt"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkLocksInOnce reports a call of sync.Once.Do with a lock held, if its function takes the same lock:
//
//	func (s *server) Start() {
//		s.mu.Lock()
//		defer s.mu.Unlock()
//		s.Stop() // never returns
//	}
//
//	func (s *server) Stop() {
//		s.once.Do(func() {
//			s.mu.Lock()
//			...
//
// This is a deadlock only if no earlier call of Do ran the function. The code shows this in two cases: each call of Do that
// gotcha knows has the lock, or the caller makes a new sync.Once after it took the lock.
func (ds *deadlockState) checkLocksInOnce() {
	sites := ds.onceDoSites()
	places := make(map[engine.FieldKey]int) // the number of calls of Do for each sync.Once
	for _, s := range sites {
		if field, ok := onceField(s.recv); ok {
			places[field]++
		}
	}
	for _, s := range sites {
		field, ok := onceField(s.recv)
		if !ok || !unconditionalInstr(s.fi.Fn, s.instr) || ds.hasReassignedLink(s.recv) {
			continue
		}
		run := resolveFuncOrBoundMethod(ds.r.locks.Package, s.cb)
		info := ds.r.sched.infos[run]
		if info == nil || info.Opaque {
			continue
		}
		for _, acq := range info.Acquires {
			key, ok := mapOnceKeyFromCallback(acq.Key, run, s)
			if !ok || !s.held.KeepsHeld(key) || !unconditionalAcquire(run, acq) || ds.hasReassignedLink(acq.Recv) || ds.isHandoffLock(s.fi.Fn, key) {
				continue
			}
			ds.checkLockInOnce(s, acq, key, places[field] == 1)
		}
	}
}

// checkLockInOnce checks one lock that the function of s takes. key is its name in the function that calls Do. single tells that no
// other place calls Do for this sync.Once.
func (ds *deadlockState) checkLockInOnce(s onceDoSite, acq *lockset.LockAcquire, key engine.LockKey, single bool) {
	if s.held.MustLocal(key) {
		if single {
			ds.reportLockInOnce(s, acq, s.fi, key, s.instr)
		}
		return
	}
	calls := ds.r.sched.callers[s.fi.Fn]
	allHold := single && len(ds.r.sched.starts[s.fi.Fn]) == 0 && !ds.r.sched.taken[s.fi.Fn] && !ds.r.sched.values[s.fi.Fn.Object()]
	inCaller := make([]engine.LockKey, len(calls))
	for i, cs := range calls {
		var ok bool
		inCaller[i], ok = lockset.KeyInCaller(key, cs.Instr.Common(), s.fi.Fn, cs.Caller)
		if !ok || !cs.Held.MustLocal(inCaller[i]) || ds.hasReassignedArg(cs.Instr.Common(), s.fi.Fn, key) {
			inCaller[i] = engine.LockKey{}
			allHold = false
		}
	}
	for i, cs := range calls {
		caller := ds.r.sched.infos[cs.Caller]
		if inCaller[i] == (engine.LockKey{}) || caller == nil || caller.Opaque || len(cs.Callees) != 1 || !ds.r.prog.KnowsCallees(cs.Instr) {
			continue
		}
		renewed := ds.renewsOnce(s, cs, caller, inCaller[i])
		if !allHold && !renewed {
			continue
		}
		f := ds.reportLockInOnce(s, acq, caller, inCaller[i], cs.Instr)
		if !renewed && isExportedFunc(s.fi.Fn) {
			assume(f, []string{"No code of a different package calls " + s.fi.Fn.Name() + " before, without the lock."})
		}
	}
}

// renewsOnce reports whether caller takes the lock key, then stores a new value in the sync.Once of s, and then makes the call cs. No
// other goroutine can then complete the function of the sync.Once before cs, because it needs the lock.
func (ds *deadlockState) renewsOnce(s onceDoSite, cs *lockset.CallSite, caller *lockset.FuncInfo, key engine.LockKey) bool {
	once, ok := engine.ResolveLockKey(s.recv, s.fi.Fn)
	if !ok {
		return false
	}
	acq := dominatingAcquire(caller.Acquires, key, cs.Instr)
	once, ok = lockset.KeyInCaller(once, cs.Instr.Common(), s.fi.Fn, cs.Caller)
	if !ok || acq == nil {
		return false
	}
	for _, b := range caller.Fn.Blocks {
		for _, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok || !engine.PointsTo(store.Addr.Type(), "sync.Once") {
				continue
			}
			stored, ok := engine.ResolveLockKey(store.Addr, caller.Fn)
			if ok && stored == once && engine.Dominates(acq.Instr, store) && engine.Dominates(store, cs.Instr) {
				return true
			}
		}
	}
	return false
}

// reportLockInOnce reports that fi holds the lock key at the instruction at, which leads to the call s of Do.
func (ds *deadlockState) reportLockInOnce(s onceDoSite, acq *lockset.LockAcquire, fi *lockset.FuncInfo, key engine.LockKey, at ssa.CallInstruction) *claim.Finding {
	if !ds.r.cfg.IncludeTests && ds.r.inTestFile(at.Pos()) || engine.Excluded(at.Block()) || ds.isHandoffLock(fi.Fn, key) {
		return nil
	}
	assumptions, possible := ds.lockedBefore(fi, key, at, true)
	if !possible {
		return nil
	}
	name := lockDisplayName(fi.Fn, key)
	evidence := []report.Evidence{{Pos: at.Pos(), Label: fmt.Sprintf("the code holds %s here", name), Kind: report.StepConflict}}
	if at != s.instr {
		evidence = append(evidence, report.Evidence{Pos: s.instr.Pos(), Label: "the first call of Do runs the function", Kind: report.StepCall})
	}
	evidence = append(evidence, report.Evidence{Pos: acq.Pos, Label: fmt.Sprintf("the function acquires %s here", name), Kind: report.StepConflict})
	f := ds.emit(fi.Fn, report.RuleSelfDeadlock, at.Pos(), name, fmt.Sprintf("%s is locked while already held", name),
		fmt.Sprintf("lock %s is acquired while already held; the function of sync.Once acquires it at %s, so the first call of Do never returns", name, ds.r.atPos(acq.Pos)), evidence)
	assume(f, assumptions)
	return f
}

// onceField returns the field that holds the sync.Once at address recv.
func onceField(recv ssa.Value) (engine.FieldKey, bool) {
	field, ok := recv.(*ssa.FieldAddr)
	if !ok {
		return engine.FieldKey{}, false
	}
	return engine.ResolveFieldKey(field)
}
