package locks

import (
	"fmt"
	"go/token"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

const maxSelfDeadlockDepth = 8

type uncondAcq struct {
	key     engine.LockKey
	acq     *lockset.LockAcquire
	callPos token.Pos      // call site in this function to nextFn (NoPos for direct acquire)
	nextFn  *ssa.Function  // nil for direct acquire
	nextKey engine.LockKey // key in nextFn's frame
}

type callHop struct {
	pos  token.Pos
	name string
}

func (ds *deadlockState) checkSelfDeadlocks() {
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque {
			continue
		}
		for _, acq := range fi.Acquires {
			if acq.InTest && !ds.r.cfg.IncludeTests {
				continue
			}
			heldMode, held := acq.Locks[acq.Key]
			if !held {
				continue
			}
			if ds.isHandoffLock(fi.Fn, acq.Key) || ds.hasReassignedLink(acq.Recv) {
				continue
			}
			// If the lock is held only from caller entry context, require the
			// acquisition to be unconditional and not inside a sync.Once callback.
			if !acq.HeldState().MustLocal(acq.Key) {
				if fi.Entry.Once || ds.onceFuncs[fi.Fn] || !unconditionalAcquire(fi.Fn, acq) {
					continue
				}
			}
			name := lockDisplayName(fi.Fn, acq.Key)
			msg := selfDeadlockMsg(name, heldMode, acq.Mode)
			f := ds.emit(fi.Fn, report.RuleSelfDeadlock, acq.Pos, name, fmt.Sprintf("%s is locked while already held", name), msg, []report.Evidence{
				{Pos: acq.Pos, Label: fmt.Sprintf("%s acquired here while already held", name), Kind: report.StepConflict},
			})
			noteReadLocks(f, heldMode, acq.Mode)
		}
		ds.checkRepeatedLocks(fi)
		ds.checkDeferredLocks(fi)
	}

	// Interprocedural self-deadlock: caller holds L and calls a single local
	// callee that unconditionally acquires L (directly or transitively) without
	// releasing it first.
	uncond := ds.buildUncondAcquires()
	if len(uncond) == 0 {
		return
	}
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || (!ds.r.cfg.IncludeTests && ds.r.inTestFile(fi.Fn.Pos())) {
			continue
		}
		for _, cs := range fi.Calls {
			if cs.Async || len(cs.Callees) != 1 || engine.Excluded(cs.Instr.Block()) {
				continue
			}
			if !ds.r.prog.KnowsCallees(cs.Instr) {
				continue // a function of another package can run instead
			}
			if cc, ok := cs.Instr.(*ssa.Call); ok {
				if _, isOnce := syncOnceCallback(cc); isOnce {
					continue
				}
			}
			calleeFI := ds.r.sched.infos[cs.Callees[0]]
			if calleeFI == nil || calleeFI.Opaque || calleeFI.Entry.Once || ds.onceFuncs[calleeFI.Fn] {
				continue
			}
			unconds := uncond[calleeFI.Fn]
			if len(unconds) == 0 {
				continue
			}
			heldLocks, _, _ := fi.Entry.Extend(cs.Held)
			if len(heldLocks) == 0 {
				continue
			}
			for _, ua := range unconds {
				if ds.hasReassignedArg(cs.Instr.Common(), calleeFI.Fn, ua.key) {
					continue
				}
				callerKey, ok := lockset.KeyInCaller(ua.key, cs.Instr.Common(), calleeFI.Fn, fi.Fn)
				if !ok {
					continue
				}
				heldMode, held := heldLocks[callerKey]
				if !held || ds.isHandoffLock(fi.Fn, callerKey) {
					continue
				}
				if !cs.Held.MustLocal(callerKey) && !unconditionalInstr(fi.Fn, cs.Instr) {
					continue
				}
				// If callee (or leaf) already reported this directly via Entry.Locks,
				// don't double-report at the caller's call site.
				if _, alreadyLeaf := ua.acq.Locks[ua.acq.Key]; alreadyLeaf {
					continue
				}
				if ua.nextFn != nil {
					if _, alreadyCallee := calleeFI.Entry.Locks[ua.key]; alreadyCallee {
						continue
					}
				}
				hops := reconstructHops(uncond, ua)
				name := lockDisplayName(fi.Fn, callerKey)
				pos := cs.Instr.Pos()
				leafName := ua.acq.Fn.Name()
				verb := "is acquired"
				if heldMode == facts.LockShared && ua.acq.Mode == facts.LockExclusive {
					verb = "is upgraded from RLock to Lock"
				}
				var path string
				switch len(hops) {
				case 0:
					path = leafName + " acquires"
				case 1:
					path = fmt.Sprintf("%s calls %s which acquires", calleeFI.Fn.Name(), leafName)
				default:
					path = fmt.Sprintf("%s reaches %s which acquires", calleeFI.Fn.Name(), leafName)
				}
				msg := fmt.Sprintf("lock %s %s while already held; %s %s unconditionally at %s",
					name, verb, path, name, ds.r.atPos(ua.acq.Pos))
				evidence := make([]report.Evidence, 0, 2+len(hops))
				evidence = append(evidence, report.Evidence{
					Pos:   pos,
					Label: fmt.Sprintf("calls %s while holding %s", calleeFI.Fn.Name(), name),
					Kind:  report.StepConflict,
				})
				for _, hop := range hops {
					evidence = append(evidence, report.Evidence{
						Pos:   hop.pos,
						Label: fmt.Sprintf("calls %s", hop.name),
						Kind:  report.StepCall,
					})
				}
				evidence = append(evidence, report.Evidence{
					Pos:   ua.acq.Pos,
					Label: fmt.Sprintf("%s acquired unconditionally here", name),
					Kind:  report.StepConflict,
				})
				f := ds.emit(fi.Fn, report.RuleSelfDeadlock, pos, name, fmt.Sprintf("%s is locked while already held", name), msg, evidence)
				noteReadLocks(f, heldMode, ua.acq.Mode)
				break
			}
		}
	}
}

// buildUncondAcquires computes, for each function in the package, the locks it
// unconditionally acquires (directly or through up to maxSelfDeadlockDepth
// static single-callee hops) without first releasing them. Computing bottom-up
// by rounds enforces the depth limit exactly, finds shortest call chains, and
// avoids exponential work on cyclic or dense call graphs.
func (ds *deadlockState) buildUncondAcquires() map[*ssa.Function][]uncondAcq {
	byFn := make(map[*ssa.Function]map[engine.LockKey]uncondAcq)
	order := make(map[*ssa.Function][]uncondAcq)
	frontierUAs := make(map[*ssa.Function][]uncondAcq)
	var frontierFns []*ssa.Function

	// Round 0: direct unconditional acquisitions.
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || fi.Entry.Once || ds.onceFuncs[fi.Fn] || len(fi.Acquires) == 0 {
			continue
		}
		for _, acq := range fi.Acquires {
			if !unconditionalAcquire(fi.Fn, acq) || ds.hasReassignedLink(acq.Recv) {
				continue
			}
			m := byFn[fi.Fn]
			if m == nil {
				m = make(map[engine.LockKey]uncondAcq)
				byFn[fi.Fn] = m
			}
			if _, exists := m[acq.Key]; !exists {
				ua := uncondAcq{key: acq.Key, acq: acq}
				m[acq.Key] = ua
				order[fi.Fn] = append(order[fi.Fn], ua)
				if len(frontierUAs[fi.Fn]) == 0 {
					frontierFns = append(frontierFns, fi.Fn)
				}
				frontierUAs[fi.Fn] = append(frontierUAs[fi.Fn], ua)
			}
		}
	}
	if len(frontierFns) == 0 {
		return nil
	}

	callersOf := ds.certainCallers(func(caller *lockset.FuncInfo, call ssa.CallInstruction) bool {
		if caller.Entry.Once || ds.onceFuncs[caller.Fn] {
			return false
		}
		cc, ok := call.(*ssa.Call)
		if !ok {
			return true
		}
		_, isOnce := syncOnceCallback(cc)
		return !isOnce
	})

	// Rounds 1..maxSelfDeadlockDepth: propagate new keys along reverse edges.
	// Round r produces chains with r internal hops (so caller -> fn has r+1 hops).
	// To enforce maxSelfDeadlockDepth total hops from caller to leaf, run maxSelfDeadlockDepth-1 rounds.
	for range maxSelfDeadlockDepth - 1 {
		nextUAs := make(map[*ssa.Function][]uncondAcq)
		var nextFns []*ssa.Function
		for _, calleeFn := range frontierFns {
			for _, cs := range callersOf(calleeFn) {
				fi := ds.r.sched.infos[cs.Caller]
				for _, ua := range frontierUAs[calleeFn] {
					if ds.hasReassignedArg(cs.Instr.Common(), calleeFn, ua.key) {
						continue
					}
					callerKey, ok := lockset.KeyInCaller(ua.key, cs.Instr.Common(), calleeFn, fi.Fn)
					if !ok {
						continue
					}
					if !cs.Held.KeepsHeld(callerKey) || ds.isHandoffLock(fi.Fn, callerKey) {
						continue
					}
					m := byFn[fi.Fn]
					if m != nil {
						if _, exists := m[callerKey]; exists {
							continue
						}
					} else {
						m = make(map[engine.LockKey]uncondAcq)
						byFn[fi.Fn] = m
					}
					nextUA := uncondAcq{
						key:     callerKey,
						acq:     ua.acq,
						callPos: cs.Instr.Pos(),
						nextFn:  calleeFn,
						nextKey: ua.key,
					}
					m[callerKey] = nextUA
					order[fi.Fn] = append(order[fi.Fn], nextUA)
					if len(nextUAs[fi.Fn]) == 0 {
						nextFns = append(nextFns, fi.Fn)
					}
					nextUAs[fi.Fn] = append(nextUAs[fi.Fn], nextUA)
				}
			}
		}
		if len(nextFns) == 0 {
			break
		}
		frontierFns = nextFns
		frontierUAs = nextUAs
	}
	return order
}

// certainCallers returns a function that lists the static calls of a callee that
// their function always makes, and that accept accepts. It examines the calls of
// a callee only when the caller asks for them, and only once.
func (ds *deadlockState) certainCallers(accept func(caller *lockset.FuncInfo, call ssa.CallInstruction) bool) func(callee *ssa.Function) []*lockset.CallSite {
	known := make(map[*ssa.Function][]*lockset.CallSite)
	return func(callee *ssa.Function) []*lockset.CallSite {
		sites, ok := known[callee]
		if ok {
			return sites
		}
		if fi := ds.r.sched.infos[callee]; fi != nil && !fi.Opaque {
			for _, cs := range ds.r.sched.callers[callee] {
				caller := ds.r.sched.infos[cs.Caller]
				if !caller.Opaque && cs.Instr.Common().StaticCallee() != nil &&
					accept(caller, cs.Instr) && unconditionalInstr(caller.Fn, cs.Instr) {
					sites = append(sites, cs)
				}
			}
		}
		known[callee] = sites
		return sites
	}
}

func reconstructHops(uncond map[*ssa.Function][]uncondAcq, start uncondAcq) []callHop {
	if start.nextFn == nil {
		return nil
	}
	var hops []callHop
	cur := start
	for cur.nextFn != nil && len(hops) < maxSelfDeadlockDepth {
		hops = append(hops, callHop{pos: cur.callPos, name: cur.nextFn.Name()})
		var found bool
		for _, ua := range uncond[cur.nextFn] {
			if ua.key == cur.nextKey {
				cur = ua
				found = true
				break
			}
		}
		if !found {
			break
		}
	}
	return hops
}

// noteReadLocks corrects the impact of a self-deadlock finding for two read
// locks. They block only if a writer waits between them.
func noteReadLocks(f *claim.Finding, held, acquired facts.LockMode) {
	if f != nil && held == facts.LockShared && acquired == facts.LockShared {
		f.Trigger = "Another goroutine calls Lock after the first read lock and before the second."
		f.Assume("Another goroutine can call Lock between the two read locks.")
	}
}

func selfDeadlockMsg(name string, heldMode, acqMode facts.LockMode) string {
	switch {
	case heldMode == facts.LockShared && acqMode == facts.LockExclusive:
		return fmt.Sprintf("lock %s is acquired with Lock while already held with RLock; upgrading a read lock to a write lock deadlocks", name)
	case heldMode == facts.LockShared && acqMode == facts.LockShared:
		return fmt.Sprintf("lock %s is acquired with RLock while already held with RLock; recursive read locking can deadlock", name)
	default:
		return fmt.Sprintf("lock %s is acquired while already held; sync.Mutex and sync.RWMutex are not reentrant", name)
	}
}

func unconditionalAcquire(fn *ssa.Function, acq *lockset.LockAcquire) bool {
	return acq.HeldState().KeepsHeld(acq.Key) && unconditionalInstr(fn, acq.Instr)
}
