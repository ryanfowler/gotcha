package locks

import (
	"fmt"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

const maxSelfDeadlockDepth = 8

type uncondOp struct {
	fn      *ssa.Function
	key     engine.LockKey
	acq     *lockset.LockAcquire
	pos     token.Pos
	at      ssa.Instruction // the call of nextFn, or the operation itself
	nextFn  *ssa.Function   // nil for direct op
	nextKey engine.LockKey  // key in nextFn's frame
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
			assumptions, possible := ds.lockedBefore(fi, acq.Key, []ssa.Instruction{acq.Instr}, acq.HeldState().MustLocal(acq.Key))
			if !possible {
				continue
			}
			name := lockDisplayName(fi.Fn, acq.Key)
			msg := selfDeadlockMsg(name, heldMode, acq.Mode)
			f := ds.emit(fi.Fn, report.RuleSelfDeadlock, acq.Pos, name, fmt.Sprintf("%s is locked while already held", name), msg, []report.Evidence{
				{Pos: acq.Pos, Label: fmt.Sprintf("%s acquired here while already held", name), Kind: report.StepConflict},
			})
			assume(f, assumptions)
			if heldMode == facts.LockShared && acq.Mode == facts.LockShared {
				ds.needsWriter(f, fi.Fn, acq.Key, acq.Instr, acq.HeldState())
			}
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
				assumptions, possible := ds.lockedBefore(fi, callerKey, append([]ssa.Instruction{cs.Instr}, wayOf(uncond, ua)...), cs.Held.MustLocal(callerKey))
				if !possible {
					continue
				}
				inCallee, held := ds.heldUntilAcquire(uncond, ua)
				if !held {
					continue
				}
				if len(assumptions) == 0 {
					assumptions = inCallee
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
				assume(f, assumptions)
				if heldMode == facts.LockShared && ua.acq.Mode == facts.LockShared {
					ds.needsWriter(f, fi.Fn, callerKey, cs.Instr, cs.Held)
				}
				break
			}
		}
	}
}

// lockedBefore tells if a run takes the lock key and then does the steps way; see outcome.Results.Through. The first step is an instruction of fi,
// and the run has the lock until then. local tells that fi takes the lock itself. Otherwise, its callers hold the lock.
func (ds *deadlockState) lockedBefore(fi *lockset.FuncInfo, key engine.LockKey, way []ssa.Instruction, local bool) (assumptions []string, possible bool) {
	if local {
		at := way[0]
		steps := []ssa.Instruction{at}
		if acq := dominatingAcquire(fi.Acquires, key, at); acq != nil && acq.Instr != at {
			steps = []ssa.Instruction{acq.Instr, at}
		}
		assumptions, possible = ds.r.outcomes.Together(steps...)
		if !possible {
			return nil, false
		}
		open, held := ds.heldUntil(fi.Fn, key, at, false)
		if !held {
			return nil, false
		}
		if len(assumptions) == 0 {
			assumptions = open
		}
		if open, possible = ds.r.outcomes.Through(way...); !possible {
			return nil, false
		}
		if len(assumptions) == 0 {
			assumptions = open
		}
	} else {
		assumptions, possible = ds.heldByCaller(fi, key, way, make(map[*ssa.Function]bool))
	}
	if len(assumptions) == 0 {
		assumptions = ds.heldAssumption(fi.Fn, key)
	}
	return assumptions, possible
}

// heldByCaller is lockedBefore for a lock that a caller of fi holds.
func (ds *deadlockState) heldByCaller(fi *lockset.FuncInfo, key engine.LockKey, way []ssa.Instruction, seen map[*ssa.Function]bool) (assumptions []string, possible bool) {
	seen[fi.Fn] = true
	own, held := ds.heldUntil(fi.Fn, key, way[0], true)
	if !held {
		return nil, false
	}
	known := false // whether a caller is known
	for _, cs := range ds.r.sched.callers[fi.Fn] {
		caller := ds.r.sched.infos[cs.Caller]
		if caller == nil || seen[cs.Caller] {
			continue
		}
		inCaller, ok := lockset.KeyInCaller(key, cs.Instr.Common(), fi.Fn, cs.Caller)
		if !ok {
			continue
		}
		from := append([]ssa.Instruction{cs.Instr}, way...)
		var open []string
		var can bool
		if cs.Held.MustLocal(inCaller) {
			open, can = ds.lockedBefore(caller, inCaller, from, true)
		} else {
			open, can = ds.heldByCaller(caller, inCaller, from, seen)
		}
		if can && len(open) == 0 {
			return own, true
		}
		known, possible = true, possible || can
		if len(assumptions) == 0 {
			assumptions = open
		}
	}
	if len(assumptions) == 0 {
		assumptions = own
	}
	return assumptions, possible || !known
}

// buildUncondAcquires computes, for each function in the package, the locks it
// unconditionally acquires (directly or through up to maxSelfDeadlockDepth
// static single-callee hops) without first releasing them. Computing bottom-up
// by rounds enforces the depth limit exactly, finds shortest call chains, and
// avoids exponential work on cyclic or dense call graphs.
func (ds *deadlockState) buildUncondAcquires() map[*ssa.Function][]uncondOp {
	var direct []uncondOp
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || fi.Entry.Once || ds.onceFuncs[fi.Fn] || len(fi.Acquires) == 0 {
			continue
		}
		for _, acq := range fi.Acquires {
			if !unconditionalAcquire(fi.Fn, acq) || ds.hasReassignedLink(acq.Recv) {
				continue
			}
			direct = append(direct, uncondOp{fn: fi.Fn, key: acq.Key, acq: acq, at: acq.Instr})
		}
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

	return ds.spreadToCallers(direct, callersOf, func(cs *lockset.CallSite, key engine.LockKey) bool {
		return cs.Held.KeepsHeld(key) && !ds.isHandoffLock(cs.Caller, key)
	})
}

// spreadToCallers propagates direct unconditional operations bottom-up to
// unconditional callers for up to maxSelfDeadlockDepth hops, keeping the
// frontier grouped by function in first-seen order.
func (ds *deadlockState) spreadToCallers(
	direct []uncondOp,
	callersOf func(*ssa.Function) []*lockset.CallSite,
	keep func(*lockset.CallSite, engine.LockKey) bool,
) map[*ssa.Function][]uncondOp {
	byFn := make(map[*ssa.Function]map[engine.LockKey]uncondOp)
	order := make(map[*ssa.Function][]uncondOp)
	frontierOps := make(map[*ssa.Function][]uncondOp)
	var frontierFns []*ssa.Function

	add := func(op uncondOp, nextFns *[]*ssa.Function, nextOps map[*ssa.Function][]uncondOp) {
		m := byFn[op.fn]
		if m == nil {
			m = make(map[engine.LockKey]uncondOp)
			byFn[op.fn] = m
		}
		if _, exists := m[op.key]; exists {
			return
		}
		m[op.key] = op
		order[op.fn] = append(order[op.fn], op)
		if len(nextOps[op.fn]) == 0 {
			*nextFns = append(*nextFns, op.fn)
		}
		nextOps[op.fn] = append(nextOps[op.fn], op)
	}

	for _, op := range direct {
		add(op, &frontierFns, frontierOps)
	}
	if len(frontierFns) == 0 {
		return nil
	}

	// Rounds 1..maxSelfDeadlockDepth: propagate new keys along reverse edges.
	// Round r produces chains with r internal hops (so caller -> fn has r+1 hops).
	// To enforce maxSelfDeadlockDepth total hops from caller to leaf, run maxSelfDeadlockDepth-1 rounds.
	for range maxSelfDeadlockDepth - 1 {
		nextOps := make(map[*ssa.Function][]uncondOp)
		var nextFns []*ssa.Function
		for _, calleeFn := range frontierFns {
			newOps := frontierOps[calleeFn]
			for _, cs := range callersOf(calleeFn) {
				fi := ds.r.sched.infos[cs.Caller]
				for _, op := range newOps {
					if ds.hasReassignedArg(cs.Instr.Common(), calleeFn, op.key) {
						continue
					}
					callerKey, ok := lockset.KeyInCaller(op.key, cs.Instr.Common(), calleeFn, fi.Fn)
					if !ok || (keep != nil && !keep(cs, callerKey)) {
						continue
					}
					add(uncondOp{
						fn:      fi.Fn,
						key:     callerKey,
						acq:     op.acq,
						pos:     op.pos,
						at:      cs.Instr,
						nextFn:  calleeFn,
						nextKey: op.key,
					}, &nextFns, nextOps)
				}
			}
		}
		if len(nextFns) == 0 {
			break
		}
		frontierFns = nextFns
		frontierOps = nextOps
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

// heldUntilAcquire is heldUntil for the functions from ua to its acquire. The caller of the first one holds the lock.
func (ds *deadlockState) heldUntilAcquire(uncond map[*ssa.Function][]uncondOp, ua uncondOp) (assumptions []string, held bool) {
	for _, op := range chainOf(uncond, ua) {
		open, held := ds.heldUntil(op.fn, op.key, op.at, true)
		if !held {
			return nil, false
		}
		if len(assumptions) == 0 {
			assumptions = open
		}
	}
	return assumptions, true
}

// chainOf returns start and the operations of the functions that it calls. The last one is the direct operation.
func chainOf(uncond map[*ssa.Function][]uncondOp, start uncondOp) []uncondOp {
	chain := []uncondOp{start}
	for op := start; op.nextFn != nil && len(chain) <= maxSelfDeadlockDepth; {
		next := slices.IndexFunc(uncond[op.nextFn], func(next uncondOp) bool { return next.key == op.nextKey })
		if next < 0 {
			break
		}
		op = uncond[op.nextFn][next]
		chain = append(chain, op)
	}
	return chain
}

// wayOf returns the calls from start to the direct operation, and this operation.
func wayOf(uncond map[*ssa.Function][]uncondOp, start uncondOp) []ssa.Instruction {
	var way []ssa.Instruction
	for _, op := range chainOf(uncond, start) {
		way = append(way, op.at)
	}
	return way
}

func reconstructHops(uncond map[*ssa.Function][]uncondOp, start uncondOp) []callHop {
	var hops []callHop
	for _, op := range chainOf(uncond, start) {
		if op.nextFn != nil {
			hops = append(hops, callHop{pos: op.at.Pos(), name: op.nextFn.Name()})
		}
	}
	return hops
}

// needsWriter corrects the impact of the self-deadlock finding f for two read locks: they block only if a writer waits between
// them. Function fn holds the read lock with the given key, and instr gets it again. The claim of f names the calls of Lock in
// the package, so package reach can prove that one of them comes at this time.
func (ds *deadlockState) needsWriter(f *claim.Finding, fn *ssa.Function, key engine.LockKey, instr ssa.Instruction, held lockset.Held) {
	if f == nil {
		return
	}
	f.Trigger = "Another goroutine calls Lock after the first read lock and before the second."
	f.Assume(claim.AssumesWriter)
	lock, ok := ownerOf(fn, key)
	if !ok {
		return
	}
	// access returns the operation on the lock with the given key. Its locks are the other locks that its function holds.
	access := func(fn *ssa.Function, key engine.LockKey, instr ssa.Instruction, held lockset.Held) claim.Access {
		a := claim.Access{Place: claim.PlaceAt(fn, key), After: ds.r.prog.WaitsBefore(instr), Tests: ds.r.prog.TestsBefore(instr), Locks: held.Names(fn)}
		if id, ok := engine.StoredLockID(fn, key); ok {
			a.Locks = a.Locks.Without(id)
		}
		return a
	}
	c := &claim.Claim{Use: access(fn, key, instr, held), Writer: true}
	for _, fi := range ds.r.locks.Funcs {
		for _, acq := range fi.Acquires {
			if acq.Mode != facts.LockExclusive || acq.InInit || acq.InTest || acq.Private {
				continue
			}
			if owner, ok := ownerOf(fi.Fn, acq.Key); !ok || owner != lock {
				continue
			}
			if change := access(fi.Fn, acq.Key, acq.Instr, acq.HeldState()); !change.Locks.Meets(c.Use.Locks) {
				c.Changes = append(c.Changes, change)
			}
		}
	}
	if len(c.Changes) > 0 {
		f.Claim = c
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
