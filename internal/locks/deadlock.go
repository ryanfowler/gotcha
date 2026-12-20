package locks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

type deadlockState struct {
	r                   *runner
	byFunc              map[*ssa.Function]*lockset.FuncInfo
	handoffLocks        map[string]bool          // locks unlocked in another goroutine/func without acquiring, or whose Unlock method value is taken
	handoffFields       map[engine.FieldKey]bool // mutex fields unlocked without a guaranteed local acquire (cross-path handoff guard)
	handoffGlobals      map[*ssa.Global]bool     // global mutexes unlocked without a guaranteed local acquire
	reassignedPtrFields map[engine.FieldKey]bool // pointer fields stored to anywhere in the package
	reassignedPtrGlobal map[*ssa.Global]bool     // pointer globals stored to anywhere in the package
	onceFuncs           map[*ssa.Function]bool   // functions/methods passed to sync.Once.Do / OnceFunc / OnceValue / OnceValues
	nestedFuncs         map[*ssa.Function][]*lockset.FuncInfo
	reported            map[token.Pos]bool // separate from r.reported so field findings do not hide deadlock findings
}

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

func (r *runner) checkDeadlocks() {
	checkSelf := r.cfg.enabled(report.RuleSelfDeadlock)
	checkOrder := r.cfg.enabled(report.RuleLockOrder)
	checkMismatch := r.cfg.enabled(report.RuleMismatchedUnlock)
	checkDouble := r.cfg.enabled(report.RuleDoubleUnlock)
	checkMissing := r.cfg.enabled(report.RuleMissingUnlock)
	checkCondWait := r.cfg.enabled(report.RuleCondWaitUnlocked)
	if !checkSelf && !checkOrder && !checkMismatch && !checkDouble && !checkMissing && !checkCondWait {
		return
	}
	ds := &deadlockState{
		r:                   r,
		byFunc:              make(map[*ssa.Function]*lockset.FuncInfo, len(r.locks.Funcs)),
		handoffLocks:        make(map[string]bool),
		reassignedPtrFields: make(map[engine.FieldKey]bool),
		reassignedPtrGlobal: make(map[*ssa.Global]bool),
		onceFuncs:           make(map[*ssa.Function]bool),
		reported:            make(map[token.Pos]bool),
	}
	for _, fi := range r.locks.Funcs {
		ds.byFunc[fi.Fn] = fi
		if p := fi.Fn.Parent(); p != nil {
			if ds.nestedFuncs == nil {
				ds.nestedFuncs = make(map[*ssa.Function][]*lockset.FuncInfo)
			}
			ds.nestedFuncs[p] = append(ds.nestedFuncs[p], fi)
		}
	}
	if checkSelf || checkMismatch || checkDouble || checkMissing || checkCondWait {
		ds.scanSelfDeadlockGuards()
	}
	if checkSelf {
		ds.checkSelfDeadlocks()
		ds.checkSyncOnceDeadlocks()
	}
	if checkMismatch {
		ds.checkMismatchedUnlocks()
	}
	if checkDouble {
		ds.checkDoubleUnlocks()
	}
	if checkMissing {
		ds.scanMissingUnlockGuards()
		ds.checkMissingUnlocks()
	}
	if checkCondWait {
		ds.checkCondWaitUnlocked()
	}
	if checkOrder {
		ds.checkLockOrderInversions()
	}
}

// scanSelfDeadlockGuards collects package-wide patterns that can legally release
// or swap a mutex outside the local CFG (cross-goroutine handoff unlocks,
// Unlock method values, reassigned pointer links, and sync.Once callbacks).
func (ds *deadlockState) scanSelfDeadlockGuards() {
	for _, fi := range ds.r.locks.Funcs {
		if fi.Summary != nil {
			for _, rel := range fi.Summary.Releases {
				if id, _, ok := canonicalLockID(fi.Fn, rel.Lock); ok {
					ds.handoffLocks[id] = true
				}
			}
			for _, unc := range fi.Summary.Uncertain {
				if unc.Bits&facts.MustIfHeld == 0 {
					if id, _, ok := canonicalLockID(fi.Fn, unc.Lock); ok {
						ds.handoffLocks[id] = true
					}
				}
			}
		}
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Store:
					if fa, ok := x.Addr.(*ssa.FieldAddr); ok {
						if ptr, ok := fa.Type().Underlying().(*types.Pointer); ok {
							if _, isPtrField := ptr.Elem().Underlying().(*types.Pointer); isPtrField {
								if fk, ok := engine.ResolveFieldKey(fa); ok {
									ds.reassignedPtrFields[fk] = true
								}
							}
						}
					} else if g, ok := x.Addr.(*ssa.Global); ok {
						if ptr, ok := g.Type().Underlying().(*types.Pointer); ok {
							if _, isPtrGlobal := ptr.Elem().Underlying().(*types.Pointer); isPtrGlobal {
								ds.reassignedPtrGlobal[g] = true
							}
						}
					}
				case *ssa.MakeClosure:
					fn, ok := x.Fn.(*ssa.Function)
					if !ok || len(x.Bindings) != 1 || !strings.HasPrefix(fn.Synthetic, "bound method") {
						continue
					}
					obj, ok := fn.Object().(*types.Func)
					if !ok || (obj.Name() != "Unlock" && obj.Name() != "RUnlock") {
						continue
					}
					if id, ok := lockIDFromValue(fi.Fn, x.Bindings[0]); ok {
						ds.handoffLocks[id] = true
					}
				case *ssa.Call:
					if arg, ok := syncOnceCallback(x); ok {
						if target := resolveFuncOrBoundMethod(ds.r.locks.Package, arg); target != nil {
							ds.onceFuncs[target] = true
						}
					}
				}
			}
		}
	}
}

func lockIDFromValue(fn *ssa.Function, v ssa.Value) (string, bool) {
	if key, ok := engine.ResolveLockKey(v, fn); ok {
		if id, _, ok := canonicalLockID(fn, key); ok {
			return id, true
		}
	}
	if fa, ok := v.(*ssa.FieldAddr); ok {
		if fk, ok := engine.ResolveFieldKey(fa); ok {
			return fk.PkgPath + "." + fk.TypeName + "." + fk.FieldName, true
		}
	}
	return "", false
}

func syncOnceCallback(call *ssa.Call) (ssa.Value, bool) {
	if _, cb, ok := isOnceDoCall(call); ok {
		return cb, true
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil, false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "sync" || obj.Signature().Recv() != nil {
		return nil, false
	}
	switch obj.Name() {
	case "OnceFunc", "OnceValue", "OnceValues":
		if len(call.Call.Args) == 1 {
			return call.Call.Args[0], true
		}
	}
	return nil, false
}

func resolveFuncOrBoundMethod(pkg *ssa.Package, v ssa.Value) *ssa.Function {
	switch x := v.(type) {
	case *ssa.Function:
		return x
	case *ssa.MakeClosure:
		fn, ok := x.Fn.(*ssa.Function)
		if !ok {
			return nil
		}
		if strings.HasPrefix(fn.Synthetic, "bound method") {
			if m, ok := fn.Object().(*types.Func); ok && pkg != nil && pkg.Prog != nil {
				return pkg.Prog.FuncValue(m.Origin())
			}
			return nil
		}
		return fn
	}
	return nil
}

func (ds *deadlockState) hasReassignedLink(v ssa.Value) bool {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return false
			}
			if fa, ok := x.X.(*ssa.FieldAddr); ok {
				if fk, ok := engine.ResolveFieldKey(fa); ok && ds.reassignedPtrFields[fk] {
					return true
				}
			} else if g, ok := x.X.(*ssa.Global); ok && ds.reassignedPtrGlobal[g] {
				return true
			}
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		default:
			return false
		}
	}
	return false
}

func (ds *deadlockState) isHandoffLock(fn *ssa.Function, k engine.LockKey) bool {
	if id, _, ok := canonicalLockID(fn, k); ok && ds.handoffLocks[id] {
		return true
	}
	return false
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
			if cs.Async || len(cs.Callees) != 1 || unreachableBlock(cs.Instr.Block()) {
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
			calleeFI := ds.byFunc[cs.Callees[0]]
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

	// Pre-collect reverse edges (callee -> unconditional static callers) once.
	type revEdge struct {
		caller *lockset.FuncInfo
		cs     *lockset.CallSite
	}
	callersOf := make(map[*ssa.Function][]revEdge)
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || fi.Entry.Once || ds.onceFuncs[fi.Fn] {
			continue
		}
		for _, cs := range fi.Calls {
			if cs.Async || len(cs.Callees) != 1 || cs.Instr.Common().StaticCallee() == nil {
				continue
			}
			if cc, ok := cs.Instr.(*ssa.Call); ok {
				if _, isOnce := syncOnceCallback(cc); isOnce {
					continue
				}
			}
			calleeFI := ds.byFunc[cs.Callees[0]]
			if calleeFI == nil || calleeFI.Opaque || calleeFI.Entry.Once || ds.onceFuncs[calleeFI.Fn] {
				continue
			}
			if !unconditionalInstr(fi.Fn, cs.Instr) {
				continue
			}
			callersOf[calleeFI.Fn] = append(callersOf[calleeFI.Fn], revEdge{caller: fi, cs: cs})
		}
	}

	// Rounds 1..maxSelfDeadlockDepth: propagate new keys along reverse edges.
	// Round r produces chains with r internal hops (so caller -> fn has r+1 hops).
	// To enforce maxSelfDeadlockDepth total hops from caller to leaf, run maxSelfDeadlockDepth-1 rounds.
	for range maxSelfDeadlockDepth - 1 {
		nextUAs := make(map[*ssa.Function][]uncondAcq)
		var nextFns []*ssa.Function
		for _, calleeFn := range frontierFns {
			newUAs := frontierUAs[calleeFn]
			edges := callersOf[calleeFn]
			if len(edges) == 0 {
				continue
			}
			for _, edge := range edges {
				fi := edge.caller
				cs := edge.cs
				for _, ua := range newUAs {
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

func (ds *deadlockState) hasReassignedArg(common *ssa.CallCommon, callee *ssa.Function, key engine.LockKey) bool {
	if key.Origin != engine.LockOriginParamField || callee.Parent() != nil {
		return false
	}
	arg, ok := lockset.CallArg(common, callee, key.ParamIdx)
	if !ok {
		return false
	}
	return ds.hasReassignedLink(arg)
}

func unconditionalInstr(fn *ssa.Function, instr ssa.Instruction) bool {
	if len(fn.Blocks) == 0 || unreachableBlock(instr.Block()) {
		return false
	}
	var rets []*ssa.Return
	for _, b := range fn.Blocks {
		if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || len(b.Instrs) == 0 {
			continue
		}
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			rets = append(rets, ret)
		}
	}
	if len(rets) == 0 {
		return instr.Block() == fn.Blocks[0]
	}
	for _, ret := range rets {
		if !engine.Dominates(instr, ret) {
			return false
		}
	}
	return true
}

func (ds *deadlockState) skipRelease(fi *lockset.FuncInfo, rel *lockset.LockRelease) bool {
	if rel.InTest && !ds.r.cfg.IncludeTests {
		return true
	}
	if rel.MaybeDefer || unreachableBlock(rel.At.Block()) {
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
				if retPos := returnPos(rel.At.Block()); retPos.IsValid() && retPos != rel.Pos {
					evidence = append(evidence, report.Evidence{
						Pos:   retPos,
						Label: fmt.Sprintf("deferred %s runs here", lockOpName(rel.Mode, false)),
					})
				}
			}
			ds.emit(fi.Fn, report.RuleMismatchedUnlock, rel.Pos, name,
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
			if acq == nil {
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
			if prev == nil || ds.hasInterveningLockTouch(fi, acq.Instr, rel.At) {
				continue
			}
			name := lockDisplayName(fi.Fn, rel.Key)
			pos := rel.Pos
			var retPos token.Pos
			if rel.IsDefer && prev.At != rel.At {
				if rp := returnPos(rel.At.Block()); rp.IsValid() {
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
			ds.emit(fi.Fn, report.RuleDoubleUnlock, pos, name,
				fmt.Sprintf("%s is unlocked more than once", name),
				msg, evidence)
		}
	}
}

func (ds *deadlockState) scanMissingUnlockGuards() {
	ds.handoffFields = make(map[engine.FieldKey]bool)
	ds.handoffGlobals = make(map[*ssa.Global]bool)
	for _, fi := range ds.r.locks.Funcs {
		if len(fi.Fn.Blocks) == 0 {
			continue
		}
		var pairedRel map[ssa.Instruction]bool
		if len(fi.Releases) > 0 {
			var summaryRel map[engine.LockKey]bool
			if fi.Summary != nil && len(fi.Summary.Releases) > 0 {
				summaryRel = make(map[engine.LockKey]bool, len(fi.Summary.Releases))
				for _, r := range fi.Summary.Releases {
					summaryRel[r.Lock] = true
				}
			}
			onlyDeferClosure := fi.Fn.Parent() != nil && isOnlyDeferredClosure(fi.Fn)
			pairedRel = make(map[ssa.Instruction]bool, len(fi.Releases))
			for _, rel := range fi.Releases {
				if !rel.MaybeDefer && rel.HeldState().StrictLocal(rel.Key) {
					pairedRel[rel.Instr] = true
				} else if !rel.MaybeDefer && fi.Entry.Locks[rel.Key] != facts.LockNone && (!summaryRel[rel.Key] || onlyDeferClosure) {
					// Temporarily unlocked and re-acquired inside a *Locked helper (net identity),
					// or unlocked inside a closure that is only deferred while its parent holds the lock.
					pairedRel[rel.Instr] = true
				}
			}
		}
		var opsBuf [8]*ssa.Value
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				// Any global mutex used as an operand of an instruction other than a direct
				// Call/Defer lock op (or DebugRef) is treated as handed off. Note that
				// (*ssa.Global).Referrers() is always nil in go/ssa, so we inspect operands.
				if _, isDbg := instr.(*ssa.DebugRef); !isDbg {
					for _, op := range instr.Operands(opsBuf[:0]) {
						if op == nil || *op == nil {
							continue
						}
						if g, ok := (*op).(*ssa.Global); ok && isSyncMutexPtr(g.Type()) {
							if !isDirectLockOpRecv(instr, g) {
								ds.handoffGlobals[g] = true
							}
						}
					}
				}
				// Any mutex field whose address is used outside a direct Lock/Unlock/RLock/RUnlock/TryLock
				// call (e.g. stored in a guard struct, sent on a channel, passed to a helper/goroutine,
				// returned as sync.Locker, or passed to RLocker()) is treated as handed off.
				if fa, ok := instr.(*ssa.FieldAddr); ok && isSyncMutexPtr(fa.Type()) {
					if mutexAddrEscapes(fa) {
						if fk, ok := engine.ResolveFieldKey(fa); ok {
							ds.handoffFields[fk] = true
						}
					}
					continue
				}
				// Pointer-typed mutex field or global (e.g. lk *sync.Mutex, var mu = new(sync.Mutex)):
				// check whether the loaded *sync.Mutex escapes.
				if load, ok := instr.(*ssa.UnOp); ok && load.Op == token.MUL && isSyncMutexPtr(load.Type()) {
					if mutexAddrEscapes(load) {
						switch x := load.X.(type) {
						case *ssa.FieldAddr:
							if fk, ok := engine.ResolveFieldKey(x); ok {
								ds.handoffFields[fk] = true
							}
						case *ssa.Global:
							ds.handoffGlobals[x] = true
						}
					}
					continue
				}
				call, ok := instr.(ssa.CallInstruction)
				if !ok {
					continue
				}
				common := call.Common()
				if common.IsInvoke() || !lockset.IsLockOp(common) {
					continue
				}
				callee := common.StaticCallee()
				if callee == nil {
					continue
				}
				m, ok := callee.Object().(*types.Func)
				if !ok || (m.Name() != "Unlock" && m.Name() != "RUnlock") {
					continue
				}
				if pairedRel[instr] {
					continue
				}
				var recv ssa.Value
				if strings.HasPrefix(callee.Synthetic, "bound method") {
					if mc, ok := common.Value.(*ssa.MakeClosure); ok && len(mc.Bindings) > 0 {
						recv = mc.Bindings[0]
					}
				} else if len(common.Args) > 0 {
					recv = common.Args[0]
				}
				if recv == nil {
					continue
				}
				switch u := unwrapLockAddr(recv).(type) {
				case *ssa.FieldAddr:
					if isLocalAllocPairedUnlock(fi.Fn, u, instr) {
						continue
					}
					if fk, ok := engine.ResolveFieldKey(u); ok {
						ds.handoffFields[fk] = true
					}
				case *ssa.Global:
					ds.handoffGlobals[u] = true
				}
			}
		}
	}
}

func isDirectLockOpRecv(instr ssa.Instruction, v ssa.Value) bool {
	switch r := instr.(type) {
	case *ssa.Call:
		return !r.Call.IsInvoke() && lockset.IsLockOp(&r.Call) && len(r.Call.Args) > 0 && r.Call.Args[0] == v
	case *ssa.Defer:
		return !r.Call.IsInvoke() && lockset.IsLockOp(&r.Call) && len(r.Call.Args) > 0 && r.Call.Args[0] == v
	}
	return false
}

func isSyncMutexPtr(t types.Type) bool {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := types.Unalias(ptr.Elem()).(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "sync" {
		return false
	}
	name := named.Obj().Name()
	return name == "Mutex" || name == "RWMutex"
}

// mutexAddrEscapes reports whether v (a *sync.Mutex or *sync.RWMutex address)
// is used anywhere other than as the receiver of a direct Call/Defer lock op.
func mutexAddrEscapes(v ssa.Value) bool {
	if v.Referrers() == nil {
		return false
	}
	for _, ref := range *v.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
			continue
		case *ssa.BinOp:
			if (r.Op == token.EQL || r.Op == token.NEQ) && (isNilConst(r.X) || isNilConst(r.Y)) {
				continue
			}
			return true
		case *ssa.Call:
			if !r.Call.IsInvoke() && lockset.IsLockOp(&r.Call) && len(r.Call.Args) > 0 && r.Call.Args[0] == v {
				continue
			}
			return true
		case *ssa.Defer:
			if !r.Call.IsInvoke() && lockset.IsLockOp(&r.Call) && len(r.Call.Args) > 0 && r.Call.Args[0] == v {
				continue
			}
			return true
		default:
			return true
		}
	}
	return false
}

func isNilConst(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value == nil
}

// isOnlyDeferredClosure reports whether closure fn is only used as the callee
// of one or more defer statements in its parent function.
func isOnlyDeferredClosure(fn *ssa.Function) bool {
	parent := fn.Parent()
	if parent == nil {
		return false
	}
	foundDefer := false
	checkRefs := func(v ssa.Value) bool {
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef:
				continue
			case *ssa.Defer:
				if r.Call.Value == v {
					foundDefer = true
					continue
				}
				return false
			default:
				return false
			}
		}
		return true
	}
	if fn.Referrers() != nil {
		for _, ref := range *fn.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef:
				continue
			case *ssa.MakeClosure:
				if !checkRefs(r) {
					return false
				}
			case *ssa.Defer:
				if r.Call.Value == fn {
					foundDefer = true
					continue
				}
				return false
			default:
				return false
			}
		}
	}
	return foundDefer
}

func isLocalAllocPairedUnlock(fn *ssa.Function, fa *ssa.FieldAddr, unlockInstr ssa.Instruction) bool {
	alloc, ok := fa.X.(*ssa.Alloc)
	if !ok {
		return false
	}
	for _, ref := range *alloc.Referrers() {
		otherFA, ok := ref.(*ssa.FieldAddr)
		if !ok || otherFA.Field != fa.Field {
			continue
		}
		for _, fref := range *otherFA.Referrers() {
			call, ok := fref.(ssa.CallInstruction)
			if !ok || call.Parent() != fn {
				continue
			}
			common := call.Common()
			if common.IsInvoke() || !lockset.IsLockOp(common) {
				continue
			}
			callee := common.StaticCallee()
			if callee == nil {
				continue
			}
			if m, ok := callee.Object().(*types.Func); ok && (m.Name() == "Lock" || m.Name() == "RLock") {
				if engine.Dominates(call, unlockInstr) {
					return true
				}
			}
		}
	}
	return false
}

func unwrapLockAddr(v ssa.Value) ssa.Value {
	for range 16 {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
		case *ssa.UnOp:
			if x.Op == token.MUL {
				v = x.X
			} else {
				return v
			}
		default:
			return v
		}
	}
	return v
}

func (ds *deadlockState) isHandoffAcquire(fn *ssa.Function, acq *lockset.LockAcquire) bool {
	switch u := unwrapLockAddr(acq.Recv).(type) {
	case *ssa.FieldAddr:
		if fk, ok := engine.ResolveFieldKey(u); ok {
			return ds.handoffFields[fk]
		}
	case *ssa.Global:
		return ds.handoffGlobals[u]
	}
	return ds.isHandoffLock(fn, acq.Key)
}

func returnsLockerInterface(sig *types.Signature) bool {
	res := sig.Results()
	for i := range res.Len() {
		iface, ok := res.At(i).Type().Underlying().(*types.Interface)
		if !ok {
			continue
		}
		for j := range iface.NumMethods() {
			m := iface.Method(j)
			if m.Name() == "Unlock" || m.Name() == "RUnlock" {
				return true
			}
		}
	}
	return false
}

func isEmbeddedMutexKey(k engine.LockKey) bool {
	if k.FieldPath == "" {
		return false
	}
	last := k.FieldPath
	if idx := strings.LastIndexByte(last, '.'); idx >= 0 {
		last = last[idx+1:]
	}
	return last == "Mutex" || last == "RWMutex"
}

func isExportedFunc(fn *ssa.Function) bool {
	if fn.Parent() != nil {
		return false
	}
	obj := fn.Object()
	return obj != nil && obj.Exported()
}

func (ds *deadlockState) checkMissingUnlocks() {
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || fi.Fn.Synthetic == "range-over-func yield" || len(fi.Returns) == 0 || len(fi.Acquires) == 0 || len(fi.Releases) == 0 {
			continue
		}
		if funcHasInvokeLockOp(fi.Fn) {
			continue
		}
		releasedKeys := make(map[engine.LockKey]bool, len(fi.Releases))
		for _, rel := range fi.Releases {
			if !unreachableBlock(rel.At.Block()) {
				releasedKeys[rel.Key] = true
			}
		}
		if len(releasedKeys) == 0 {
			continue
		}
		if ds.nestedClosureTouchesLock(fi.Fn, make(map[*ssa.Function]bool)) {
			continue
		}
		// Group candidate acquires by key so we call dominatingAcquire at most
		// once per (return, key) instead of once per (return, acquire).
		var candidateKeys []engine.LockKey
		acqsByKey := make(map[engine.LockKey][]*lockset.LockAcquire, len(releasedKeys))
		for _, acq := range fi.Acquires {
			if !releasedKeys[acq.Key] || acq.Private || acq.Key.Origin == engine.LockOriginUnknown {
				continue
			}
			if fi.Entry.Locks[acq.Key] != facts.LockNone || fi.Entry.Maybe[acq.Key] {
				continue
			}
			if _, exists := acqsByKey[acq.Key]; !exists {
				candidateKeys = append(candidateKeys, acq.Key)
			}
			acqsByKey[acq.Key] = append(acqsByKey[acq.Key], acq)
		}
		if len(candidateKeys) == 0 {
			continue
		}
		heldAtRet := make(map[*ssa.Return]*lockset.LockReturn, len(fi.Returns))
		for _, lr := range fi.Returns {
			heldAtRet[lr.Ret] = lr
		}
		var allRets []*ssa.Return
		for _, b := range fi.Fn.Blocks {
			if b == fi.Fn.Recover || (b != fi.Fn.Blocks[0] && len(b.Preds) == 0) || len(b.Instrs) == 0 || unreachableBlock(b) {
				continue
			}
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
				allRets = append(allRets, ret)
			}
		}
		releasedRetCache := make(map[engine.LockKey]bool, len(candidateKeys))
		hasReleasedReturn := func(key engine.LockKey) bool {
			if res, cached := releasedRetCache[key]; cached {
				return res
			}
			res := false
			for _, ret := range allRets {
				if lr := heldAtRet[ret]; lr != nil && lr.HeldState().StrictLocal(key) {
					continue
				}
				for _, rel := range fi.Releases {
					if rel.Key == key && !unreachableBlock(rel.At.Block()) && engine.MayPrecede(rel.At, ret, nil) {
						res = true
						break
					}
				}
				if res {
					break
				}
			}
			releasedRetCache[key] = res
			return res
		}
		hasResults := fi.Fn.Signature.Results().Len() > 0
		exported := isExportedFunc(fi.Fn)
		returnsLocker := hasResults && returnsLockerInterface(fi.Fn.Signature)
		for _, lr := range fi.Returns {
			if lr.InTest && !ds.r.cfg.IncludeTests {
				continue
			}
			if unreachableBlock(lr.Ret.Block()) || lockPrecededByNoReturn(lr.Ret) {
				continue
			}
			for _, key := range candidateKeys {
				if !lr.HeldState().StrictLocal(key) {
					continue
				}
				if hasResults && !isUnexportedLockKey(key) && (exported || (key.Origin == engine.LockOriginParamField && key.FieldPath == "")) {
					continue
				}
				if returnsLocker && isEmbeddedMutexKey(key) {
					continue
				}
				acq := dominatingAcquire(acqsByKey[key], key, lr.Ret)
				if acq == nil {
					continue
				}
				if ds.isHandoffAcquire(fi.Fn, acq) || ds.hasReassignedLink(acq.Recv) {
					continue
				}
				if !hasReleasedReturn(key) {
					continue
				}
				if ds.hasInterveningPossibleUnlock(fi, acq, lr.Ret) {
					continue
				}
				pos := lr.Pos
				if !pos.IsValid() {
					pos = acq.Pos
				}
				name := lockDisplayName(fi.Fn, acq.Key)
				acqOp := lockOpName(acq.Mode, true)
				relOp := lockOpName(acq.Mode, false)
				evidence := []report.Evidence{
					{
						Pos:   acq.Pos,
						Label: fmt.Sprintf("%s acquired with %s here", name, acqOp),
					},
					{
						Pos:   pos,
						Label: fmt.Sprintf("returns without calling %s on %s", relOp, name),
						Kind:  report.StepConflict,
					},
				}
				ds.emit(fi.Fn, report.RuleMissingUnlock, pos, name,
					fmt.Sprintf("%s is not released on this return path", name),
					fmt.Sprintf("lock %s was acquired with %s at %s and is released on another path, but this return leaves it locked",
						name, acqOp, ds.r.atPos(acq.Pos)),
					evidence)
				break
			}
		}
	}
}

func isUnexportedLockKey(k engine.LockKey) bool {
	switch k.Origin {
	case engine.LockOriginParamField:
		if k.FieldPath == "" {
			return false
		}
		for _, seg := range strings.Split(k.FieldPath, ".") {
			if seg != "" && !token.IsExported(seg) {
				return true
			}
		}
		return false
	case engine.LockOriginGlobal:
		return k.Symbol != "" && !token.IsExported(k.Symbol)
	case engine.LockOriginGlobalField:
		if k.Symbol != "" && !token.IsExported(k.Symbol) {
			return true
		}
		for _, seg := range strings.Split(k.FieldPath, ".") {
			if seg != "" && !token.IsExported(seg) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (ds *deadlockState) hasInterveningPossibleUnlock(fi *lockset.FuncInfo, acq *lockset.LockAcquire, ret *ssa.Return) bool {
	visited := make(map[*ssa.Function]bool)
	for _, cs := range fi.Calls {
		if _, isDefer := cs.Instr.(*ssa.Defer); isDefer {
			if engine.MayPrecede(cs.Instr, ret, nil) {
				if len(cs.Callees) == 0 {
					return true
				}
				for _, callee := range cs.Callees {
					if cfi := ds.byFunc[callee]; cfi != nil && ds.localFuncHasInvokeLock(cfi, visited) {
						return true
					}
				}
			}
			continue
		}
		if !engine.MayPrecede(acq.Instr, cs.Instr, nil) || !engine.MayPrecede(cs.Instr, ret, nil) {
			continue
		}
		if len(cs.Callees) == 0 {
			for _, arg := range cs.Instr.Common().Args {
				if arg == acq.Recv {
					return true
				}
			}
			continue
		}
		for _, callee := range cs.Callees {
			if cfi := ds.byFunc[callee]; cfi != nil {
				if ds.localFuncHasInvokeLock(cfi, visited) {
					return true
				}
				continue
			}
			for _, arg := range cs.Instr.Common().Args {
				if arg == acq.Recv {
					return true
				}
			}
		}
	}
	return false
}

func (ds *deadlockState) localFuncHasInvokeLock(fi *lockset.FuncInfo, visited map[*ssa.Function]bool) bool {
	if visited[fi.Fn] {
		return false
	}
	visited[fi.Fn] = true
	if fi.Opaque || funcHasInvokeLockOp(fi.Fn) {
		return true
	}
	for _, cs := range fi.Calls {
		for _, callee := range cs.Callees {
			if cfi := ds.byFunc[callee]; cfi != nil && ds.localFuncHasInvokeLock(cfi, visited) {
				return true
			}
		}
	}
	return false
}

func lockPrecededByNoReturn(target ssa.Instruction) bool {
	fn := target.Parent()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || call == target || !lockNeverReturns(call) {
				continue
			}
			if engine.Dominates(call, target) {
				return true
			}
		}
	}
	return false
}

func lockNeverReturns(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg == nil {
		return false
	}
	pkg := callee.Pkg.Pkg.Path()
	name := callee.Name()
	switch pkg {
	case "os", "syscall":
		return name == "Exit"
	case "log":
		return name == "Fatal" || name == "Fatalf" || name == "Fatalln"
	case "testing":
		return name == "FailNow" || name == "Fatal" || name == "Fatalf" || name == "SkipNow" || name == "Skip" || name == "Skipf"
	case "runtime":
		return name == "Goexit"
	}
	return false
}

func dominatingAcquire(acquires []*lockset.LockAcquire, key engine.LockKey, target ssa.Instruction) *lockset.LockAcquire {
	var best *lockset.LockAcquire
	for _, acq := range acquires {
		if acq.Key == key && engine.Dominates(acq.Instr, target) {
			if best == nil || engine.Dominates(best.Instr, acq.Instr) {
				best = acq
			}
		}
	}
	return best
}

// hasInterveningLockTouch reports whether any nested closure in fi.Fn, any
// interface-based lock call in fi.Fn, or any call between from and to
// (including deferred calls when to is RunDefers and async go calls) could
// perform a lock acquisition or release.
func (ds *deadlockState) hasInterveningLockTouch(fi *lockset.FuncInfo, from, to ssa.Instruction) bool {
	if funcHasInvokeLockOp(fi.Fn) {
		return true
	}
	visited := make(map[*ssa.Function]bool)
	if ds.nestedClosureTouchesLock(fi.Fn, visited) {
		return true
	}
	_, toIsRunDefers := to.(*ssa.RunDefers)
	for _, cs := range fi.Calls {
		if toIsRunDefers {
			if _, isDefer := cs.Instr.(*ssa.Defer); isDefer && engine.MayPrecede(cs.Instr, to, nil) {
				if ds.callMayTouchLock(cs, visited) {
					return true
				}
			}
		}
		if from != to && engine.MayPrecede(from, cs.Instr, nil) && engine.MayPrecede(cs.Instr, to, nil) {
			if ds.callMayTouchLock(cs, visited) {
				return true
			}
		}
	}
	return false
}

func (ds *deadlockState) nestedClosureTouchesLock(fn *ssa.Function, visited map[*ssa.Function]bool) bool {
	for _, child := range ds.nestedFuncs[fn] {
		if ds.localFuncMayTouchLock(child, visited) {
			return true
		}
	}
	return false
}

func (ds *deadlockState) callMayTouchLock(cs *lockset.CallSite, visited map[*ssa.Function]bool) bool {
	if len(cs.Callees) == 0 || hasFuncArg(cs.Instr.Common()) {
		return true
	}
	for _, callee := range cs.Callees {
		if cfi := ds.byFunc[callee]; cfi != nil {
			if ds.localFuncMayTouchLock(cfi, visited) {
				return true
			}
			continue
		}
		if !isSafeForeignLockFree(callee) {
			return true
		}
	}
	return false
}

func (ds *deadlockState) localFuncMayTouchLock(fi *lockset.FuncInfo, visited map[*ssa.Function]bool) bool {
	if visited[fi.Fn] {
		return false
	}
	visited[fi.Fn] = true
	if fi.Opaque || funcHasLockOp(fi.Fn) {
		return true
	}
	if ds.nestedClosureTouchesLock(fi.Fn, visited) {
		return true
	}
	for _, cs := range fi.Calls {
		if ds.callMayTouchLock(cs, visited) {
			return true
		}
	}
	return false
}

func funcHasLockOp(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if ci, ok := instr.(ssa.CallInstruction); ok && lockset.IsLockOp(ci.Common()) {
				return true
			}
		}
	}
	return false
}

func funcHasInvokeLockOp(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if ci, ok := instr.(ssa.CallInstruction); ok && ci.Common().IsInvoke() && lockset.IsLockOp(ci.Common()) {
				return true
			}
		}
	}
	return false
}

func hasFuncArg(common *ssa.CallCommon) bool {
	for _, arg := range common.Args {
		if _, ok := arg.Type().Underlying().(*types.Signature); ok {
			return true
		}
	}
	return false
}

var safeForeignLockFreePkgs = map[string]bool{
	"bytes": true, "encoding/binary": true, "errors": true, "fmt": true,
	"log": true, "log/slog": true, "maps": true, "math": true,
	"path": true, "path/filepath": true, "slices": true, "sort": true,
	"strconv": true, "strings": true, "sync/atomic": true, "time": true,
	"unicode": true, "unicode/utf8": true,
}

func isSafeForeignLockFree(fn *ssa.Function) bool {
	if fn == nil || fn.Object() == nil || fn.Object().Pkg() == nil {
		return false
	}
	pkg := fn.Object().Pkg().Path()
	if safeForeignLockFreePkgs[pkg] {
		return true
	}
	if pkg == "sync" {
		name := fn.Object().Name()
		return name == "NewCond" || name == "RLocker"
	}
	return false
}

func unreachableBlock(b *ssa.BasicBlock) bool {
	for ; b != nil; b = b.Idom() {
		if len(b.Preds) != 1 {
			continue
		}
		pred := b.Preds[0]
		if len(pred.Instrs) == 0 {
			continue
		}
		branch, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If)
		if !ok || pred.Succs[0] == pred.Succs[1] {
			continue
		}
		if cond, ok := branch.Cond.(*ssa.Const); ok && cond.Value != nil && constant.BoolVal(cond.Value) != (pred.Succs[0] == b) {
			return true
		}
	}
	return false
}

func returnPos(b *ssa.BasicBlock) token.Pos {
	if b == nil || len(b.Instrs) == 0 {
		return token.NoPos
	}
	if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
		return ret.Pos()
	}
	return token.NoPos
}

func lockOpName(mode facts.LockMode, acquire bool) string {
	if acquire {
		if mode == facts.LockShared {
			return "RLock"
		}
		return "Lock"
	}
	if mode == facts.LockShared {
		return "RUnlock"
	}
	return "Unlock"
}

func mismatchedUnlockMsg(name string, heldMode, relMode facts.LockMode) string {
	return fmt.Sprintf("lock %s is released with %s while held with %s; use %s instead",
		name, lockOpName(relMode, false), lockOpName(heldMode, true), lockOpName(heldMode, false))
}

// noteReadLocks corrects the impact of a self-deadlock finding for two read
// locks. They block only if a writer waits between them.
func noteReadLocks(f *report.Finding, held, acquired facts.LockMode) {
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

type lockOrderEdge struct {
	fromID, toID     string
	fromName, toName string
	fromMode, toMode facts.LockMode
	paramIdx         int // >= 0 when both locks are fields of the same parameter; -1 otherwise
	gates            map[string]facts.LockMode
	fn               *ssa.Function
	instr            ssa.Instruction
	pos              token.Pos
}

func (ds *deadlockState) checkLockOrderInversions() {
	var edges []lockOrderEdge
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || fi.Entry.Init {
			continue
		}
		for _, acq := range fi.Acquires {
			if acq.Ambiguous || acq.InInit || acq.Private || (acq.InTest && !ds.r.cfg.IncludeTests) {
				continue
			}
			toID, toName, ok := canonicalLockID(fi.Fn, acq.Key)
			if !ok {
				continue
			}
			for heldKey, heldMode := range acq.Locks {
				if heldKey == acq.Key || !validOrderPair(heldKey, acq.Key) {
					continue
				}
				fromID, fromName, ok := canonicalLockID(fi.Fn, heldKey)
				if !ok || fromID == toID {
					continue
				}
				gates := make(map[string]facts.LockMode)
				for gKey, gMode := range acq.Locks {
					if gKey == heldKey || gKey == acq.Key {
						continue
					}
					if gID, _, ok := canonicalLockID(fi.Fn, gKey); ok {
						if prev, exists := gates[gID]; !exists || gMode == facts.LockExclusive {
							gates[gID] = gMode
						} else {
							gates[gID] = prev
						}
					}
				}
				paramIdx := -1
				if fi.Fn.Parent() == nil && heldKey.Origin == engine.LockOriginParamField && acq.Key.Origin == engine.LockOriginParamField && heldKey.ParamIdx == acq.Key.ParamIdx {
					if isValueLockPath(fi.Fn, acq.Key.ParamIdx, heldKey.FieldPath) && isValueLockPath(fi.Fn, acq.Key.ParamIdx, acq.Key.FieldPath) {
						paramIdx = acq.Key.ParamIdx
					}
				}
				edges = append(edges, lockOrderEdge{
					fromID:   fromID,
					toID:     toID,
					fromName: fromName,
					toName:   toName,
					fromMode: heldMode,
					toMode:   acq.Mode,
					paramIdx: paramIdx,
					gates:    gates,
					fn:       fi.Fn,
					instr:    acq.Instr,
					pos:      acq.Pos,
				})
			}
		}
	}
	if len(edges) < 2 {
		return
	}
	sched := newSchedule(ds.r.locks.Funcs)
	callerGateCache := make(map[*ssa.Function]map[string]facts.LockMode)
	for i := range edges {
		fn := edges[i].fn
		cg, ok := callerGateCache[fn]
		if !ok {
			cg = callerHeldGates(sched, fn)
			callerGateCache[fn] = cg
		}
		for gID, gMode := range cg {
			if gID == edges[i].fromID || gID == edges[i].toID {
				continue
			}
			if prev, exists := edges[i].gates[gID]; !exists || gMode == facts.LockExclusive {
				edges[i].gates[gID] = gMode
			} else {
				edges[i].gates[gID] = prev
			}
		}
	}
	type pairKey struct{ a, b string }
	byPair := make(map[pairKey][]lockOrderEdge)
	for _, e := range edges {
		k := pairKey{e.fromID, e.toID}
		byPair[k] = append(byPair[k], e)
	}
	keys := make([]pairKey, 0, len(byPair))
	for k := range byPair {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y pairKey) int {
		if x.a != y.a {
			return strings.Compare(x.a, y.a)
		}
		return strings.Compare(x.b, y.b)
	})
	reportedPairs := make(map[pairKey]bool)
	for _, k := range keys {
		if k.a >= k.b || reportedPairs[k] {
			continue
		}
		rev := pairKey{k.b, k.a}
		revEdges := byPair[rev]
		if len(revEdges) == 0 {
			continue
		}
		reported := false
		for _, e1 := range byPair[k] {
			for _, e2 := range revEdges {
				if sharesGate(e1.gates, e2.gates) {
					continue
				}
				if e1.fn == e2.fn && mutuallyExclusiveBranches(e1.instr, e2.instr) {
					continue
				}
				if serializedInMain(sched, e1.instr, e2.instr) {
					continue
				}
				if distinctLockInstances(sched, e1, e2) {
					continue
				}
				if (e1.fromMode != facts.LockExclusive && e2.toMode != facts.LockExclusive) ||
					(e1.toMode != facts.LockExclusive && e2.fromMode != facts.LockExclusive) {
					continue
				}
				reportedPairs[k] = true
				msg := fmt.Sprintf("lock %s is acquired while holding %s, opposite to the order at %s (%s before %s); this can cause a deadlock",
					e2.toName, e2.fromName, ds.r.atPos(e1.pos), e1.fromName, e1.toName)
				title := fmt.Sprintf("%s and %s are locked in opposite orders", e1.fromName, e1.toName)
				ds.emit(e2.fn, report.RuleLockOrder, e2.pos, e1.fromName+"<->"+e1.toName, title, msg, []report.Evidence{
					{Pos: e1.pos, Label: fmt.Sprintf("%s acquired while holding %s", e1.toName, e1.fromName), Kind: report.StepConflict},
					{Pos: e2.pos, Label: fmt.Sprintf("%s acquired while holding %s", e2.toName, e2.fromName), Kind: report.StepConflict},
				})
				reported = true
				break
			}
			if reported {
				break
			}
		}
	}
}

func mutuallyExclusiveBranches(a, b ssa.Instruction) bool {
	if a == nil || b == nil || a == b {
		return false
	}
	condsA := make(map[ssa.Value]bool)
	engine.Conditions(a, func(branch *ssa.If, holds bool) {
		condsA[branch.Cond] = holds
	})
	exclusive := false
	engine.Conditions(b, func(branch *ssa.If, holds bool) {
		if h, ok := condsA[branch.Cond]; ok && h != holds {
			exclusive = true
		}
	})
	return exclusive
}

func validOrderPair(a, b engine.LockKey) bool {
	isGlobal := func(o engine.LockOrigin) bool {
		return o == engine.LockOriginGlobal || o == engine.LockOriginGlobalField
	}
	if a.Origin == engine.LockOriginParamField && b.Origin == engine.LockOriginParamField {
		return a.ParamIdx == b.ParamIdx && a.FieldPath != b.FieldPath
	}
	return (a.Origin == engine.LockOriginParamField || isGlobal(a.Origin)) &&
		(b.Origin == engine.LockOriginParamField || isGlobal(b.Origin))
}

func canonicalLockID(fn *ssa.Function, k engine.LockKey) (id, display string, ok bool) {
	switch k.Origin {
	case engine.LockOriginGlobal:
		return k.PkgPath + "." + k.Symbol, k.Symbol, true
	case engine.LockOriginGlobalField:
		return k.PkgPath + "." + k.Symbol + "." + k.FieldPath, k.Symbol + "." + k.FieldPath, true
	case engine.LockOriginParamField:
		if k.FieldPath == "" {
			return "", "", false
		}
		frame := engine.Frame(fn)
		if k.ParamIdx < 0 || k.ParamIdx >= len(frame.Params) {
			return "", "", false
		}
		t := frame.Params[k.ParamIdx].Type()
		if ptr, isPtr := t.Underlying().(*types.Pointer); isPtr {
			t = ptr.Elem()
		}
		named, isNamed := types.Unalias(t).(*types.Named)
		if !isNamed || named.Origin().Obj().Pkg() == nil || named.Origin().Obj().Pkg().Path() == "sync" {
			return "", "", false
		}
		obj := named.Origin().Obj()
		return obj.Pkg().Path() + "." + obj.Name() + "." + k.FieldPath, obj.Name() + "." + k.FieldPath, true
	}
	return "", "", false
}

func lockDisplayName(fn *ssa.Function, k engine.LockKey) string {
	if _, name, ok := canonicalLockID(fn, k); ok {
		return name
	}
	return k.String()
}

func sharesGate(a, b map[string]facts.LockMode) bool {
	for k, modeA := range a {
		if modeB, ok := b[k]; ok && (modeA == facts.LockExclusive || modeB == facts.LockExclusive) {
			return true
		}
	}
	return false
}

// isValueLockPath reports whether walking fieldPath from fn.Params[paramIdx]
// traverses only embedded/value fields (no pointer dereference after the root
// receiver pointer). This ensures two distinct struct allocations cannot share
// the same underlying mutex via a pointer field such as *sync.Mutex.
func isValueLockPath(fn *ssa.Function, paramIdx int, fieldPath string) bool {
	if fn == nil || fn.Parent() != nil || paramIdx < 0 || paramIdx >= len(fn.Params) || fieldPath == "" {
		return false
	}
	t := types.Unalias(fn.Params[paramIdx].Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	for _, step := range strings.Split(fieldPath, ".") {
		st, ok := t.Underlying().(*types.Struct)
		if !ok {
			return false
		}
		var fv *types.Var
		for i := range st.NumFields() {
			if f := st.Field(i); f.Name() == step {
				fv = f
				break
			}
		}
		if fv == nil {
			return false
		}
		ft := types.Unalias(fv.Type())
		if _, isPtr := ft.(*types.Pointer); isPtr {
			return false
		}
		t = ft
	}
	return true
}

// hasExhaustiveDirectCallers reports whether every possible call to fn in the
// program is a known direct call/go site in sched (not exported, not a closure,
// not taken as a function value, not marked Entry.Unknown).
func hasExhaustiveDirectCallers(sched *schedule, fn *ssa.Function) bool {
	if sched == nil || fn == nil || fn.Parent() != nil || sched.calledFromOutside(fn) {
		return false
	}
	if fi := sched.infos[fn]; fi == nil || fi.Entry.Unknown {
		return false
	}
	for _, fi := range sched.infos {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.MakeClosure:
					if x.Fn == fn {
						return false
					}
				case ssa.CallInstruction:
					common := x.Common()
					for _, arg := range common.Args {
						if arg == fn {
							return false
						}
					}
				default:
					var ops [8]*ssa.Value
					for _, op := range instr.Operands(ops[:0]) {
						if op != nil && *op == fn {
							return false
						}
					}
				}
			}
		}
	}
	return true
}

// isMainFunc reports whether fn is the single-execution main.main entry point.
func isMainFunc(fn *ssa.Function) bool {
	return fn != nil && fn.Parent() == nil && fn.Name() == "main" && fn.Pkg != nil && fn.Pkg.Pkg.Name() == "main"
}

// serializedInMain reports whether both a and b are reachable only from the
// single-execution main.main entry point without any goroutine spawn.
func serializedInMain(sched *schedule, a, b ssa.Instruction) bool {
	if sched == nil || a == nil || b == nil {
		return false
	}
	if a.Parent() != nil && !isMainFunc(a.Parent()) && !hasExhaustiveDirectCallers(sched, a.Parent()) {
		return false
	}
	if b.Parent() != nil && !isMainFunc(b.Parent()) && !hasExhaustiveDirectCallers(sched, b.Parent()) {
		return false
	}
	rootsA := sched.roots(a, anyRoot)
	rootsB := sched.roots(b, anyRoot)
	if len(rootsA) != 1 || len(rootsB) != 1 {
		return false
	}
	ra, rb := rootsA[0], rootsB[0]
	return !ra.started && !rb.started && ra.fn == rb.fn && isMainFunc(ra.fn)
}

// callerHeldGates returns the intersection of package-global locks held at
// every direct call site of fn, when all callers of fn are exhaustively known
// and none are async. Only global locks are inherited so distinct parameter
// lock instances across callers cannot be conflated.
func callerHeldGates(sched *schedule, fn *ssa.Function) map[string]facts.LockMode {
	if !hasExhaustiveDirectCallers(sched, fn) || len(sched.starts[fn]) > 0 {
		return nil
	}
	sites := sched.callers[fn]
	if len(sites) == 0 {
		return nil
	}
	var common map[string]facts.LockMode
	for _, site := range sites {
		callerFn := site.Instr.Parent()
		callerFi := sched.infos[callerFn]
		if callerFi == nil {
			return nil
		}
		pt, ok := callerFi.PointAt(site.Instr)
		if !ok || len(pt.Locks) == 0 {
			return nil
		}
		here := make(map[string]facts.LockMode, len(pt.Locks))
		for k, mode := range pt.Locks {
			if k.Origin != engine.LockOriginGlobal && k.Origin != engine.LockOriginGlobalField {
				continue
			}
			if id, _, ok := canonicalLockID(callerFn, k); ok {
				if prev, exists := here[id]; !exists || mode == facts.LockExclusive {
					here[id] = mode
				} else {
					here[id] = prev
				}
			}
		}
		if common == nil {
			common = here
		} else {
			for id, mode := range common {
				if m2, ok := here[id]; !ok {
					delete(common, id)
				} else if mode != facts.LockExclusive || m2 != facts.LockExclusive {
					common[id] = facts.LockShared
				}
			}
		}
		if len(common) == 0 {
			return nil
		}
	}
	return common
}

// distinctLockInstances reports whether e1 and e2 lock value fields of a
// parameter whose call/go arguments across all exhaustively known call sites
// resolve to completely disjoint local allocations.
func distinctLockInstances(sched *schedule, e1, e2 lockOrderEdge) bool {
	if sched == nil || e1.paramIdx < 0 || e2.paramIdx < 0 {
		return false
	}
	allocs1, ok1 := paramCallAllocs(sched, e1.fn, e1.paramIdx)
	if !ok1 {
		return false
	}
	allocs2, ok2 := paramCallAllocs(sched, e2.fn, e2.paramIdx)
	if !ok2 {
		return false
	}
	for a := range allocs1 {
		if allocs2[a] {
			return false
		}
	}
	return true
}

func paramCallAllocs(sched *schedule, fn *ssa.Function, paramIdx int) (map[*ssa.Alloc]bool, bool) {
	if !hasExhaustiveDirectCallers(sched, fn) {
		return nil, false
	}
	sites := append(slices.Clone(sched.callers[fn]), sched.starts[fn]...)
	if len(sites) == 0 {
		return nil, false
	}
	out := make(map[*ssa.Alloc]bool)
	for _, site := range sites {
		common := site.Instr.Common()
		if common.IsInvoke() || paramIdx >= len(common.Args) {
			return nil, false
		}
		arg := peelLockArg(common.Args[paramIdx])
		alloc, ok := arg.(*ssa.Alloc)
		if !ok {
			return nil, false
		}
		out[alloc] = true
	}
	return out, len(out) > 0
}

func peelLockArg(v ssa.Value) ssa.Value {
	for range 6 {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if val, ok := engine.SoleValue(x.X); ok {
					v = val
					continue
				}
			}
		case *ssa.FreeVar:
			if val, ok := engine.CapturedValue(x); ok {
				v = val
				continue
			}
		}
		break
	}
	return v
}

func (r *runner) atPos(pos token.Pos) string {
	p := r.pass.Fset.Position(pos)
	return fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line)
}

func (ds *deadlockState) emit(fn *ssa.Function, rule string, pos token.Pos, what, title, msg string, evidence []report.Evidence) *report.Finding {
	if ds.reported[pos] {
		return nil
	}
	ds.reported[pos] = true
	symbol := engine.Frame(fn).RelString(ds.r.pass.Pkg) + ":" + what
	f := report.Emit(ds.r.pass, rule, pos, symbol, msg, evidence)
	f.Title = title
	ds.r.findings = append(ds.r.findings, f)
	return &ds.r.findings[len(ds.r.findings)-1]
}

type condLockSpec struct {
	muPath string
	mode   facts.LockMode
	ambig  bool
}

func (ds *deadlockState) checkCondWaitUnlocked() {
	type condWaitSite struct {
		fi *lockset.FuncInfo
		cs *lockset.CallSite
	}
	var waits []condWaitSite
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || len(fi.Calls) == 0 {
			continue
		}
		for _, cs := range fi.Calls {
			if cs.Async || !isCondWaitCall(cs.Instr) {
				continue
			}
			if !ds.r.cfg.IncludeTests && ds.r.inTestFile(cs.Instr.Pos()) {
				continue
			}
			if unreachableBlock(cs.Instr.Block()) || lockPrecededByNoReturn(cs.Instr) {
				continue
			}
			waits = append(waits, condWaitSite{fi: fi, cs: cs})
		}
	}
	if len(waits) == 0 {
		return
	}

	condLocks, hasCondLStore := ds.scanCondLocks()
	if hasCondLStore {
		return
	}
	pkgHasInvokeLock := false
	calledInPkg := make(map[*ssa.Function]bool)
	for _, fi := range ds.r.locks.Funcs {
		if funcHasInvokeLockOp(fi.Fn) {
			pkgHasInvokeLock = true
		}
		for _, cs := range fi.Calls {
			for _, callee := range cs.Callees {
				calledInPkg[callee] = true
			}
		}
	}
	for _, w := range waits {
		fi, cs := w.fi, w.cs
		recv := cs.Instr.Common().Args[0]
		muKey, expectedMode, base, ok := resolveCondWaitLock(fi.Fn, recv, condLocks)
		if !ok || ds.isHandoffLock(fi.Fn, muKey) || ds.hasReassignedLink(base) {
			continue
		}
		name := lockDisplayName(fi.Fn, muKey)
		wantOp := lockOpName(expectedMode, true)

		// Case 1: held locally in the wrong mode (e.g. RLock when Lock is required,
		// or Lock when RLocker() is required).
		if heldMode, ok := cs.Held.LocalMode(muKey); ok && heldMode != expectedMode {
			acq := dominatingAcquire(fi.Acquires, muKey, cs.Instr)
			if acq != nil && acq.Mode == heldMode && !ds.hasInterveningLockTouch(fi, acq.Instr, cs.Instr) {
				haveOp := lockOpName(heldMode, true)
				evidence := []report.Evidence{
					{Pos: acq.Pos, Label: fmt.Sprintf("%s acquired with %s here", name, haveOp)},
					{Pos: cs.Instr.Pos(), Label: fmt.Sprintf("sync.Cond.Wait requires %s on %s", wantOp, name), Kind: report.StepConflict},
				}
				ds.emit(fi.Fn, report.RuleCondWaitUnlocked, cs.Instr.Pos(), name,
					fmt.Sprintf("sync.Cond.Wait called while %s is held with %s instead of %s", name, haveOp, wantOp),
					fmt.Sprintf("sync.Cond.Wait requires %s on %s, but %s was acquired with %s at %s; Wait unlocks %s and will fail at runtime",
						wantOp, name, name, haveOp, ds.r.atPos(acq.Pos), name),
					evidence)
			}
			continue
		}

		if !cs.Held.DefinitelyNotLocal(muKey) {
			continue
		}

		// Case 2: explicitly acquired and unlocked earlier in the same function before Wait.
		if acq := dominatingAcquire(fi.Acquires, muKey, cs.Instr); acq != nil {
			var prev *lockset.LockRelease
			for _, rel := range fi.Releases {
				if rel.Key == muKey && !rel.IsDefer && !unreachableBlock(rel.At.Block()) &&
					engine.MayPrecede(acq.Instr, rel.At, nil) && engine.MayPrecede(rel.At, cs.Instr, nil) {
					prev = rel
					break
				}
			}
			if prev != nil && !ds.hasInterveningLockTouch(fi, acq.Instr, cs.Instr) {
				evidence := []report.Evidence{
					{Pos: acq.Pos, Label: fmt.Sprintf("%s acquired here", name)},
					{Pos: prev.Pos, Label: fmt.Sprintf("%s unlocked here", name), Kind: report.StepConflict},
					{Pos: cs.Instr.Pos(), Label: fmt.Sprintf("sync.Cond.Wait called while %s is unlocked", name), Kind: report.StepConflict},
				}
				ds.emit(fi.Fn, report.RuleCondWaitUnlocked, cs.Instr.Pos(), name,
					fmt.Sprintf("sync.Cond.Wait called after %s was unlocked", name),
					fmt.Sprintf("sync.Cond.Wait is called here after %s was already unlocked at %s; Wait requires %s to be held",
						name, ds.r.atPos(prev.Pos), name),
					evidence)
				continue
			}
		}

		// Case 3: never locked on entry (known empty entry context) and never locked locally.
		isMain := fi.Fn.Parent() == nil && fi.Fn.Signature.Recv() == nil && fi.Fn.Name() == "main" && ds.r.pass.Pkg.Name() == "main"
		knownEmptyEntry := isDirectGoOnly(fi.Fn) || isMain ||
			(!pkgHasInvokeLock && (fi.Entry.Async || (!isExportedFunc(fi.Fn) && calledInPkg[fi.Fn])))
		if knownEmptyEntry && !fi.Entry.Unknown && fi.Entry.Locks[muKey] == facts.LockNone && !fi.Entry.Maybe[muKey] {
			if !ds.hasLockTouchBefore(fi, cs.Instr) {
				evidence := []report.Evidence{
					{Pos: cs.Instr.Pos(), Label: fmt.Sprintf("sync.Cond.Wait called without holding %s", name), Kind: report.StepConflict},
				}
				ds.emit(fi.Fn, report.RuleCondWaitUnlocked, cs.Instr.Pos(), name,
					fmt.Sprintf("sync.Cond.Wait called without holding %s", name),
					fmt.Sprintf("sync.Cond.Wait is called here without holding %s (%s required); Wait unlocks its locker and will fail at runtime",
						name, wantOp),
					evidence)
			}
		}
	}
}

// isDirectGoOnly reports whether fn is only ever launched directly via a go
// statement (never called synchronously, deferred, stored, or passed as a value).
func isDirectGoOnly(fn *ssa.Function) bool {
	if fn.Parent() == nil || fn.Referrers() == nil {
		return false
	}
	foundGo := false
	checkRefs := func(v ssa.Value) bool {
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.Go:
				if r.Call.Value == v {
					foundGo = true
					continue
				}
				return false
			default:
				return false
			}
		}
		return true
	}
	for _, ref := range *fn.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.MakeClosure:
			if !checkRefs(r) {
				return false
			}
		case *ssa.Go:
			if r.Call.Value == fn {
				foundGo = true
				continue
			}
			return false
		default:
			return false
		}
	}
	return foundGo
}

// hasLockTouchBefore reports whether any interface lock op, nested closure
// touching locks, or call strictly before target in fi could touch a lock.
func (ds *deadlockState) hasLockTouchBefore(fi *lockset.FuncInfo, target ssa.Instruction) bool {
	if funcHasInvokeLockOp(fi.Fn) {
		return true
	}
	visited := make(map[*ssa.Function]bool)
	if ds.nestedClosureTouchesLock(fi.Fn, visited) {
		return true
	}
	for _, cs := range fi.Calls {
		if cs.Instr == target {
			continue
		}
		if engine.MayPrecede(cs.Instr, target, nil) && ds.callMayTouchLock(cs, visited) {
			return true
		}
	}
	return false
}

func isCondWaitCall(instr ssa.CallInstruction) bool {
	common := instr.Common()
	if common.IsInvoke() || len(common.Args) != 1 {
		return false
	}
	callee := common.StaticCallee()
	if callee == nil {
		return false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Name() != "Wait" || m.Pkg() == nil || m.Pkg().Path() != "sync" {
		return false
	}
	recv := m.Signature().Recv()
	if recv == nil {
		return false
	}
	t := recv.Type()
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj() != nil && named.Obj().Name() == "Cond"
}

func isSyncCondPtrField(addrType types.Type) bool {
	p1, ok := addrType.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	p2, ok := p1.Elem().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := types.Unalias(p2.Elem()).(*types.Named)
	return ok && named.Obj() != nil && named.Obj().Pkg() != nil &&
		named.Obj().Pkg().Path() == "sync" && named.Obj().Name() == "Cond"
}

func newCondLockerArg(v ssa.Value) (ssa.Value, bool) {
	call, ok := v.(*ssa.Call)
	if !ok || call.Call.IsInvoke() || len(call.Call.Args) != 1 {
		return nil, false
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil, false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Name() != "NewCond" || m.Pkg() == nil || m.Pkg().Path() != "sync" || m.Signature().Recv() != nil {
		return nil, false
	}
	arg := call.Call.Args[0]
	if mi, ok := arg.(*ssa.MakeInterface); ok {
		arg = mi.X
	}
	return arg, true
}

// extractCondLockerSpec checks whether lockerArg (from sync.NewCond(lockerArg))
// refers to a mutex field on the same base struct as condBase, returning the
// relative field path and expected lock mode (LockExclusive or LockShared).
func extractCondLockerSpec(condBase, lockerArg ssa.Value) (muPath string, mode facts.LockMode, ok bool) {
	mode = facts.LockExclusive
	cur := lockerArg
	// Handle rw.RLocker() -> LockShared on rw.
	if call, isCall := cur.(*ssa.Call); isCall && !call.Call.IsInvoke() && len(call.Call.Args) == 1 {
		if callee := call.Call.StaticCallee(); callee != nil {
			if m, isFn := callee.Object().(*types.Func); isFn && m.Name() == "RLocker" && m.Pkg() != nil && m.Pkg().Path() == "sync" {
				cur = call.Call.Args[0]
				mode = facts.LockShared
			}
		}
	}
	cur = unwrapLockAddr(cur)
	if !isSyncMutexPtr(cur.Type()) {
		return "", facts.LockNone, false
	}
	var parts []string
	for {
		fa, isFA := cur.(*ssa.FieldAddr)
		if !isFA {
			return "", facts.LockNone, false
		}
		st, isStruct := fa.X.Type().Underlying().(*types.Pointer)
		if !isStruct {
			return "", facts.LockNone, false
		}
		str, isStr := st.Elem().Underlying().(*types.Struct)
		if !isStr || fa.Field >= str.NumFields() {
			return "", facts.LockNone, false
		}
		parts = append(parts, str.Field(fa.Field).Name())
		if sameBaseExpr(fa.X, condBase) {
			slices.Reverse(parts)
			return strings.Join(parts, "."), mode, true
		}
		cur = fa.X
	}
}

func sameBaseExpr(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	fa, okA := a.(*ssa.FieldAddr)
	fb, okB := b.(*ssa.FieldAddr)
	if okA && okB && fa.Field == fb.Field {
		return sameBaseExpr(fa.X, fb.X)
	}
	ua, okA := a.(*ssa.UnOp)
	ub, okB := b.(*ssa.UnOp)
	if okA && okB && ua.Op == token.MUL && ub.Op == token.MUL {
		return sameBaseExpr(ua.X, ub.X)
	}
	return false
}

func isSyncCondLField(fa *ssa.FieldAddr) bool {
	ptr, ok := fa.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := types.Unalias(ptr.Elem()).(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil ||
		named.Obj().Pkg().Path() != "sync" || named.Obj().Name() != "Cond" {
		return false
	}
	st, ok := named.Underlying().(*types.Struct)
	return ok && fa.Field < st.NumFields() && st.Field(fa.Field).Name() == "L"
}

func condFieldAddrEscapes(fa *ssa.FieldAddr) bool {
	if fa.Referrers() == nil {
		return false
	}
	for _, ref := range *fa.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if r.Op != token.MUL {
				return true
			}
		case *ssa.Store:
			if r.Addr != fa {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func (ds *deadlockState) scanCondLocks() (map[engine.FieldKey]condLockSpec, bool) {
	specs := make(map[engine.FieldKey]condLockSpec)
	for _, fi := range ds.r.locks.Funcs {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				if fa, ok := instr.(*ssa.FieldAddr); ok && isSyncCondPtrField(fa.Type()) {
					if condFieldAddrEscapes(fa) {
						if fk, ok := engine.ResolveFieldKey(fa); ok {
							cur := specs[fk]
							cur.ambig = true
							specs[fk] = cur
						}
					}
					continue
				}
				st, ok := instr.(*ssa.Store)
				if !ok {
					continue
				}
				fa, ok := st.Addr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				if isSyncCondLField(fa) {
					return nil, true
				}
				if !isSyncCondPtrField(fa.Type()) {
					continue
				}
				fk, ok := engine.ResolveFieldKey(fa)
				if !ok {
					continue
				}
				if isNilConst(st.Val) {
					continue
				}
				cur := specs[fk]
				if cur.ambig {
					continue
				}
				lockerArg, ok := newCondLockerArg(st.Val)
				if !ok {
					cur.ambig = true
					specs[fk] = cur
					continue
				}
				muPath, mode, ok := extractCondLockerSpec(fa.X, lockerArg)
				if !ok {
					cur.ambig = true
					specs[fk] = cur
					continue
				}
				if cur.muPath != "" && (cur.muPath != muPath || cur.mode != mode) {
					cur.ambig = true
					specs[fk] = cur
					continue
				}
				specs[fk] = condLockSpec{muPath: muPath, mode: mode}
			}
		}
	}
	return specs, false
}

func resolveCondWaitLock(fn *ssa.Function, recv ssa.Value, condLocks map[engine.FieldKey]condLockSpec) (engine.LockKey, facts.LockMode, ssa.Value, bool) {
	// Case A: field s.cond loaded from struct.
	if load, ok := recv.(*ssa.UnOp); ok && load.Op == token.MUL {
		if fa, ok := load.X.(*ssa.FieldAddr); ok && isSyncCondPtrField(fa.Type()) {
			fk, ok := engine.ResolveFieldKey(fa)
			if !ok {
				return engine.LockKey{}, facts.LockNone, nil, false
			}
			spec, ok := condLocks[fk]
			if !ok || spec.ambig || spec.muPath == "" {
				return engine.LockKey{}, facts.LockNone, nil, false
			}
			baseKey, ok := engine.ResolveLockKey(fa.X, fn)
			if !ok {
				return engine.LockKey{}, facts.LockNone, nil, false
			}
			return baseKey.Append(spec.muPath), spec.mode, fa.X, true
		}
	}
	// Case B: direct sync.NewCond(&mu) in the same function.
	if lockerArg, ok := newCondLockerArg(recv); ok {
		mode := facts.LockExclusive
		cur := lockerArg
		if call, isCall := cur.(*ssa.Call); isCall && !call.Call.IsInvoke() && len(call.Call.Args) == 1 {
			if callee := call.Call.StaticCallee(); callee != nil {
				if m, isFn := callee.Object().(*types.Func); isFn && m.Name() == "RLocker" && m.Pkg() != nil && m.Pkg().Path() == "sync" {
					cur = call.Call.Args[0]
					mode = facts.LockShared
				}
			}
		}
		if !isSyncMutexPtr(unwrapLockAddr(cur).Type()) {
			return engine.LockKey{}, facts.LockNone, nil, false
		}
		if key, ok := engine.ResolveLockKey(cur, fn); ok {
			return key, mode, cur, true
		}
	}
	return engine.LockKey{}, facts.LockNone, nil, false
}

type onceDoSite struct {
	fi    *lockset.FuncInfo
	instr ssa.CallInstruction
	recv  ssa.Value
	cb    ssa.Value
}

type uncondOnce struct {
	key     engine.LockKey
	pos     token.Pos
	callPos token.Pos
	nextFn  *ssa.Function
	nextKey engine.LockKey
}

func isOnceDoCall(instr ssa.CallInstruction) (recv, cb ssa.Value, ok bool) {
	common := instr.Common()
	if common.IsInvoke() || len(common.Args) != 2 {
		return nil, nil, false
	}
	callee := common.StaticCallee()
	if callee == nil {
		return nil, nil, false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Name() != "Do" || m.Pkg() == nil || m.Pkg().Path() != "sync" {
		return nil, nil, false
	}
	r := m.Signature().Recv()
	if r == nil {
		return nil, nil, false
	}
	t := types.Unalias(r.Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	named, ok := t.(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Name() != "Once" {
		return nil, nil, false
	}
	return common.Args[0], common.Args[1], true
}

// checkSyncOnceDeadlocks reports recursive sync.Once.Do calls where the
// callback passed to o.Do(f) unconditionally calls o.Do(...) on the same
// sync.Once directly or through a chain of unconditional static calls.
func (ds *deadlockState) checkSyncOnceDeadlocks() {
	var sites []onceDoSite
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || len(fi.Calls) == 0 {
			continue
		}
		for _, cs := range fi.Calls {
			if cs.Async {
				continue
			}
			recv, cb, ok := isOnceDoCall(cs.Instr)
			if !ok {
				continue
			}
			if unreachableBlock(cs.Instr.Block()) || lockPrecededByNoReturn(cs.Instr) {
				continue
			}
			sites = append(sites, onceDoSite{fi: fi, instr: cs.Instr, recv: recv, cb: cb})
		}
	}
	if len(sites) == 0 {
		return
	}

	uncond := ds.buildUncondOnceDos(sites)
	for _, s := range sites {
		if !ds.r.cfg.IncludeTests && ds.r.inTestFile(s.instr.Pos()) {
			continue
		}
		if ds.hasReassignedLink(s.recv) {
			continue
		}
		cbFn := resolveFuncOrBoundMethod(ds.r.locks.Package, s.cb)
		if cbFn == nil {
			continue
		}

		// Case A: local var once sync.Once captured by an inline closure.
		if alloc, ok := s.recv.(*ssa.Alloc); ok {
			if mc, isMC := s.cb.(*ssa.MakeClosure); isMC && cbFn.Parent() != nil {
				if innerPos, hit := findDirectLocalOnceDo(cbFn, mc, alloc); hit {
					evidence := []report.Evidence{
						{Pos: s.instr.Pos(), Label: "sync.Once.Do entered here"},
						{Pos: innerPos, Label: "same sync.Once.Do called recursively here", Kind: report.StepConflict},
					}
					ds.emit(s.fi.Fn, report.RuleSelfDeadlock, innerPos, "once",
						"sync.Once.Do is called recursively on the same sync.Once",
						fmt.Sprintf("sync.Once.Do entered at %s recursively calls Do on the same sync.Once here, causing a self-deadlock",
							ds.r.atPos(s.instr.Pos())),
						evidence)
				}
			}
			continue
		}

		outerKey, ok := engine.ResolveLockKey(s.recv, s.fi.Fn)
		if !ok {
			continue
		}
		// Resolve receiver binding when s.cb is a bound method (e.g. s.once.Do(s.doInit)).
		var boundRecv ssa.Value
		if mc, isMC := s.cb.(*ssa.MakeClosure); isMC {
			if fn, ok := mc.Fn.(*ssa.Function); ok && strings.HasPrefix(fn.Synthetic, "bound method") && len(mc.Bindings) > 0 {
				boundRecv = mc.Bindings[0]
			}
		}

		for _, uo := range uncond[cbFn] {
			mapped, ok := mapOnceKeyFromCallback(uo.key, cbFn, s.fi.Fn, boundRecv)
			if !ok || mapped != outerKey {
				continue
			}
			name := lockDisplayName(s.fi.Fn, outerKey)
			evidence := []report.Evidence{
				{Pos: s.instr.Pos(), Label: fmt.Sprintf("%s.Do entered here", name)},
			}
			hops := reconstructOnceHops(uncond, uo)
			for _, hop := range hops {
				evidence = append(evidence, report.Evidence{
					Pos:   hop.pos,
					Label: fmt.Sprintf("calls %s", hop.name),
					Kind:  report.StepCall,
				})
			}
			evidence = append(evidence, report.Evidence{
				Pos:   uo.pos,
				Label: fmt.Sprintf("%s.Do called recursively here", name),
				Kind:  report.StepConflict,
			})
			ds.emit(s.fi.Fn, report.RuleSelfDeadlock, uo.pos, name,
				fmt.Sprintf("%s.Do is called recursively", name),
				fmt.Sprintf("%s.Do entered at %s recursively calls %s.Do here, causing a self-deadlock",
					name, ds.r.atPos(s.instr.Pos()), name),
				evidence)
			break
		}
	}
}

func (ds *deadlockState) buildUncondOnceDos(sites []onceDoSite) map[*ssa.Function][]uncondOnce {
	byFn := make(map[*ssa.Function]map[engine.LockKey]uncondOnce)
	order := make(map[*ssa.Function][]uncondOnce)
	frontierUOs := make(map[*ssa.Function][]uncondOnce)
	var frontierFns []*ssa.Function

	// Round 0: direct unconditional o.Do(...) calls.
	for _, s := range sites {
		if !unconditionalInstr(s.fi.Fn, s.instr) || ds.hasReassignedLink(s.recv) {
			continue
		}
		key, ok := engine.ResolveLockKey(s.recv, s.fi.Fn)
		if !ok {
			continue
		}
		m := byFn[s.fi.Fn]
		if m == nil {
			m = make(map[engine.LockKey]uncondOnce)
			byFn[s.fi.Fn] = m
		}
		if _, exists := m[key]; !exists {
			uo := uncondOnce{key: key, pos: s.instr.Pos()}
			m[key] = uo
			order[s.fi.Fn] = append(order[s.fi.Fn], uo)
			if len(frontierUOs[s.fi.Fn]) == 0 {
				frontierFns = append(frontierFns, s.fi.Fn)
			}
			frontierUOs[s.fi.Fn] = append(frontierUOs[s.fi.Fn], uo)
		}
	}
	if len(frontierFns) == 0 {
		return nil
	}

	type revEdge struct {
		caller *lockset.FuncInfo
		cs     *lockset.CallSite
	}
	callersOf := make(map[*ssa.Function][]revEdge)
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque {
			continue
		}
		for _, cs := range fi.Calls {
			if cs.Async || len(cs.Callees) != 1 || cs.Instr.Common().StaticCallee() == nil {
				continue
			}
			if _, _, isOnce := isOnceDoCall(cs.Instr); isOnce {
				continue
			}
			calleeFI := ds.byFunc[cs.Callees[0]]
			if calleeFI == nil || calleeFI.Opaque {
				continue
			}
			if !unconditionalInstr(fi.Fn, cs.Instr) {
				continue
			}
			callersOf[calleeFI.Fn] = append(callersOf[calleeFI.Fn], revEdge{caller: fi, cs: cs})
		}
	}

	for range maxSelfDeadlockDepth - 1 {
		nextUOs := make(map[*ssa.Function][]uncondOnce)
		var nextFns []*ssa.Function
		for _, calleeFn := range frontierFns {
			newUOs := frontierUOs[calleeFn]
			edges := callersOf[calleeFn]
			if len(edges) == 0 {
				continue
			}
			for _, edge := range edges {
				fi := edge.caller
				cs := edge.cs
				for _, uo := range newUOs {
					if ds.hasReassignedArg(cs.Instr.Common(), calleeFn, uo.key) {
						continue
					}
					callerKey, ok := lockset.KeyInCaller(uo.key, cs.Instr.Common(), calleeFn, fi.Fn)
					if !ok {
						continue
					}
					m := byFn[fi.Fn]
					if m != nil {
						if _, exists := m[callerKey]; exists {
							continue
						}
					} else {
						m = make(map[engine.LockKey]uncondOnce)
						byFn[fi.Fn] = m
					}
					nextUO := uncondOnce{
						key:     callerKey,
						pos:     uo.pos,
						callPos: cs.Instr.Pos(),
						nextFn:  calleeFn,
						nextKey: uo.key,
					}
					m[callerKey] = nextUO
					order[fi.Fn] = append(order[fi.Fn], nextUO)
					if len(nextUOs[fi.Fn]) == 0 {
						nextFns = append(nextFns, fi.Fn)
					}
					nextUOs[fi.Fn] = append(nextUOs[fi.Fn], nextUO)
				}
			}
		}
		if len(nextFns) == 0 {
			break
		}
		frontierFns = nextFns
		frontierUOs = nextUOs
	}
	return order
}

func mapOnceKeyFromCallback(k engine.LockKey, cbFn, callerFn *ssa.Function, boundRecv ssa.Value) (engine.LockKey, bool) {
	if k.IsGlobal() {
		return k, true
	}
	// Inline closure shares the enclosing frame's LockKey.
	if cbFn.Parent() != nil && engine.Frame(cbFn) == engine.Frame(callerFn) {
		return k, true
	}
	// Bound method: ParamIdx 0 maps to boundRecv in callerFn.
	if boundRecv != nil && k.Origin == engine.LockOriginParamField && k.ParamIdx == 0 {
		baseKey, ok := engine.ResolveLockKey(boundRecv, callerFn)
		if !ok {
			return engine.LockKey{}, false
		}
		if k.FieldPath == "" {
			return baseKey, true
		}
		return baseKey.Append(k.FieldPath), true
	}
	return engine.LockKey{}, false
}

func findDirectLocalOnceDo(cbFn *ssa.Function, mc *ssa.MakeClosure, alloc *ssa.Alloc) (token.Pos, bool) {
	fvIdx := -1
	for i, b := range mc.Bindings {
		if b == alloc {
			fvIdx = i
			break
		}
	}
	if fvIdx < 0 || fvIdx >= len(cbFn.FreeVars) {
		return token.NoPos, false
	}
	fv := cbFn.FreeVars[fvIdx]
	for _, blk := range cbFn.Blocks {
		for _, instr := range blk.Instrs {
			ci, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			if _, isGo := instr.(*ssa.Go); isGo {
				continue
			}
			recv, _, ok := isOnceDoCall(ci)
			if !ok || recv != fv {
				continue
			}
			if !unreachableBlock(blk) && unconditionalInstr(cbFn, instr) {
				return instr.Pos(), true
			}
		}
	}
	return token.NoPos, false
}

func reconstructOnceHops(uncond map[*ssa.Function][]uncondOnce, start uncondOnce) []callHop {
	if start.nextFn == nil {
		return nil
	}
	var hops []callHop
	cur := start
	for cur.nextFn != nil && len(hops) < maxSelfDeadlockDepth {
		hops = append(hops, callHop{pos: cur.callPos, name: cur.nextFn.Name()})
		var found bool
		for _, uo := range uncond[cur.nextFn] {
			if uo.key == cur.nextKey {
				cur = uo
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
