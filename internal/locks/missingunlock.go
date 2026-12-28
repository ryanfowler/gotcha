package locks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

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
			if (r.Op == token.EQL || r.Op == token.NEQ) && (engine.IsNilConst(r.X) || engine.IsNilConst(r.Y)) {
				continue
			}
			return true
		default:
			if !isDirectLockOpRecv(ref, v) {
				return true
			}
		}
	}
	return false
}

// isOnlyDeferredClosure reports whether closure fn is only used as the callee
// of one or more defer statements in its parent function.
func isOnlyDeferredClosure(fn *ssa.Function) bool {
	if fn.Parent() == nil {
		return false
	}
	foundDefer := false
	var checkRefs func(v ssa.Value) bool
	checkRefs = func(v ssa.Value) bool {
		for _, ref := range *v.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef:
				continue
			case *ssa.MakeClosure:
				if r.Fn != v || !checkRefs(r) {
					return false
				}
			case *ssa.Defer:
				if r.Call.Value != v {
					return false
				}
				foundDefer = true
			default:
				return false
			}
		}
		return true
	}
	return checkRefs(fn) && foundDefer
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

// releasesBefore reports whether the function possibly releases the lock before acq acquires it. Then acq possibly gives back a lock that the
// caller holds. Without such a release, acq is a lock of the function itself: a second Lock would wait forever, and a second RLock needs its own
// RUnlock. The state at the start of the function possibly has the lock nevertheless, if an earlier call of the function did not release it.
func releasesBefore(fi *lockset.FuncInfo, acq *lockset.LockAcquire) bool {
	return slices.ContainsFunc(fi.Releases, func(rel *lockset.LockRelease) bool {
		return rel.Key == acq.Key && engine.MayPrecede(rel.At, acq.Instr, nil)
	})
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
			if !engine.Excluded(rel.At.Block()) {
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
			if fi.Entry.Locks[acq.Key] != facts.LockNone || fi.Entry.Maybe[acq.Key] && releasesBefore(fi, acq) {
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
			if b == fi.Fn.Recover || (b != fi.Fn.Blocks[0] && len(b.Preds) == 0) || len(b.Instrs) == 0 || engine.Excluded(b) {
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
					if rel.Key == key && !engine.Excluded(rel.At.Block()) && engine.MayPrecede(rel.At, ret, nil) {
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
			if engine.Excluded(lr.Ret.Block()) || ds.r.prog.AfterNoReturn(lr.Ret) {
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
				assumptions, possible := ds.keepsLock(fi, acq, lr.Ret)
				if !possible {
					continue
				}
				f := ds.emit(fi.Fn, report.RuleMissingUnlock, pos, name,
					fmt.Sprintf("%s is not released on this return path", name),
					fmt.Sprintf("lock %s was acquired with %s at %s and is released on another path, but this return leaves it locked",
						name, acqOp, ds.r.atPos(acq.Pos)),
					evidence)
				assume(f, append(assumptions, ds.heldAssumption(fi.Fn, acq.Key)...))
				break
			}
		}
	}
}

// keepsLock tells if a run gets from acq to ret without a release of the lock; see outcome.Results.Together.
func (ds *deadlockState) keepsLock(fi *lockset.FuncInfo, acq *lockset.LockAcquire, ret *ssa.Return) (assumptions []string, possible bool) {
	assumptions, possible = ds.r.outcomes.Together(acq.Instr, ret)
	if !possible || len(assumptions) == 0 {
		return assumptions, possible
	}
	// Possibly, each way after a condition keeps the lock, but gets to different returns.
	open, found := ds.r.outcomes.WayToReturn(acq.Instr, func(instr ssa.Instruction) bool {
		return slices.ContainsFunc(fi.Releases, func(rel *lockset.LockRelease) bool { return rel.Key == acq.Key && rel.Instr == instr })
	}, nil)
	switch {
	case found && open == nil:
		return nil, true
	case found:
		return []string{outcome.Doubt(ds.r.pass.Fset, open)}, true
	}
	return assumptions, true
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
					if cfi := ds.r.sched.infos[callee]; cfi != nil && ds.localFuncHasInvokeLock(cfi, visited) {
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
			if cfi := ds.r.sched.infos[callee]; cfi != nil {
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
			if cfi := ds.r.sched.infos[callee]; cfi != nil && ds.localFuncHasInvokeLock(cfi, visited) {
				return true
			}
		}
	}
	return false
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
		if cfi := ds.r.sched.infos[callee]; cfi != nil {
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
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		ci, ok := instr.(ssa.CallInstruction)
		return ok && lockset.IsLockOp(ci.Common())
	})
}

func funcHasInvokeLockOp(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		ci, ok := instr.(ssa.CallInstruction)
		return ok && ci.Common().IsInvoke() && lockset.IsLockOp(ci.Common())
	})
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
