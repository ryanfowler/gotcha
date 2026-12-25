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
	"github.com/ryanfowler/gotcha/internal/report"
)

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
			if engine.Excluded(cs.Instr.Block()) || ds.r.prog.AfterNoReturn(cs.Instr) {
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
				if rel.Key == muKey && !rel.IsDefer && !engine.Excluded(rel.At.Block()) &&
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
			(!pkgHasInvokeLock && !isExportedFunc(fi.Fn) && (fi.Entry.Async || calledInPkg[fi.Fn]))
		if knownEmptyEntry && !fi.Entry.Unknown && !fi.Entry.Named && fi.Entry.Locks[muKey] == facts.LockNone && !fi.Entry.Maybe[muKey] {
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
					switch base := fa.X.(type) {
					case *ssa.UnOp:
						if base.Op == token.MUL {
							if condFA, ok := base.X.(*ssa.FieldAddr); ok {
								if fk, ok := engine.ResolveFieldKey(condFA); ok {
									cur := specs[fk]
									cur.ambig = true
									specs[fk] = cur
									continue
								}
							}
						}
						return nil, true
					case *ssa.FieldAddr, *ssa.Alloc:
						// Value-typed sync.Cond field or local &sync.Cond{L: ...}; cannot mutate another *sync.Cond field.
						continue
					default:
						return nil, true
					}
				}
				if !isSyncCondPtrField(fa.Type()) {
					continue
				}
				fk, ok := engine.ResolveFieldKey(fa)
				if !ok {
					continue
				}
				if engine.IsNilConst(st.Val) {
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
