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
	reassignedPtrFields map[engine.FieldKey]bool // pointer fields stored to anywhere in the package
	reassignedPtrGlobal map[*ssa.Global]bool     // pointer globals stored to anywhere in the package
	onceFuncs           map[*ssa.Function]bool   // functions/methods passed to sync.Once.Do / OnceFunc / OnceValue / OnceValues
	nestedFuncs         map[*ssa.Function][]*lockset.FuncInfo
	reported            map[token.Pos]bool // separate from r.reported so field findings do not hide deadlock findings
}

func (r *runner) checkDeadlocks() {
	checkSelf := r.cfg.enabled(report.RuleSelfDeadlock)
	checkOrder := r.cfg.enabled(report.RuleLockOrder)
	checkMismatch := r.cfg.enabled(report.RuleMismatchedUnlock)
	checkDouble := r.cfg.enabled(report.RuleDoubleUnlock)
	if !checkSelf && !checkOrder && !checkMismatch && !checkDouble {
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
	if checkSelf || checkMismatch || checkDouble {
		ds.scanSelfDeadlockGuards()
	}
	if checkSelf {
		ds.checkSelfDeadlocks()
	}
	if checkMismatch {
		ds.checkMismatchedUnlocks()
	}
	if checkDouble {
		ds.checkDoubleUnlocks()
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
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil, false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "sync" {
		return nil, false
	}
	if obj.Signature().Recv() != nil {
		if len(call.Call.Args) == 2 && obj.Name() == "Do" {
			t := types.Unalias(obj.Signature().Recv().Type())
			if ptr, ok := t.(*types.Pointer); ok {
				t = types.Unalias(ptr.Elem())
			}
			if named, ok := t.(*types.Named); ok && named.Obj().Name() == "Once" {
				return call.Call.Args[1], true
			}
		}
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
			ds.emit(fi.Fn, report.RuleSelfDeadlock, acq.Pos, name, fmt.Sprintf("%s is locked while already held", name), msg, []report.Evidence{
				{Pos: acq.Pos, Label: fmt.Sprintf("%s acquired here while already held", name), Kind: report.StepConflict},
			})
		}
	}

	// Interprocedural self-deadlock: caller holds L and calls a single local
	// callee that unconditionally acquires L without releasing it first.
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || (!ds.r.cfg.IncludeTests && ds.r.inTestFile(fi.Fn.Pos())) {
			continue
		}
		for _, cs := range fi.Calls {
			if cs.Async || len(cs.Callees) != 1 {
				continue
			}
			if cc, ok := cs.Instr.(*ssa.Call); ok {
				if _, isOnce := syncOnceCallback(cc); isOnce {
					continue
				}
			}
			calleeFI := ds.byFunc[cs.Callees[0]]
			if calleeFI == nil || calleeFI.Opaque || len(calleeFI.Acquires) == 0 || calleeFI.Entry.Once || ds.onceFuncs[calleeFI.Fn] {
				continue
			}
			heldLocks, _, _ := fi.Entry.Extend(cs.Held)
			if len(heldLocks) == 0 {
				continue
			}
			for _, acq := range calleeFI.Acquires {
				if !unconditionalAcquire(calleeFI.Fn, acq) || ds.hasReassignedLink(acq.Recv) {
					continue
				}
				callerKey, ok := lockset.KeyInCaller(acq.Key, cs.Instr.Common(), calleeFI.Fn, fi.Fn)
				if !ok {
					continue
				}
				heldMode, held := heldLocks[callerKey]
				if !held || ds.isHandoffLock(fi.Fn, callerKey) {
					continue
				}
				// If callee already reported this directly via Entry.Locks, don't double-report
				// at the call site.
				if _, alreadyEntry := acq.Locks[acq.Key]; alreadyEntry {
					continue
				}
				name := lockDisplayName(fi.Fn, callerKey)
				pos := cs.Instr.Pos()
				msg := fmt.Sprintf("lock %s is acquired while already held; %s acquires %s unconditionally at %s",
					name, calleeFI.Fn.Name(), name, ds.r.atPos(acq.Pos))
				if heldMode == facts.LockShared && acq.Mode == facts.LockExclusive {
					msg = fmt.Sprintf("lock %s is upgraded from RLock to Lock while already held; %s acquires %s unconditionally at %s",
						name, calleeFI.Fn.Name(), name, ds.r.atPos(acq.Pos))
				}
				ds.emit(fi.Fn, report.RuleSelfDeadlock, pos, name, fmt.Sprintf("%s is locked while already held", name), msg, []report.Evidence{
					{Pos: pos, Label: fmt.Sprintf("calls %s while holding %s", calleeFI.Fn.Name(), name), Kind: report.StepConflict},
					{Pos: acq.Pos, Label: fmt.Sprintf("%s acquired unconditionally here", name), Kind: report.StepConflict},
				})
				break
			}
		}
	}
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
	return safeForeignLockFreePkgs[fn.Object().Pkg().Path()]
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
	if !acq.HeldState().KeepsHeld(acq.Key) || len(fn.Blocks) == 0 {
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
		return acq.Instr.Block() == fn.Blocks[0]
	}
	for _, ret := range rets {
		if !engine.Dominates(acq.Instr, ret) {
			return false
		}
	}
	return true
}

type lockOrderEdge struct {
	fromID, toID     string
	fromName, toName string
	fromMode, toMode facts.LockMode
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
				edges = append(edges, lockOrderEdge{
					fromID:   fromID,
					toID:     toID,
					fromName: fromName,
					toName:   toName,
					fromMode: heldMode,
					toMode:   acq.Mode,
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

func (r *runner) atPos(pos token.Pos) string {
	p := r.pass.Fset.Position(pos)
	return fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line)
}

func (ds *deadlockState) emit(fn *ssa.Function, rule string, pos token.Pos, what, title, msg string, evidence []report.Evidence) {
	if ds.reported[pos] {
		return
	}
	ds.reported[pos] = true
	symbol := engine.Frame(fn).RelString(ds.r.pass.Pkg) + ":" + what
	f := report.Emit(ds.r.pass, rule, pos, symbol, msg, evidence)
	f.Title = title
	ds.r.findings = append(ds.r.findings, f)
}
