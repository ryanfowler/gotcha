package locks

import (
	"fmt"
	"go/token"
	"go/types"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

type deadlockState struct {
	r                   *runner
	handoffLocks        map[string]bool          // locks unlocked in another goroutine/func without acquiring, or whose Unlock method value is taken
	handoffFields       map[engine.FieldKey]bool // mutex fields unlocked without a guaranteed local acquire (cross-path handoff guard)
	handoffGlobals      map[*ssa.Global]bool     // global mutexes unlocked without a guaranteed local acquire
	reassignedPtrFields map[engine.FieldKey]bool // pointer fields stored to anywhere in the package
	reassignedPtrGlobal map[*ssa.Global]bool     // pointer globals stored to anywhere in the package
	onceFuncs           map[*ssa.Function]bool   // functions/methods passed to sync.Once.Do / OnceFunc / OnceValue / OnceValues
	nestedFuncs         map[*ssa.Function][]*lockset.FuncInfo
	reported            map[token.Pos]bool // separate from r.reported so field findings do not hide deadlock findings
}

func (r *runner) checkDeadlocks() {
	checkSelf := r.cfg.enabled(report.RuleSelfDeadlock)
	checkOrder := r.cfg.enabled(report.RuleLockOrder)
	checkWait := r.cfg.enabled(report.RuleWaitWithLock)
	checkMismatch := r.cfg.enabled(report.RuleMismatchedUnlock)
	checkDouble := r.cfg.enabled(report.RuleDoubleUnlock)
	checkMissing := r.cfg.enabled(report.RuleMissingUnlock)
	checkCondWait := r.cfg.enabled(report.RuleCondWaitUnlocked)
	if !checkSelf && !checkOrder && !checkWait && !checkMismatch && !checkDouble && !checkMissing && !checkCondWait {
		return
	}
	ds := &deadlockState{
		r:                   r,
		handoffLocks:        make(map[string]bool),
		reassignedPtrFields: make(map[engine.FieldKey]bool),
		reassignedPtrGlobal: make(map[*ssa.Global]bool),
		onceFuncs:           make(map[*ssa.Function]bool),
		reported:            make(map[token.Pos]bool),
	}
	for _, fi := range r.locks.Funcs {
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
	if checkOrder || checkWait {
		taken := ds.takenLocks()
		if checkOrder {
			ds.checkLockOrderInversions(taken)
		}
		if checkWait {
			ds.checkWaitsWithLock(taken)
		}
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
						if ofNewObject(fa) {
							continue
						}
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

// ofNewObject reports whether fa is a field of a variable or an object that its function makes,
// as in a constructor. A store to it does not change a pointer in the name of a lock: such a name starts
// at a parameter or a package variable.
func ofNewObject(fa *ssa.FieldAddr) bool {
	for {
		switch x := fa.X.(type) {
		case *ssa.FieldAddr:
			fa = x
		case *ssa.Alloc:
			return true
		default:
			return false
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
	if len(fn.Blocks) == 0 || engine.Excluded(instr.Block()) {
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

func isExportedFunc(fn *ssa.Function) bool {
	if fn.Parent() != nil {
		return false
	}
	obj := fn.Object()
	return obj != nil && obj.Exported()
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

func (r *runner) atPos(pos token.Pos) string {
	p := r.pass.Fset.Position(pos)
	return fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line)
}

func (ds *deadlockState) emit(fn *ssa.Function, rule string, pos token.Pos, what, title, msg string, evidence []report.Evidence) *claim.Finding {
	if ds.reported[pos] {
		return nil
	}
	ds.reported[pos] = true
	symbol := engine.Frame(fn).RelString(ds.r.pass.Pkg) + ":" + what
	f := report.Emit(ds.r.pass, rule, pos, symbol, msg, evidence)
	f.Title = title
	ds.r.findings = append(ds.r.findings, claim.Of(f, nil))
	return &ds.r.findings[len(ds.r.findings)-1]
}
