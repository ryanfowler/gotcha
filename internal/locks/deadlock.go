package locks

import (
	"fmt"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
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
	search              lockSearch
	nestedFuncs         map[*ssa.Function][]*lockset.FuncInfo
	sharedLocks         map[string]bool      // see heldAssumption
	turns               map[*types.Var]*turn // see turnOf
	reported            map[token.Pos]bool   // separate from r.reported so field findings do not hide deadlock findings
}

func (r *runner) checkDeadlocks() {
	checkSelf := r.cfg.enabled(report.RuleSelfDeadlock)
	checkOrder := r.cfg.enabled(report.RuleLockOrder)
	checkWait := r.cfg.enabled(report.RuleWaitWithLock)
	checkMismatch := r.cfg.enabled(report.RuleMismatchedUnlock)
	checkDouble := r.cfg.enabled(report.RuleDoubleUnlock)
	checkMissing := r.cfg.enabled(report.RuleMissingUnlock)
	if !checkSelf && !checkOrder && !checkWait && !checkMismatch && !checkDouble && !checkMissing {
		return
	}
	ds := &deadlockState{
		r:                   r,
		handoffLocks:        make(map[string]bool),
		reassignedPtrFields: make(map[engine.FieldKey]bool),
		reassignedPtrGlobal: make(map[*ssa.Global]bool),
		onceFuncs:           make(map[*ssa.Function]bool),
		reported:            make(map[token.Pos]bool),
		search:              lockSearch{plans: make(map[lockQuestion]*lockPlan), calls: make(map[lockQuestion]lockEffect)},
	}
	for _, fi := range r.locks.Funcs {
		if p := fi.Fn.Parent(); p != nil {
			if ds.nestedFuncs == nil {
				ds.nestedFuncs = make(map[*ssa.Function][]*lockset.FuncInfo)
			}
			ds.nestedFuncs[p] = append(ds.nestedFuncs[p], fi)
		}
	}
	if checkSelf || checkMismatch || checkDouble || checkMissing {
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
		if fi.Summary != nil && !(fi.Fn.Parent() != nil && runsInFrame(fi.Fn)) {
			for _, rel := range fi.Summary.Releases {
				if id, _, ok := engine.CanonicalLockID(fi.Fn, rel.Lock); ok {
					ds.handoffLocks[id] = true
				}
			}
			for _, unc := range fi.Summary.Uncertain {
				if unc.Bits&facts.MustIfHeld == 0 && (!unc.Takes || !takesFirst(fi, unc.Lock) && ds.r.sched.runsApart(fi.Fn, unc.Lock)) {
					if id, _, ok := engine.CanonicalLockID(fi.Fn, unc.Lock); ok {
						ds.handoffLocks[id] = true
					}
				}
			}
		}
		// A release for a short time, as in mu.Unlock(); f(); mu.Lock(), is not in the summary.
		for _, rel := range fi.Releases {
			if id, _, ok := engine.CanonicalLockID(fi.Fn, rel.Key); ok && !ds.handoffLocks[id] && releasesFirst(fi, rel) && ds.r.sched.runsApart(fi.Fn, rel.Key) {
				ds.handoffLocks[id] = true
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

// releasesFirst reports whether some run of fi does rel before it takes the lock itself. The second unlock in mu.Lock(); mu.Unlock(); mu.Unlock()
// is a different defect.
func releasesFirst(fi *lockset.FuncInfo, rel *lockset.LockRelease) bool {
	return !rel.HeldState().MayLocal(rel.Key) && !slices.ContainsFunc(fi.Acquires, func(acq *lockset.LockAcquire) bool {
		return acq.Key == rel.Key && engine.Dominates(acq.Instr, rel.At)
	})
}

// takesFirst reports whether each complete run of fi takes the lock key before it can release it. It then never releases a lock of its starter,
// also if its summary is not sure because of a call of unknown code.
func takesFirst(fi *lockset.FuncInfo, key engine.LockKey) bool {
	return slices.ContainsFunc(fi.Acquires, func(acq *lockset.LockAcquire) bool {
		return acq.Key == key && unconditionalAcquire(fi.Fn, acq)
	})
}

// runsInFrame reports whether only the code of its declared function calls or defers the literal fn, and not in a new goroutine. A lock that
// fn releases is then no handoff: the lock state of the declared function has the release.
func runsInFrame(fn *ssa.Function) bool {
	seen := make(map[ssa.Value]bool)
	var onlyRuns func(v ssa.Value) bool
	inFrame := func(fn *ssa.Function) bool { return fn.Parent() == nil || onlyRuns(fn) }
	onlyRuns = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		return v.Referrers() != nil && !slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
				return false
			case *ssa.Call, *ssa.Defer:
				common := x.(ssa.CallInstruction).Common()
				return common.Value != v || slices.Contains(common.Args, v) || !inFrame(ref.Parent())
			case *ssa.MakeClosure: // of the literal, or of one that captures its variable
				i := slices.Index(x.Bindings, v)
				return i < 0 && !onlyRuns(x) || i >= 0 && !onlyRuns(x.Fn.(*ssa.Function).FreeVars[i])
			case *ssa.Store:
				variable, ok := engine.Variable(x.Addr)
				_, isLocal := variable.(*ssa.Alloc)
				return x.Addr != v && (!ok || !isLocal || !onlyRuns(variable))
			case *ssa.UnOp, *ssa.Phi:
				return !onlyRuns(ref.(ssa.Value))
			}
			return true
		})
	}
	return inFrame(fn)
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
		if id, _, ok := engine.CanonicalLockID(fn, key); ok {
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
	if len(call.Call.Args) == 1 &&
		engine.FuncIs(engine.CalleeOf(&call.Call), "sync.OnceFunc", "sync.OnceValue", "sync.OnceValues") {
		return call.Call.Args[0], true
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
	if id, _, ok := engine.CanonicalLockID(fn, k); ok && ds.handoffLocks[id] {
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

// dominatesReturns reports whether each run of fn that returns does instr. A run that ends with a panic, or that never ends, can miss it; see
// outcome.Results.Through.
func dominatesReturns(fn *ssa.Function, instr ssa.Instruction) bool {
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

func unconditionalInstr(fn *ssa.Function, instr ssa.Instruction) bool {
	return len(fn.Blocks) > 0 && !engine.Excluded(instr.Block()) && dominatesReturns(fn, instr)
}

func isSyncMutexPtr(t types.Type) bool {
	return engine.PointsTo(t, "sync.Mutex", "sync.RWMutex")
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

func lockDisplayName(fn *ssa.Function, k engine.LockKey) string {
	if _, name, ok := engine.CanonicalLockID(fn, k); ok {
		return name
	}
	return k.String()
}

func (r *runner) atPos(pos token.Pos) string {
	p := r.pass.Fset.Position(pos)
	return fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line)
}

func (ds *deadlockState) emit(fn *ssa.Function, rule string, pos token.Pos, what, title, msg string, evidence []report.Evidence) *claim.Finding {
	return ds.emitWithClaim(fn, rule, pos, what, title, msg, evidence, nil)
}

func (ds *deadlockState) emitWithClaim(fn *ssa.Function, rule string, pos token.Pos, what, title, msg string, evidence []report.Evidence, about *claim.Claim) *claim.Finding {
	if ds.reported[pos] {
		return nil
	}
	ds.reported[pos] = true
	symbol := engine.Frame(fn).RelString(ds.r.pass.Pkg) + ":" + what
	f := report.Emit(ds.r.pass, rule, pos, symbol, msg, evidence)
	f.Title = title
	ds.r.findings = append(ds.r.findings, claim.Of(f, about))
	return &ds.r.findings[len(ds.r.findings)-1]
}

// emitTogether is emit for a defect that needs several steps in one function. It reports nothing if no run does all the
// steps, and it names the condition that possibly prevents this.
func (ds *deadlockState) emitTogether(acq *lockset.LockAcquire, later []ssa.Instruction, rule string, pos token.Pos, what, title, msg string, evidence []report.Evidence) *claim.Finding {
	assumptions, possible := ds.r.outcomes.Together(append([]ssa.Instruction{acq.Instr}, later...)...)
	if !possible {
		return nil
	}
	f := ds.emit(acq.Instr.Parent(), rule, pos, what, title, msg, evidence)
	assume(f, append(assumptions, ds.heldAssumption(acq.Instr.Parent(), acq.Key)...))
	return f
}

// emitThrough is emit for a defect that each run with the steps way has; see outcome.Results.Through. It reports nothing if no run does them.
func (ds *deadlockState) emitThrough(way []ssa.Instruction, rule string, pos token.Pos, what, title, msg string, evidence []report.Evidence) {
	assumptions, possible := ds.r.outcomes.Together(way[0])
	if !possible {
		return
	}
	open, possible := ds.r.outcomes.Through(way...)
	if !possible {
		return
	}
	if len(assumptions) == 0 {
		assumptions = open
	}
	assume(ds.emit(way[0].Parent(), rule, pos, what, title, msg, evidence), assumptions)
}

// assume adds assumptions to f, which can be nil.
func assume(f *claim.Finding, assumptions []string) {
	if f == nil {
		return
	}
	for _, text := range assumptions {
		f.Assume(text)
	}
}
