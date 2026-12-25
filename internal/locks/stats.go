package locks

import (
	"cmp"
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
)

const accessWrite = facts.AccessWrite

// guardID names a candidate guard of a struct field in a form that is the
// same in every function, so that accesses in different functions can be
// compared.
type guardID struct {
	// global is true for a lock rooted at a package-level variable that
	// is not the accessed struct itself.
	global bool
	// name is, for a global, the qualified variable and field path. For
	// any other lock it is the field path from the accessed struct to the
	// lock: "mu" for a sibling field, "^mu" for a field of the enclosing
	// struct, one "^" per level.
	name string
	// Distinguish Store.live.n from Store.snapshot.n and Cache.live.n
	// when each uses a lock named "^mu".
	scope engine.FieldKey
}

// heldGuard is a candidate guard as held at one access.
type heldGuard struct {
	mode facts.LockMode
	key  engine.LockKey // the lock in the frame of the access
}

// access is one field access with its relation to the candidate guards.
type access struct {
	touch  *lockset.Touch
	guards map[guardID]heldGuard
	// maybe holds the candidate guards that are held on some paths or
	// in some calling contexts only. The access is no evidence for or
	// against such a guard.
	maybe map[guardID]bool
	// unrelated is true if the access holds a lock that cannot be related
	// to the accessed struct, such as the mutex of another parameter.
	unrelated bool
	exempt    string // reason, or "" if the access counts
	status    string // lock-access matrix cell status
}

func (a *access) counted() bool { return a.exempt == "" }

// unlocked reports whether the access holds no lock for certain: its lock
// state is fully known and empty.
//
// Only such an access is evidence against a guard, and only such an
// access is reported. An access that holds another lock is not: one
// mutex can have two names (through a back pointer, or as a shared
// *sync.Mutex), and two mutexes can guard one field together.
func (a *access) unlocked() bool {
	return !a.touch.Ambiguous && !a.unrelated && len(a.guards) == 0 && len(a.maybe) == 0
}

// certain reports whether the access holds exactly the locks in guards,
// in the recorded modes.
func (a *access) certain() bool {
	return !a.touch.Ambiguous && !a.unrelated && len(a.maybe) == 0
}

// holdsOtherExclusive reports whether the access holds a lock other than
// g in exclusive mode.
func (a *access) holdsOtherExclusive(g guardID) bool {
	for id, h := range a.guards {
		if id != g && h.mode == facts.LockExclusive {
			return true
		}
	}
	return false
}

type inferredGuard struct {
	guard     guardID
	name      string
	protected int
	total     int
}

type fieldStats struct {
	name     string
	v        *types.Var
	accesses []*access

	// Set by infer when one or more scoped or unscoped guards are found.
	inferred []inferredGuard
}

func (f *fieldStats) guardsFor(t *lockset.Touch) []inferredGuard {
	var out []inferredGuard
	for _, ig := range f.inferred {
		if ig.guard.match(t) == scopeSame {
			out = append(out, ig)
		}
	}
	return out
}

func (f *fieldStats) guardFor(t *lockset.Touch) (inferredGuard, bool) {
	applicable := f.guardsFor(t)
	if len(applicable) == 0 {
		return inferredGuard{}, false
	}
	best := applicable[0]
	for _, ig := range applicable[1:] {
		if ig.protected > best.protected {
			best = ig
		}
	}
	return best, true
}

func (f *fieldStats) isInferredGuard(g guardID) bool {
	return slices.ContainsFunc(f.inferred, func(ig inferredGuard) bool {
		return ig.guard == g
	})
}

func (f *fieldStats) inferredFor(g guardID) (inferredGuard, bool) {
	for _, ig := range f.inferred {
		if ig.guard == g {
			return ig, true
		}
	}
	return inferredGuard{}, false
}

func (f *fieldStats) primaryGuard() (inferredGuard, bool) {
	if len(f.inferred) == 0 {
		return inferredGuard{}, false
	}
	best := f.inferred[0]
	for _, ig := range f.inferred[1:] {
		if ig.protected > best.protected {
			best = ig
		}
	}
	return best, true
}

// everyWriteHolds reports whether every counted write to the field that may be
// in g's scope holds lock g in some mode. A write before the first use proves
// nothing.
func (f *fieldStats) everyWriteHolds(g guardID) bool {
	for _, a := range f.accesses {
		if !a.counted() || a.touch.Kind != accessWrite || g.match(a.touch) == scopeDifferent || beforeUse(a.touch.Addr, a.touch.At()) {
			continue
		}
		if _, holds := a.guards[g]; !holds {
			return false
		}
	}
	return true
}

// beforeUse reports whether the instruction at writes to an object that other
// code seldom uses already: the function makes the object, or it is a method that
// completes a new object. Such a write does not show which lock protects the
// data.
func beforeUse(addr ssa.Value, at ssa.Instruction) bool {
	fn := engine.Frame(at.Parent())
	if fn.Signature.Recv() != nil {
		switch strings.ToLower(fn.Name()) {
		case "init", "initialize", "setup":
			return noGoBefore(at, nil)
		}
	}
	return completes(addr, at)
}

// isBeforeUseOutlier reports whether an unlocked-access-outlier candidate is an
// initialization-phase access on a freshly constructed object or on the
// receiver of a non-concurrent Init/Initialize/Setup method before any
// goroutine launch or release of the inferred guard.
func (r *runner) isBeforeUseOutlier(a *access, g guardID) bool {
	if r.releaseBefore(a, g) != nil {
		return false
	}
	if completes(a.touch.Addr, a.touch.At()) {
		return true
	}
	fn := a.touch.Fn
	if fn == nil || fn.Parent() != nil || fn.Signature.Recv() == nil || r.spawned[fn] {
		return false
	}
	if !a.touch.BaseOK || a.touch.Base.IsGlobal() || a.touch.Base.ParamIdx != 0 {
		return false
	}
	if r.guardAllocatedForAccess(a, g) {
		return true
	}
	switch strings.ToLower(fn.Name()) {
	case "init", "initialize", "setup":
	default:
		return false
	}
	return noGoBefore(a.touch.At(), nil)
}

// guardAllocatedForAccess reports whether fn allocates the pointer mutex guard
// g (e.g. `s.mu = new(sync.Mutex)` or `&sync.Mutex{}`) on the receiver before
// any publication or goroutine launch:
//   - a.touch precedes `s.mu = new(sync.Mutex)` in the same basic block; or
//   - `s.mu = new(sync.Mutex)` dominates a.touch.
//
// In both cases, no goroutine launch and no escape of the receiver (via go,
// channel send, store to non-local memory, or non-builtin call, including
// across loop back-edges) may precede a.touch.
func (r *runner) guardAllocatedForAccess(a *access, g guardID) bool {
	if g.global || strings.HasPrefix(g.name, "^") || strings.Contains(g.name, ".") {
		return false
	}
	fn := a.touch.Fn
	if a.touch.Addr == nil || len(fn.Params) == 0 || !sameAddrExpr(a.touch.Addr.X, fn.Params[0]) {
		return false
	}
	at := a.touch.At()
	if !noGoBefore(at, nil) {
		return false
	}
	escapes := engine.CallEscapes(fn.Params[0], func(call *ssa.Call, _ int) bool {
		_, isBuiltin := call.Call.Value.(*ssa.Builtin)
		return !isBuiltin
	})
	for _, esc := range escapes {
		if engine.MayPrecede(esc, at, nil) {
			return false
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			st, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			fa, ok := st.Addr.(*ssa.FieldAddr)
			if !ok || !sameAddrExpr(fa.X, fn.Params[0]) {
				continue
			}
			fv, ok := engine.FieldVar(fa)
			if !ok || fv.Name() != g.name {
				continue
			}
			alloc, ok := st.Val.(*ssa.Alloc)
			if !ok || alloc.Parent() != fn {
				continue
			}
			if (st.Block() == at.Block() && engine.Dominates(at, st)) || engine.Dominates(st, at) {
				return true
			}
		}
	}
	return false
}

// wgWaitDominates reports whether a call to (*sync.WaitGroup).Wait on a
// WaitGroup field of the exact same SSA struct value dominates a.touch.At(),
// where fn itself adds work to that WaitGroup before waiting, every direct go
// statement in fn preceding Wait calls WaitGroup.Done, and no goroutine launch,
// spawning helper call, Add/Go on the same WaitGroup, or release of guard g
// occurs between Wait and a.touch.At().
func (r *runner) wgWaitDominates(a *access, g guardID) bool {
	fn := a.touch.Fn
	if fn == nil || a.touch.Addr == nil {
		return false
	}
	at := a.touch.At()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || call.Call.IsInvoke() {
				continue
			}
			callee := call.Call.StaticCallee()
			if callee == nil || !isWaitGroupMethod(callee, "Wait") || len(call.Call.Args) != 1 {
				continue
			}
			if !engine.Dominates(call, at) {
				continue
			}
			wgFA := waitGroupFieldAddr(call.Call.Args[0])
			if wgFA == nil || unwrapSoleLocal(wgFA.X) != unwrapSoleLocal(a.touch.Addr.X) {
				continue
			}
			if !r.wgCoordinatedInFunc(fn, call, wgFA) {
				continue
			}
			if r.spawnOrReleaseBetween(fn, call, wgFA, a, g) {
				continue
			}
			return true
		}
	}
	return false
}

func isWaitGroupMethod(callee *ssa.Function, name string) bool {
	if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg == nil ||
		callee.Pkg.Pkg.Path() != "sync" || callee.Name() != name {
		return false
	}
	recv := callee.Signature.Recv()
	return recv != nil && strings.HasSuffix(recv.Type().String(), "sync.WaitGroup")
}

func waitGroupFieldAddr(v ssa.Value) *ssa.FieldAddr {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	fa, _ := v.(*ssa.FieldAddr)
	return fa
}

func unwrapSoleLocal(v ssa.Value) ssa.Value {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if sv, ok := engine.SoleValue(load.X); ok {
			return sv
		}
	}
	return v
}

func sameWaitGroupField(v ssa.Value, target *ssa.FieldAddr) bool {
	fa := waitGroupFieldAddr(v)
	return fa != nil && unwrapSoleLocal(fa.X) == unwrapSoleLocal(target.X) && fa.Field == target.Field
}

// wgCoordinatedInFunc verifies that fn adds work to wgFA before waitCall, and
// that every direct go statement in fn preceding waitCall actually calls Done
// on a WaitGroup (rejecting unrelated background goroutines such as
// `go c.SetErr(nil); c.wg.Wait()`).
func (r *runner) wgCoordinatedInFunc(fn *ssa.Function, waitCall ssa.Instruction, wgFA *ssa.FieldAddr) bool {
	hasAdd := false
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Call:
				if x.Call.IsInvoke() || len(x.Call.Args) == 0 {
					continue
				}
				callee := x.Call.StaticCallee()
				if (isWaitGroupMethod(callee, "Add") || isWaitGroupMethod(callee, "Go")) &&
					sameWaitGroupField(x.Call.Args[0], wgFA) && engine.MayPrecede(x, waitCall, nil) {
					hasAdd = true
				}
			case *ssa.Go:
				if !engine.MayPrecede(x, waitCall, nil) {
					continue
				}
				if !goCallsWaitGroupDone(x) {
					return false
				}
			}
		}
	}
	return hasAdd
}

func goCallsWaitGroupDone(g *ssa.Go) bool {
	var fn *ssa.Function
	switch v := g.Call.Value.(type) {
	case *ssa.Function:
		fn = v
	case *ssa.MakeClosure:
		fn, _ = v.Fn.(*ssa.Function)
	}
	if fn == nil || len(fn.Blocks) == 0 {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if ci, ok := instr.(ssa.CallInstruction); ok {
				if isWaitGroupMethod(ci.Common().StaticCallee(), "Done") {
					return true
				}
			}
		}
	}
	return false
}

func (r *runner) spawnOrReleaseBetween(fn *ssa.Function, waitCall ssa.Instruction, wgFA *ssa.FieldAddr, a *access, g guardID) bool {
	at := a.touch.At()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if instr == waitCall || instr == at {
				continue
			}
			switch x := instr.(type) {
			case *ssa.Go:
				if engine.MayPrecede(waitCall, x, nil) && engine.MayPrecede(x, at, waitCall) {
					return true
				}
			case *ssa.Call:
				if !engine.MayPrecede(waitCall, x, nil) || !engine.MayPrecede(x, at, waitCall) {
					continue
				}
				if _, isBuiltin := x.Call.Value.(*ssa.Builtin); isBuiltin || lockset.IsLockOp(&x.Call) {
					continue
				}
				callee := staticCalleeOrigin(&x.Call)
				if callee == nil {
					return true
				}
				if isWaitGroupMethod(callee, "Add") || isWaitGroupMethod(callee, "Go") {
					if len(x.Call.Args) > 0 && sameWaitGroupField(x.Call.Args[0], wgFA) {
						return true
					}
					continue
				}
				if callee.Pkg != nil && callee.Pkg.Pkg == r.pass.Pkg {
					if r.localFuncMaySpawn(callee, nil) {
						return true
					}
					if !g.global && !strings.HasPrefix(g.name, "^") && len(x.Call.Args) > 0 &&
						unwrapSoleLocal(x.Call.Args[0]) == unwrapSoleLocal(a.touch.Addr.X) &&
						r.calleeAcquiresAndReleases(callee, g.name) {
						return true
					}
				} else if r.waits.CanWait(x) {
					return true
				}
			}
		}
	}
	for _, rel := range r.releases[fn] {
		if rel.At != nil && engine.MayPrecede(waitCall, rel.At, nil) && engine.MayPrecede(rel.At, at, waitCall) {
			if k, ok := guardOf(a.touch, rel.Key); ok && k == g {
				return true
			}
		}
	}
	return false
}

func noGoBefore(at, stop ssa.Instruction) bool {
	for _, b := range at.Parent().Blocks {
		for _, instr := range b.Instrs {
			if _, starts := instr.(*ssa.Go); starts && engine.MayPrecede(instr, at, stop) {
				return false
			}
		}
	}
	return true
}

// constructs reports whether the instruction at writes to an object that its
// function makes, and no goroutine that the function starts can run before. Other
// code can already refer to the object, but it seldom uses an object that is
// not complete.
func constructs(addr ssa.Value, at ssa.Instruction) bool {
	object, ok := engine.ObjectRoot(addr).(*ssa.Alloc)
	if !ok || object.Parent() != at.Parent() {
		return false
	}
	return noGoBefore(at, object)
}

type structStats struct {
	obj      *types.TypeName
	fields   map[string]*fieldStats
	skip     string
	findings int
}

// runner holds the state of one analyzer pass.
type runner struct {
	pass  *analysis.Pass
	cfg   Config
	prog  *engine.Program
	locks *lockset.Result
	waits *lockset.WaitResult

	structs  map[string]*structStats
	byTouch  map[*lockset.Touch]*access
	releases map[*ssa.Function][]*lockset.LockRelease // without deferred releases
	fieldOf  map[*access]*fieldStats
	reported map[token.Pos]bool
	findings []claim.Finding
	// generated holds the files that a program wrote.
	generated map[*token.File]bool
	again     map[string]bool                       // the symbols that reportUsedAgain reported
	callers   map[*ssa.Function][]*lockset.CallSite // static calls only
	funcInfo  map[*ssa.Function]*lockset.FuncInfo
	spawned   map[*ssa.Function]bool          // functions invoked directly by a go statement
	sched     *schedule                       // made on first use; see runner.schedule
	taken     map[*types.Var]bool             // made on first use; see addressTaken
	selected  map[*types.Var][]*ssa.FieldAddr // made on first use; see addressesOf
	// stored holds the types of the whole-struct stores. It is made on first
	// use; see structHasWholeStore.
	stored map[types.Type]bool
}

// schedule returns the runs of the package.
// staticCalleeOrigin returns call's static callee unwrapped to its generic
// origin function (if instantiated), matching the keys in FuncInfo maps.
func staticCalleeOrigin(call *ssa.CallCommon) *ssa.Function {
	callee := call.StaticCallee()
	if callee != nil {
		if orig := callee.Origin(); orig != nil {
			return orig
		}
	}
	return callee
}

func (r *runner) schedule() *schedule {
	if r.sched == nil {
		r.sched = newSchedule(r.locks.Funcs)
	}
	return r.sched
}

func (r *runner) run() *Result {
	r.generated = r.generatedFiles()
	r.again = make(map[string]bool)
	r.callers = make(map[*ssa.Function][]*lockset.CallSite)
	r.funcInfo = make(map[*ssa.Function]*lockset.FuncInfo, len(r.locks.Funcs))
	r.spawned = make(map[*ssa.Function]bool)
	for _, fn := range r.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if g, ok := instr.(*ssa.Go); ok {
					if callee := staticCalleeOrigin(g.Common()); callee != nil {
						r.spawned[callee] = true
					}
				}
			}
		}
	}
	for _, fi := range r.locks.Funcs {
		r.funcInfo[fi.Fn] = fi
		for _, site := range fi.Calls {
			if callee := staticCalleeOrigin(site.Instr.Common()); callee != nil {
				r.callers[callee] = append(r.callers[callee], site)
			}
		}
	}
	r.collect()
	names := slices.Sorted(maps.Keys(r.structs))
	for _, name := range names {
		s := r.structs[name]
		r.classify(s)
		if s.skip != "" {
			continue
		}
		for _, f := range r.sortedFields(s) {
			r.infer(s, f)
			if trace := r.cfg.TraceGuard; trace != nil {
				for _, a := range f.accesses {
					detail := "no guard inferred"
					if ig, ok := f.guardFor(a.touch); ok {
						_, held := a.guards[ig.guard]
						detail = fmt.Sprintf("inferred %s (%d/%d accesses), definitely held here: %t", ig.name, ig.protected, ig.total, held)
					}
					if !a.counted() {
						detail += ", excluded: " + string(a.exempt)
					}
					trace(r.pass.Fset.Position(a.touch.Pos), s.obj.Name()+"."+f.name+": "+detail)
				}
			}
			r.reportField(s, f)
		}
	}
	if r.cfg.enabled(report.RuleUnlockedOutlier) {
		r.reportOutliers()
	}
	r.checkDeadlocks()
	if r.cfg.enabled(report.RuleLostMapEntry) {
		r.checkLostEntries()
	}
	if r.cfg.enabled(report.RuleConnWrite) {
		r.checkConnWrites()
	}
	if r.cfg.wants(report.RuleProtectedData) || r.cfg.enabled(report.RuleMapAfterUnlock) {
		r.checkProtectedData()
	}

	res := &Result{Findings: r.findings}
	for _, name := range names {
		// cgo makes struct types for the C declarations. They are not
		// code of the user.
		if strings.HasPrefix(r.structs[name].obj.Name(), "_Ctype_") {
			continue
		}
		res.Matrices = append(res.Matrices, r.matrix(r.structs[name]))
	}
	return res
}

// collect groups the field accesses of the package by struct type and
// field. Only struct types that the package declares are analyzed: their
// unexported fields can be accessed nowhere else.
func (r *runner) collect() {
	r.structs = make(map[string]*structStats)
	r.byTouch = make(map[*lockset.Touch]*access)
	r.fieldOf = make(map[*access]*fieldStats)
	r.reported = make(map[token.Pos]bool)
	r.releases = make(map[*ssa.Function][]*lockset.LockRelease)
	for _, fi := range r.locks.Funcs {
		for _, release := range fi.Releases {
			if !release.IsDefer {
				r.releases[fi.Fn] = append(r.releases[fi.Fn], release)
			}
		}
		r.releases[fi.Fn] = append(r.releases[fi.Fn], fi.InterfaceReleases...)
		for _, t := range fi.Touches {
			if t.Field.PkgPath != r.pass.Pkg.Path() {
				continue
			}
			obj, ok := r.pass.Pkg.Scope().Lookup(t.Field.TypeName).(*types.TypeName)
			if !ok {
				continue
			}
			s := r.structs[obj.Name()]
			if s == nil {
				s = &structStats{obj: obj, fields: make(map[string]*fieldStats)}
				r.structs[obj.Name()] = s
			}
			f := s.fields[t.Field.FieldName]
			if f == nil {
				f = &fieldStats{name: t.Field.FieldName, v: t.Var}
				s.fields[f.name] = f
			}
			a := newAccess(t)
			f.accesses = append(f.accesses, a)
			r.byTouch[t] = a
			r.fieldOf[a] = f
		}
	}
}

// newAccess translates the locks at a touch into candidate guards.
func newAccess(t *lockset.Touch) *access {
	a := &access{touch: t, guards: make(map[guardID]heldGuard), maybe: make(map[guardID]bool)}
	for k, mode := range t.Locks {
		id, ok := guardOf(t, k)
		if !ok {
			a.unrelated = true
			continue
		}
		// Two keys can map to one guard only in odd code; keep the weaker.
		if prev, seen := a.guards[id]; !seen || mode < prev.mode {
			a.guards[id] = heldGuard{mode: mode, key: k}
		}
	}
	for k := range t.Maybe {
		if id, ok := guardOf(t, k); ok {
			a.maybe[id] = true
		} else {
			a.unrelated = true
		}
	}
	return a
}

// guardOf names the lock k relative to the struct that t accesses. It
// fails if the lock has no known relation to that struct, as for the
// mutex of another parameter.
func guardOf(t *lockset.Touch, k engine.LockKey) (guardID, bool) {
	switch {
	case t.BaseOK && k.SameRoot(t.Base):
		g := guardID{name: relativePath(t.Base.FieldPath, k.FieldPath)}
		// A lock reached through field f (e.g. f.mu when accessing f itself)
		// cannot guard f, because f must be read before locking f.mu.
		if g.name == t.Field.FieldName || strings.HasPrefix(g.name, t.Field.FieldName+".") {
			return guardID{}, false
		}
		if up := strings.Count(g.name, "^"); up > 0 {
			var ok bool
			g.scope, ok = touchScope(t, up)
			if !ok {
				return guardID{}, false
			}
		}
		return g, true
	case k.IsGlobal():
		return guardID{global: true, name: k.PkgPath + "." + k.String()}, true
	}
	return guardID{}, false
}

// touchScope identifies the enclosing-object path for an access that uses a
// lock up levels above its immediate struct. Inline fields use InlineFieldKey;
// pointer paths and unnamed/local enclosing structs walk up to the nearest
// named ancestor (or fall back to the global/anonymous root type) plus the
// field path.
func touchScope(t *lockset.Touch, up int) (engine.FieldKey, bool) {
	if key, ok := engine.InlineFieldKey(t.Addr, up); ok {
		return key, true
	}
	if !t.BaseOK {
		return engine.FieldKey{}, false
	}
	parts := splitPath(t.Base.FieldPath)
	if len(parts) < up {
		return engine.FieldKey{}, false
	}
	ownerLen := len(parts) - up
	for i := ownerLen; i >= 0; i-- {
		ownerType := rootTypeAt(t.Fn, t.Base, parts[:i])
		if ownerType == nil {
			continue
		}
		if ptr, ok := ownerType.Underlying().(*types.Pointer); ok {
			ownerType = ptr.Elem()
		}
		if named, ok := types.Unalias(ownerType).(*types.Named); ok {
			obj := named.Origin().Obj()
			if obj.Pkg() != nil {
				tailPath := strings.Join(parts[i:], ".") + "." + t.Field.FieldName
				if obj.Parent() == obj.Pkg().Scope() {
					return engine.FieldKey{PkgPath: obj.Pkg().Path(), TypeName: obj.Name(), FieldName: tailPath}, true
				}
				return engine.FieldKey{PkgPath: obj.Pkg().Path(), TypeName: "local:" + engine.Frame(t.Fn).String() + ":" + obj.Name(), FieldName: tailPath}, true
			}
		}
	}
	tailPath := strings.Join(parts, ".") + "." + t.Field.FieldName
	if t.Base.IsGlobal() {
		return engine.FieldKey{PkgPath: t.Base.PkgPath, TypeName: "global:" + t.Base.Symbol, FieldName: tailPath}, true
	}
	if rootType := rootTypeAt(t.Fn, t.Base, nil); rootType != nil {
		if ptr, ok := rootType.Underlying().(*types.Pointer); ok {
			rootType = ptr.Elem()
		}
		return engine.FieldKey{TypeName: "anon:" + types.TypeString(rootType, nil), FieldName: tailPath}, true
	}
	return engine.FieldKey{TypeName: "local:" + engine.Frame(t.Fn).String(), FieldName: tailPath}, true
}

func rootTypeAt(fn *ssa.Function, key engine.LockKey, path []string) types.Type {
	var t types.Type
	if key.IsGlobal() {
		if fn == nil || fn.Pkg == nil || fn.Pkg.Pkg == nil || key.PkgPath != fn.Pkg.Pkg.Path() {
			return nil
		}
		obj := fn.Pkg.Pkg.Scope().Lookup(key.Symbol)
		if obj == nil {
			return nil
		}
		t = obj.Type()
	} else {
		if fn == nil {
			return nil
		}
		fn = engine.Frame(fn)
		if key.ParamIdx >= len(fn.Params) {
			return nil
		}
		t = fn.Params[key.ParamIdx].Type()
	}
	for _, name := range path {
		st, ok := derefStruct(t)
		if !ok {
			return nil
		}
		found := false
		for i := range st.NumFields() {
			if st.Field(i).Name() == name {
				t, found = st.Field(i).Type(), true
				break
			}
		}
		if !found {
			return nil
		}
	}
	return t
}

// relativePath returns the path from the struct at field path base to the
// lock at field path lock, with one "^" for each step up.
func relativePath(base, lock string) string {
	b, l := splitPath(base), splitPath(lock)
	common := 0
	for common < len(b) && common < len(l) && b[common] == l[common] {
		common++
	}
	return strings.Repeat("^", len(b)-common) + strings.Join(l[common:], ".")
}

func splitPath(p string) []string {
	if p == "" {
		return nil
	}
	return strings.Split(p, ".")
}

// classify runs the suppression pipeline over the accesses of a struct.
func (r *runner) classify(s *structStats) {
	for _, f := range s.fields {
		for _, a := range f.accesses {
			a.exempt = r.touchExemption(a.touch)
		}
	}
	if s.skip = r.structExemption(s); s.skip != "" {
		return
	}
	for _, f := range s.fields {
		immutable := r.immutableAfterInit(f)
		for _, a := range f.accesses {
			switch {
			case !a.counted():
			case immutable:
				a.exempt = exemptImmutable
			case len(a.guards) > 0:
				// Holds a candidate guard: evidence, even if more
				// locks may be held.
			case r.usesOnlyImmutable(a.touch):
				a.exempt = exemptImmutable
			case a.unrelated:
				a.exempt = exemptUnrelated
			case a.touch.Ambiguous:
				a.exempt = exemptAmbiguous
			}
		}
	}
}

// infer finds the guard of a field per scope: the one lock that at least
// DominanceRatio of the counted accesses in that scope hold.
//
// An access counts for a lock if it holds the lock, or if it holds no
// lock for certain. See access.unlocked.
func (r *runner) infer(s *structStats, f *fieldStats) {
	byScope := make(map[engine.FieldKey]map[guardID]int)
	for _, a := range f.accesses {
		if !a.counted() {
			continue
		}
		for g := range a.guards {
			if byScope[g.scope] == nil {
				byScope[g.scope] = make(map[guardID]int)
			}
			byScope[g.scope][g]++
		}
	}
	for _, sc := range slices.SortedFunc(maps.Keys(byScope), compareFieldKeys) {
		held := byScope[sc]
		var best guardID
		bestCount, tie := 0, false
		for g, n := range held {
			switch {
			case n > bestCount:
				best, bestCount, tie = g, n, false
			case n == bestCount:
				tie = true
			}
		}
		if tie || bestCount < minGuarded {
			continue
		}
		// Check whether an unscoped guard ties or beats best within this scope,
		// or whether a scoped guard ties or beats an unscoped best overall.
		if sc != (engine.FieldKey{}) {
			unscopedInScope := make(map[guardID]int)
			for _, a := range f.accesses {
				if !a.counted() || best.match(a.touch) != scopeSame {
					continue
				}
				for g := range a.guards {
					if g.scope == (engine.FieldKey{}) {
						unscopedInScope[g]++
					}
				}
			}
			for _, n := range unscopedInScope {
				if n >= bestCount {
					tie = true
					break
				}
			}
		} else {
			for otherScope, otherHeld := range byScope {
				if otherScope == (engine.FieldKey{}) {
					continue
				}
				for _, n := range otherHeld {
					if n >= bestCount {
						tie = true
						break
					}
				}
				if tie {
					break
				}
			}
		}
		if tie {
			continue
		}
		total := 0
		for _, a := range f.accesses {
			if _, holds := a.guards[best]; a.counted() && (holds || a.unlocked() && best.match(a.touch) != scopeDifferent) {
				total++
			}
		}
		if total < r.cfg.MinAccesses ||
			float64(bestCount) < r.cfg.DominanceRatio*float64(total) {
			continue
		}
		// One function that selects the field many times under a lock is
		// one piece of evidence, not many. That lock may be held there for
		// another reason.
		holders := make(map[*ssa.Function]bool)
		for _, a := range f.accesses {
			if _, holds := a.guards[best]; holds && a.counted() {
				holders[engine.Frame(a.touch.Fn)] = true
			}
		}
		if len(holders) < minHolderFuncs {
			continue
		}
		f.inferred = append(f.inferred, inferredGuard{
			guard:     best,
			name:      r.guardName(s, f, best),
			protected: bestCount,
			total:     total,
		})
	}
	slices.SortFunc(f.inferred, func(a, b inferredGuard) int {
		return compareGuards(a.guard, b.guard)
	})
}

// guardName returns the display name of a guard, e.g. "Store.mu".
func (r *runner) guardName(s *structStats, f *fieldStats, g guardID) string {
	// Any access that holds the guard gives the concrete lock key.
	var holder *access
	for _, a := range f.accesses {
		if _, ok := a.guards[g]; ok {
			holder = a
			break
		}
	}
	if holder == nil {
		return g.name
	}
	key := holder.guards[g].key
	switch {
	case g.global:
		return key.String()
	case !strings.HasPrefix(g.name, "^"):
		return s.obj.Name() + "." + g.name
	}
	// The lock belongs to an enclosing struct. Find its type by walking
	// from the root of the key to the struct that owns the lock.
	rest := strings.TrimLeft(g.name, "^")
	ownerPath := strings.TrimSuffix(strings.TrimSuffix(key.FieldPath, rest), ".")
	if owner := r.typeAt(holder.touch.Fn, key, splitPath(ownerPath)); owner != "" {
		return owner + "." + rest
	}
	return "(enclosing struct)." + rest
}

// typeAt returns the name of the named struct type found at the field
// path below the root of key, or "" if it cannot be determined.
func (r *runner) typeAt(fn *ssa.Function, key engine.LockKey, path []string) string {
	var t types.Type
	if key.IsGlobal() {
		if key.PkgPath != r.pass.Pkg.Path() {
			return ""
		}
		obj := r.pass.Pkg.Scope().Lookup(key.Symbol)
		if obj == nil {
			return ""
		}
		t = obj.Type()
	} else {
		fn = engine.Frame(fn)
		if key.ParamIdx >= len(fn.Params) {
			return ""
		}
		t = fn.Params[key.ParamIdx].Type()
	}
	for _, name := range path {
		st, ok := derefStruct(t)
		if !ok {
			return ""
		}
		found := false
		for i := range st.NumFields() {
			if st.Field(i).Name() == name {
				t, found = st.Field(i).Type(), true
				break
			}
		}
		if !found {
			return ""
		}
	}
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := types.Unalias(t).(*types.Named); ok {
		return named.Obj().Name()
	}
	return ""
}

func derefStruct(t types.Type) (*types.Struct, bool) {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	return st, ok
}

// reportField sets the matrix status of every access to the field and
// reports the accesses that break the locking discipline.
func (r *runner) reportField(s *structStats, f *fieldStats) {
	// A lock under which the field is written exclusively somewhere is a
	// write lock for this field, even when the statistics are too thin
	// to infer a guard.
	writeLocks := make(map[guardID][]*access)
	for _, a := range f.accesses {
		if !a.counted() || a.touch.Kind != accessWrite {
			continue
		}
		for g, h := range a.guards {
			if h.mode == facts.LockExclusive {
				writeLocks[g] = append(writeLocks[g], a)
			}
		}
	}

	afterUnlock := make(map[*ssa.Function]bool) // the functions with a finding
	for _, a := range f.accesses {
		if !a.counted() {
			a.status = report.CellExempt
			if a.exempt != exemptAmbiguous || r.reportUsedAgain(s, f, a, writeLocks) {
				continue
			}
			if r.cfg.wants(report.RuleUnlockedOutlier) && !afterUnlock[a.touch.Fn] {
				afterUnlock[a.touch.Fn] = r.reportAfterUnlock(s, f, a, writeLocks)
			}
			continue
		}
		a.status = report.CellNone
		if g, bad := r.writeUnderRLock(f, a, writeLocks); bad {
			a.status = report.CellRLockWrite
			if r.cfg.enabled(report.RuleWriteUnderRLock) {
				r.reportRLockWrite(s, f, a, g, writeLocks[g])
			}
			continue
		}
		applicable := f.guardsFor(a.touch)
		if len(applicable) == 0 {
			if r.reportUsedAgain(s, f, a, writeLocks) {
				continue
			}
			if r.cfg.wants(report.RuleUnlockedOutlier) && !afterUnlock[a.touch.Fn] {
				afterUnlock[a.touch.Fn] = r.reportAfterUnlock(s, f, a, writeLocks)
			}
			continue
		}
		heldExclusive, heldShared := false, false
		for _, ig := range applicable {
			if h, held := a.guards[ig.guard]; held {
				if h.mode == facts.LockExclusive {
					heldExclusive = true
				} else {
					heldShared = true
				}
			}
		}
		switch {
		case heldExclusive:
			a.status = report.CellLock
		case heldShared:
			a.status = report.CellRLock
		case !a.unlocked():
			a.status, a.exempt = report.CellExempt, exemptAmbiguous
		default:
			a.status = report.CellUnlocked
			if r.cfg.wants(report.RuleUnlockedFieldAccess) || r.cfg.wants(report.RuleUnlockedOutlier) {
				r.reportUnlocked(s, f, a, applicable, writeLocks)
			}
		}
	}
}

type scopeMatch uint8

const (
	scopeDifferent scopeMatch = iota
	scopeSame
	scopeUnknown
)

func (g guardID) match(t *lockset.Touch) scopeMatch {
	if g.scope == (engine.FieldKey{}) {
		return scopeSame
	}
	key, ok := touchScope(t, strings.Count(g.name, "^"))
	if !ok {
		return scopeUnknown
	}
	if key == g.scope {
		return scopeSame
	}
	return scopeDifferent
}

func sameBase(a, b *lockset.Touch) bool {
	if a.BaseOK || b.BaseOK {
		return a.BaseOK && b.BaseOK && a.Base == b.Base
	}
	return a.Addr != nil && b.Addr != nil && sameAddrExpr(a.Addr.X, b.Addr.X)
}

func sameAddrExpr(x, y ssa.Value) bool {
	if x == y {
		return true
	}
	switch a := x.(type) {
	case *ssa.Lookup:
		b, ok := y.(*ssa.Lookup)
		return ok && sameAddrExpr(a.X, b.X) && sameAddrExpr(a.Index, b.Index)
	case *ssa.IndexAddr:
		b, ok := y.(*ssa.IndexAddr)
		return ok && sameAddrExpr(a.X, b.X) && sameAddrExpr(a.Index, b.Index)
	case *ssa.FieldAddr:
		b, ok := y.(*ssa.FieldAddr)
		return ok && a.Field == b.Field && sameAddrExpr(a.X, b.X)
	case *ssa.UnOp:
		b, ok := y.(*ssa.UnOp)
		return ok && a.Op != token.ARROW && a.Op == b.Op && sameAddrExpr(a.X, b.X)
	case *ssa.BinOp:
		b, ok := y.(*ssa.BinOp)
		return ok && a.Op == b.Op && sameAddrExpr(a.X, b.X) && sameAddrExpr(a.Y, b.Y)
	case *ssa.Convert:
		b, ok := y.(*ssa.Convert)
		return ok && types.Identical(a.Type(), b.Type()) && sameAddrExpr(a.X, b.X)
	case *ssa.ChangeType:
		b, ok := y.(*ssa.ChangeType)
		return ok && types.Identical(a.Type(), b.Type()) && sameAddrExpr(a.X, b.X)
	case *ssa.Extract:
		b, ok := y.(*ssa.Extract)
		return ok && a.Index == b.Index && sameAddrExpr(a.Tuple, b.Tuple)
	case *ssa.Const:
		b, ok := y.(*ssa.Const)
		return ok && a.Value != nil && b.Value != nil && a.Value.ExactString() == b.Value.ExactString()
	}
	return false
}

// checkedBefore reports whether the function of write a reads the field with
// lock g held before the write.
func (f *fieldStats) checkedBefore(a *access, g guardID) bool {
	return slices.ContainsFunc(f.accesses, func(r *access) bool {
		_, holds := r.guards[g]
		return holds && r.touch.Kind != accessWrite && r.touch.Fn == a.touch.Fn &&
			sameBase(r.touch, a.touch) && engine.Dominates(r.touch.At(), a.touch.At())
	})
}

// choosesMode reports whether the function of a also takes lock g
// exclusively, for an earlier step. The author then knows that a read lock does not exclude the same
// function: something else lets only one goroutine call it.
func (r *runner) choosesMode(a *access, g guardID) bool {
	return slices.ContainsFunc(r.releases[a.touch.Fn], func(l *lockset.LockRelease) bool {
		id, ok := guardOf(a.touch, l.Key)
		return ok && id == g && l.Mode == facts.LockExclusive && engine.MayPrecede(l.Instr, a.touch.At(), nil)
	})
}

// writeUnderRLock reports whether a is a write that holds lock g only in
// shared mode. g is the inferred guard, or a lock that every counted
// write to the field holds. At least one of these writes holds it exclusively,
// or the function first reads the field under g:
//
//	w.mu.RLock()
//	defer w.mu.RUnlock()
//	if w.done {
//		return
//	}
//	w.done = true // two calls can do this at the same time
//
// A write that also holds another lock exclusively is accepted: that
// lock may be the real write guard. A write whose lock state is not
// fully known is accepted too, and so is a write to a slice element:
// workers that each own one element can share a read lock that only
// keeps the slice from being replaced. A write to an object of a type of
// this package behind a pointer counts only if other code makes such a write with
// the lock held exclusively: otherwise the lock can protect only the pointer.
func (r *runner) writeUnderRLock(f *fieldStats, a *access, writeLocks map[guardID][]*access) (guardID, bool) {
	if a.touch.Kind != accessWrite || !a.certain() || a.touch.Element {
		return guardID{}, false
	}
	ids := slices.SortedFunc(maps.Keys(a.guards), compareGuards)
	for _, g := range ids {
		if a.guards[g].mode != facts.LockShared || a.holdsOtherExclusive(g) || r.choosesMode(a, g) {
			continue
		}
		if a.touch.Pointee && r.ownObject(f) && !slices.ContainsFunc(writeLocks[g], func(o *access) bool { return o.touch.Pointee }) {
			continue
		}
		if len(writeLocks[g]) == 0 && r.ofOtherObject(a, g) {
			continue
		}
		if f.isInferredGuard(g) || (len(writeLocks[g]) > 0 || f.checkedBefore(a, g)) && f.everyWriteHolds(g) {
			return g, true
		}
	}
	return guardID{}, false
}

// ofOtherObject reports whether guard g of access a belongs to an object that the
// struct only points to. Such a lock can protect the other object and not the struct:
//
//	it.list.mu.RLock()
//	it.next = it.list.head // each goroutine has its own iterator
func (r *runner) ofOtherObject(a *access, g guardID) bool {
	if g.global || strings.HasPrefix(g.name, "^") || a.touch.Addr == nil {
		return false
	}
	t := deref(a.touch.Addr.X.Type())
	path := splitPath(g.name)
	for depth, name := range path {
		st, ok := t.Underlying().(*types.Struct)
		if !ok {
			return false
		}
		i := 0
		for i < st.NumFields() && st.Field(i).Name() != name {
			i++
		}
		if i == st.NumFields() {
			return false
		}
		if depth == len(path)-1 {
			return r.borrowsMutex(st.Field(i))
		}
		t = deref(st.Field(i).Type())
		if st.Field(i).Embedded() {
			continue // a part of the struct
		}
		switch st.Field(i).Type().Underlying().(type) {
		case *types.Pointer, *types.Interface:
			return true
		}
	}
	return false
}

// borrowsMutex reports whether the package only stores the addresses of mutexes in
// other objects in field v:
//
//	&iterator{mu: &list.mu}
func (r *runner) borrowsMutex(v *types.Var) bool {
	if _, ok := v.Type().Underlying().(*types.Pointer); !ok {
		return false
	}
	borrows := false
	for _, field := range r.addressesOf(v) {
		if r.inTestFile(field.Pos()) {
			continue
		}
		for _, use := range *field.Referrers() {
			store, ok := use.(*ssa.Store)
			if !ok || store.Addr != field {
				continue
			}
			mutex, ok := store.Val.(*ssa.FieldAddr)
			if !ok || engine.ObjectRoot(mutex) == engine.ObjectRoot(field) {
				return false
			}
			borrows = true
		}
	}
	return borrows
}

// ownObject reports whether field f points to an object of a type of this package.
func (r *runner) ownObject(f *fieldStats) bool {
	named, ok := types.Unalias(deref(f.v.Type())).(*types.Named)
	return ok && named.Obj().Pkg() == r.pass.Pkg
}

// safePointeeOnlyRead reports whether a is an unlocked read of a
// pointer field f that is never reassigned after construction (every post-init
// write is a Pointee mutation of the referenced object and the owning struct
// has no whole-struct overwrites), and a only uses the loaded pointer for a
// nil comparison, to access a non-pointer sync-primitive or non-reassigned
// channel field (such as <-c.entriesExpiryHeap.NotifyCh), to read from a
// connection, or to close a connection. A different package can assign an
// exported field, so only the close counts there.
func (r *runner) safePointeeOnlyRead(s *structStats, f *fieldStats, a *access) bool {
	if a.touch.Kind == accessWrite || f.v == nil {
		return false
	}
	if _, isPtr := f.v.Type().Underlying().(*types.Pointer); !isPtr {
		return false
	}
	if !r.onlyPointeeWrites(f) || r.structHasWholeStore(s.obj.Type()) {
		return false
	}
	load, ok := a.touch.At().(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	refs := load.Referrers()
	if refs == nil {
		return false
	}
	used := false
	for _, ref := range *refs {
		if _, isDbg := ref.(*ssa.DebugRef); isDbg {
			continue
		}
		used = true
		if closesConnection(ref, load) {
			continue
		}
		if f.v.Exported() {
			return false
		}
		switch u := ref.(type) {
		case *ssa.BinOp:
			if !isNilComparison(u, load) {
				return false
			}
		case *ssa.FieldAddr:
			if u.X != load || !r.isSafePointeeSyncField(f, u) {
				return false
			}
		case *ssa.Call:
			callee := u.Call.StaticCallee()
			if callee == nil || !lockset.ReadsConnection(callee, r.pass.Pkg) || u.Call.Args[0] != load || slices.Contains(u.Call.Args[1:], ssa.Value(load)) {
				return false
			}
		default:
			return false
		}
	}
	return used
}

// closesConnection reports whether instr calls the method Close of the connection conn. The
// lock of a connection is often only for the writers, and all goroutines can close it.
func closesConnection(instr ssa.Instruction, conn ssa.Value) bool {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return false
	}
	callee := call.Common().StaticCallee()
	return callee != nil && callee.Name() == "Close" && callee.Signature.Recv() != nil && call.Common().Args[0] == conn &&
		callee.Pkg != nil && callee.Pkg != instr.Parent().Pkg && types.NewMethodSet(conn.Type()).Lookup(nil, "SetWriteDeadline") != nil
}

// onlyPointeeWrites reports whether f has at least one post-init Pointee write
// and no non-Pointee post-init writes (so the pointer field itself is never
// reassigned after construction).
func (r *runner) onlyPointeeWrites(f *fieldStats) bool {
	hasPointee := false
	for _, o := range f.accesses {
		t := o.touch
		if t.Kind != accessWrite || t.Private || t.Once {
			continue
		}
		if t.InTest && !r.cfg.IncludeTests {
			continue
		}
		if !t.Pointee {
			return false
		}
		hasPointee = true
	}
	return hasPointee
}

func isNilComparison(b *ssa.BinOp, v ssa.Value) bool {
	if b.Op != token.EQL && b.Op != token.NEQ {
		return false
	}
	var other ssa.Value
	if b.X == v {
		other = b.Y
	} else if b.Y == v {
		other = b.X
	} else {
		return false
	}
	c, ok := other.(*ssa.Const)
	return ok && c.Value == nil
}

// isSafePointeeSyncField reports whether fa selects a non-pointer
// sync-primitive or non-reassigned channel field on a pointee struct and is
// only used for non-mutating synchronization (or nil checks), never stored to.
func (r *runner) isSafePointeeSyncField(f *fieldStats, fa *ssa.FieldAddr) bool {
	ptr, ok := fa.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	if !ok || fa.Field < 0 || fa.Field >= st.NumFields() {
		return false
	}
	ft := st.Field(fa.Field).Type()
	refs := fa.Referrers()
	if refs == nil {
		return false
	}
	// Reject if the pointee struct itself can be overwritten as a whole.
	if fk, ok := engine.ResolveFieldKey(fa); ok && fk.PkgPath == r.pass.Pkg.Path() {
		if r.structHasWholeStore(ptr.Elem()) {
			return false
		}
	} else if !r.pointeeWritesPreserveChanAndWhole(f) {
		return false
	}
	if _, isPtr := ft.Underlying().(*types.Pointer); !isPtr && engine.IsSyncPrimitive(ft) {
		for _, ref := range *refs {
			if st, isStore := ref.(*ssa.Store); isStore && st.Addr == fa {
				return false
			}
		}
		return true
	}
	// A same-package unexported basic-typed field (e.g. string, int, bool)
	// with no post-init writes (including sync.Once) and no escaped field
	// addresses is immutable after construction.
	if fk, ok := engine.ResolveFieldKey(fa); ok && fk.PkgPath == r.pass.Pkg.Path() {
		if !st.Field(fa.Field).Exported() {
			if _, isBasic := ft.Underlying().(*types.Basic); isBasic && !r.fieldMayMutateAfterInit(fk) {
				used := false
				for _, ref := range *refs {
					if _, isDbg := ref.(*ssa.DebugRef); isDbg {
						continue
					}
					used = true
					load, ok := ref.(*ssa.UnOp)
					if !ok || load.Op != token.MUL || load.X != fa {
						return false
					}
				}
				return used
			}
		}
	}
	if _, isChan := ft.Underlying().(*types.Chan); !isChan {
		return false
	}
	// If the pointee struct is declared in this package, verify the channel
	// field itself is not reassigned after construction.
	if fk, ok := engine.ResolveFieldKey(fa); ok && fk.PkgPath == r.pass.Pkg.Path() {
		if r.fieldMayMutateAfterInit(fk) {
			return false
		}
	}
	used := false
	for _, ref := range *refs {
		if _, isDbg := ref.(*ssa.DebugRef); isDbg {
			continue
		}
		used = true
		load, ok := ref.(*ssa.UnOp)
		if !ok || load.Op != token.MUL || load.X != fa {
			return false
		}
		lrefs := load.Referrers()
		if lrefs == nil {
			return false
		}
		lused := false
		for _, lr := range *lrefs {
			if _, isDbg := lr.(*ssa.DebugRef); isDbg {
				continue
			}
			lused = true
			switch u := lr.(type) {
			case *ssa.Send, *ssa.Select:
			case *ssa.UnOp:
				if u.Op != token.ARROW {
					return false
				}
			case *ssa.BinOp:
				if !isNilComparison(u, load) {
					return false
				}
			default:
				return false
			}
		}
		if !lused {
			return false
		}
	}
	return used
}

// pointeeWritesPreserveChanAndWhole reports whether every post-init Pointee
// write on f is a call to a method whose LockSummary is known, non-opaque,
// and does not overwrite the receiver struct or any channel field.
func (r *runner) pointeeWritesPreserveChanAndWhole(f *fieldStats) bool {
	for _, o := range f.accesses {
		t := o.touch
		if t.Kind != accessWrite || t.Private || t.Once {
			continue
		}
		if t.InTest && !r.cfg.IncludeTests {
			continue
		}
		ci, ok := t.At().(ssa.CallInstruction)
		if !ok {
			return false
		}
		callee := ci.Common().StaticCallee()
		if callee == nil {
			return false
		}
		if origin := callee.Origin(); origin != nil {
			callee = origin
		}
		var sum *facts.LockSummary
		if fi := r.funcInfo[callee]; fi != nil {
			sum = fi.Summary
		} else if obj, ok := callee.Object().(*types.Func); ok {
			sum, _ = r.locks.ForeignSummary(obj)
		}
		if sum == nil || sum.Opaque || sum.MutatesChanOrWhole {
			return false
		}
	}
	return true
}

// structHasWholeStore reports whether any function in this package performs a
// non-local whole-struct store (*p = ...) into a value of type target (such
// as *q = Queue{}).
func (r *runner) structHasWholeStore(target types.Type) bool {
	if r.stored == nil {
		r.stored = r.wholeStores()
	}
	if r.stored[target] {
		return true
	}
	for t := range r.stored {
		if types.Identical(t, target) {
			return true
		}
	}
	return false
}

func (r *runner) wholeStores() map[types.Type]bool {
	stored := make(map[types.Type]bool)
	for _, fi := range r.locks.Funcs {
		if !r.cfg.IncludeTests && r.inTestFile(fi.Fn.Pos()) {
			continue
		}
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				st, ok := instr.(*ssa.Store)
				if !ok {
					continue
				}
				// Ignore initialization stores into freshly allocated locals.
				if _, isAlloc := st.Addr.(*ssa.Alloc); isAlloc {
					continue
				}
				if ptr, ok := st.Addr.Type().Underlying().(*types.Pointer); ok {
					stored[ptr.Elem()] = true
				}
			}
		}
	}
	return stored
}

// fieldMayMutateAfterInit reports whether field fk has any non-private write
// (including inside sync.Once, since an unlocked reader outside Once can still
// race with lazy initialization) or any escaped field address (&x.f) that
// could be written through indirectly.
func (r *runner) fieldMayMutateAfterInit(fk engine.FieldKey) bool {
	privateAddrs := make(map[*ssa.FieldAddr]bool)
	for _, fi := range r.locks.Funcs {
		for _, t := range fi.Touches {
			if t.Field != fk {
				continue
			}
			if t.InTest && !r.cfg.IncludeTests {
				continue
			}
			if t.Kind == accessWrite {
				if !t.Private {
					return true
				}
				if t.Addr != nil {
					privateAddrs[t.Addr] = true
				}
			}
		}
	}
	for _, fi := range r.locks.Funcs {
		if !r.cfg.IncludeTests && r.inTestFile(fi.Fn.Pos()) {
			continue
		}
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				fa, ok := instr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				if key, ok := engine.ResolveFieldKey(fa); !ok || key != fk {
					continue
				}
				refs := fa.Referrers()
				if refs == nil {
					continue
				}
				for _, ref := range *refs {
					switch u := ref.(type) {
					case *ssa.DebugRef:
					case *ssa.UnOp:
						if u.Op != token.MUL || u.X != fa {
							return true
						}
					case *ssa.Store:
						if u.Addr != fa || !privateAddrs[fa] {
							return true
						}
					default:
						return true
					}
				}
			}
		}
	}
	return false
}

// isPoolPutReset reports whether a is an access on a value that is being
// reset right before being returned to a sync.Pool via (*sync.Pool).Put.
// Returning an object to a sync.Pool already requires exclusive ownership by
// the caller, so resetting its fields before Put does not race.
func (r *runner) isPoolPutReset(a *access) bool {
	if a.touch.Addr == nil {
		return false
	}
	fn := a.touch.Fn
	if fn == nil || fn.Parent() != nil {
		return false
	}
	// Case 1: a.touch.Fn itself calls (*sync.Pool).Put on the accessed object
	// after a (with no goroutine spawns in fn).
	if base := unwrapSoleLocal(a.touch.Addr.X); base != nil && hasPoolPutAfter(fn, a.touch.At(), base) {
		return true
	}
	// Case 2: a.touch.Fn is an unexported helper whose receiver (or param) is
	// the accessed object, has no goroutine spawns, has at least one known
	// caller in this package, does not escape as a function value, and every
	// caller passes that argument to (*sync.Pool).Put after the call.
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Exported() || fnHasGo(fn) {
		return false
	}
	base := unwrapSoleLocal(a.touch.Addr.X)
	paramIdx := -1
	for i, p := range fn.Params {
		if p == base {
			paramIdx = i
			break
		}
	}
	if paramIdx < 0 {
		return false
	}
	if fnEscapesInPkg(r.locks.Funcs, fn) {
		return false
	}
	callers := 0
	for _, fi := range r.locks.Funcs {
		for _, site := range fi.Calls {
			call, ok := site.Instr.(*ssa.Call)
			if !ok || staticCalleeOrigin(&call.Call) != fn {
				continue
			}
			callers++
			if paramIdx >= len(call.Call.Args) {
				return false
			}
			arg := unwrapSoleLocal(call.Call.Args[paramIdx])
			if arg == nil || !hasPoolPutAfter(fi.Fn, call, arg) {
				return false
			}
		}
	}
	return callers > 0
}

// hasPoolPutAfter reports whether fn has no goroutine spawns, calls
// (*sync.Pool).Put(arg) at a single point dominated by and post-dominating
// instr on every normal return path, and does not pass arg to any other call,
// store/send/return arg, or use arg (or its fields) after the Put call.
func hasPoolPutAfter(fn *ssa.Function, instr ssa.Instruction, arg ssa.Value) bool {
	if fn == nil || fnHasGo(fn) {
		return false
	}
	var putCall *ssa.Call
	for _, b := range fn.Blocks {
		for _, ins := range b.Instrs {
			call, ok := ins.(*ssa.Call)
			if !ok || !isSyncPoolPut(&call.Call) || len(call.Call.Args) < 2 {
				continue
			}
			putVal := call.Call.Args[1]
			if mi, ok := putVal.(*ssa.MakeInterface); ok {
				putVal = mi.X
			}
			if unwrapSoleLocal(putVal) != arg {
				continue
			}
			if putCall != nil {
				return false // multiple Put calls on arg
			}
			putCall = call
		}
	}
	if putCall == nil || !engine.Dominates(instr, putCall) || !mustReachBeforeReturn(instr, putCall) {
		return false
	}
	return argOnlyResetBeforePut(fn, instr, putCall, arg)
}

// argOnlyResetBeforePut verifies that arg is not passed to any other call,
// stored, sent, returned, or captured, and that any field accesses on arg
// happen strictly before putCall (no use-after-Put).
func argOnlyResetBeforePut(fn *ssa.Function, allowedCall ssa.Instruction, putCall *ssa.Call, arg ssa.Value) bool {
	var ops []*ssa.Value
	for _, b := range fn.Blocks {
		for _, ins := range b.Instrs {
			if ins == putCall || ins == allowedCall {
				continue
			}
			if _, isDbg := ins.(*ssa.DebugRef); isDbg {
				continue
			}
			// Allow MakeInterface solely when its only non-debug use is putCall.
			if mi, ok := ins.(*ssa.MakeInterface); ok && unwrapSoleLocal(mi.X) == arg {
				refs := mi.Referrers()
				if refs == nil {
					return false
				}
				for _, ref := range *refs {
					if _, isDbg := ref.(*ssa.DebugRef); isDbg {
						continue
					}
					if ref != putCall {
						return false
					}
				}
				continue
			}
			// Allow field selections on arg only if they strictly precede putCall
			// (no access to arg's fields after Put).
			if fa, ok := ins.(*ssa.FieldAddr); ok && unwrapSoleLocal(fa.X) == arg {
				if engine.MayPrecede(putCall, fa, nil) {
					return false
				}
				if refs := fa.Referrers(); refs != nil {
					for _, ref := range *refs {
						if _, isDbg := ref.(*ssa.DebugRef); isDbg {
							continue
						}
						if engine.MayPrecede(putCall, ref, nil) {
							return false
						}
					}
				}
				continue
			}
			// Any other instruction referencing arg (another call, send, store,
			// return, closure capture, etc.) disqualifies suppression.
			ops = ins.Operands(ops[:0])
			for _, op := range ops {
				if op != nil && unwrapSoleLocal(*op) == arg {
					return false
				}
			}
		}
	}
	return true
}

// mustReachBeforeReturn reports whether every normal return path from start
// passes through target (and target is reachable from start).
func mustReachBeforeReturn(start, target ssa.Instruction) bool {
	if start.Block() == target.Block() {
		for _, ins := range start.Block().Instrs {
			if ins == start {
				return true
			}
			if ins == target {
				return false
			}
		}
		return false
	}
	visited := make(map[*ssa.BasicBlock]bool)
	stack := append([]*ssa.BasicBlock(nil), start.Block().Succs...)
	reachedTarget := false
	for len(stack) > 0 {
		b := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[b] {
			continue
		}
		visited[b] = true
		if b == target.Block() {
			reachedTarget = true
			continue
		}
		if len(b.Instrs) > 0 {
			if _, isRet := b.Instrs[len(b.Instrs)-1].(*ssa.Return); isRet {
				return false
			}
		}
		stack = append(stack, b.Succs...)
	}
	return reachedTarget
}

func isSyncPoolPut(call *ssa.CallCommon) bool {
	callee := call.StaticCallee()
	if callee == nil {
		return false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "sync" || obj.Name() != "Put" {
		return false
	}
	recv := obj.Signature().Recv()
	if recv == nil {
		return false
	}
	t := recv.Type()
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Name() == "Pool"
}

func fnHasGo(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.Go); ok {
				return true
			}
		}
	}
	return false
}

// fnEscapesInPkg reports whether fn is referenced anywhere in funcs other than
// as the direct callee of a static *ssa.Call.
func fnEscapesInPkg(funcs []*lockset.FuncInfo, fn *ssa.Function) bool {
	var ops []*ssa.Value
	for _, fi := range funcs {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok && staticCalleeOrigin(&call.Call) == fn {
					// Check that fn is not also passed as an argument.
					for _, arg := range call.Call.Args {
						if arg == fn {
							return true
						}
						if afn, ok := arg.(*ssa.Function); ok && afn.Origin() == fn {
							return true
						}
					}
					continue
				}
				ops = instr.Operands(ops[:0])
				for _, op := range ops {
					if op != nil {
						if *op == fn {
							return true
						}
						if afn, ok := (*op).(*ssa.Function); ok && afn.Origin() == fn {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// reportAfterUnlock reports access a if its function released a lock
// before a, and each write to the field holds that lock:
//
//	s.mu.Lock()
//	s.cancel()
//	s.mu.Unlock()
//	<-s.stopped // Serve assigns s.stopped while it holds s.mu
//
// The field has too few accesses for a guard by statistics. But the
// writes agree on a lock, and the function of a knows of that lock. It
// returns whether there is a finding.
func (r *runner) reportAfterUnlock(s *structStats, f *fieldStats, a *access, writeLocks map[guardID][]*access) bool {
	// A caller that is not known cannot hold the lock: the function would
	// wait for that lock forever. Pointee writes (e.g. d.fileCache.Close())
	// mutate the object behind a pointer field without reassigning the field
	// itself, so they are excluded here just as in reportUsedAgain.
	if a.touch.Pointee || a.unrelated || len(a.guards) > 0 || len(a.maybe) > 0 || a.touch.Ambiguous && !a.touch.OnlyCallersUnknown() {
		return false
	}
	for _, g := range slices.SortedFunc(maps.Keys(writeLocks), compareGuards) {
		if g.match(a.touch) != scopeSame {
			continue
		}
		var fieldWrites []*access
		for _, w := range writeLocks[g] {
			if !w.touch.Pointee {
				fieldWrites = append(fieldWrites, w)
			}
		}
		if len(fieldWrites) == 0 {
			continue
		}
		writes := 0
		for _, o := range f.accesses {
			if o.counted() && o.touch.Kind == accessWrite && !o.touch.Pointee && g.match(o.touch) != scopeDifferent {
				writes++
			}
		}
		if len(fieldWrites) != writes {
			continue
		}
		if r.isBeforeUseOutlier(a, g) || r.wgWaitDominates(a, g) || r.setBefore(s, f, a, g) || r.setByStarter(s, f, a, g) {
			continue
		}
		var relPos token.Pos
		var relLabel string
		var relMsg string
		name := r.guardName(s, f, g)
		if release := r.releaseBefore(a, g); release != nil {
			relPos = release.Pos
			relLabel = "this function releases " + name + " here"
			relMsg = fmt.Sprintf("after the function released %s", name)
		} else if callPos, calleeName := r.calleeReleaseBefore(a, g); callPos.IsValid() {
			relPos = callPos
			relLabel = fmt.Sprintf("%s acquires and releases %s here", calleeName, name)
			relMsg = fmt.Sprintf("after %s released %s", calleeName, name)
		} else {
			continue
		}
		verb := "read"
		if a.touch.Kind == accessWrite {
			verb = "written"
		}
		if r.readsInWriter(f, a) {
			r.reported[a.touch.Pos] = true // protected-data also skips it
			return false
		}
		claim, ok := r.outlierClaim(f, a, fieldWrites)
		if !ok {
			return false
		}
		examples, evidence := r.examples(fieldWrites, "writes with "+name+" held")
		evidence = append(evidence,
			report.Evidence{Pos: relPos, Label: relLabel},
			report.Evidence{Pos: a.touch.Pos, Label: fmt.Sprintf("%s without %s", verb, name), Kind: report.StepConflict})
		r.emit(s, report.RuleUnlockedOutlier, a.touch.Pos, r.symbol(a.touch.Fn, s, f),
			fmt.Sprintf("%s.%s is %s after %s was released", s.obj.Name(), f.name, verb, name),
			fmt.Sprintf("field %s.%s is %s %s, which every write to the field holds (e.g. %s)",
				s.obj.Name(), f.name, verb, relMsg, examples), evidence, claim)
		return true
	}
	return false
}

// calleeReleaseBefore returns a dominating synchronous non-waiting call in
// a.touch.Fn to a same-package method on the exact same struct object that
// unconditionally acquires and releases lock g on every normal return path
// without returning with g held, and with no wait between the call and a. A call
// that a loop before a repeats is a wait itself: the code polls the object until
// other goroutines are done with it.
func (r *runner) calleeReleaseBefore(a *access, g guardID) (token.Pos, string) {
	if g.global || strings.HasPrefix(g.name, "^") || a.touch.Addr == nil {
		return token.NoPos, ""
	}
	fi := r.funcInfo[a.touch.Fn]
	if fi == nil {
		return token.NoPos, ""
	}
	at := a.touch.At()
	base := unwrapSoleLocal(a.touch.Addr.X)
	for _, site := range fi.Calls {
		call, ok := site.Instr.(*ssa.Call)
		if !ok || call.Call.IsInvoke() || len(call.Call.Args) == 0 {
			continue
		}
		if !engine.Dominates(call, at) || r.waits.CanWait(call) || r.waitsBetween(call, at) {
			continue
		}
		if inLoop(call.Block()) && !engine.MayPrecede(at, call, nil) {
			continue
		}
		if unwrapSoleLocal(call.Call.Args[0]) != base {
			continue
		}
		callee := staticCalleeOrigin(&call.Call)
		if callee == nil || !r.calleeAcquiresAndReleases(callee, g.name) {
			continue
		}
		return call.Pos(), callee.Name()
	}
	return token.NoPos, ""
}

// calleeAcquiresAndReleases reports whether callee is a same-package method
// that unconditionally acquires and releases lock field lockField on its
// receiver on every normal return path, without returning with it held.
func (r *runner) calleeAcquiresAndReleases(callee *ssa.Function, lockField string) bool {
	if callee != nil {
		if orig := callee.Origin(); orig != nil {
			callee = orig
		}
	}
	if callee == nil || callee.Signature.Recv() == nil || len(callee.Blocks) == 0 ||
		callee.Pkg == nil || callee.Pkg.Pkg != r.pass.Pkg {
		return false
	}
	calleeFI := r.funcInfo[callee]
	if calleeFI == nil {
		return false
	}
	// Reject if callee can return with any locally acquired lock still held.
	if len(calleeFI.Returns) > 0 {
		return false
	}
	var rets []*ssa.Return
	for _, b := range callee.Blocks {
		if b == callee.Recover || (b != callee.Blocks[0] && len(b.Preds) == 0) {
			continue
		}
		for _, instr := range b.Instrs {
			if ret, ok := instr.(*ssa.Return); ok {
				rets = append(rets, ret)
			}
		}
	}
	if len(rets) == 0 {
		return false
	}
	var acqs []*lockset.LockAcquire
	for _, acq := range calleeFI.Acquires {
		if !acq.Key.IsGlobal() && acq.Key.ParamIdx == 0 && acq.Key.FieldPath == lockField && acq.Instr != nil {
			acqs = append(acqs, acq)
		}
	}
	var rels []*lockset.LockRelease
	for _, rel := range calleeFI.Releases {
		if !rel.Key.IsGlobal() && rel.Key.ParamIdx == 0 && rel.Key.FieldPath == lockField && rel.Instr != nil && !rel.MaybeDefer {
			rels = append(rels, rel)
		}
	}
	if len(acqs) == 0 || len(rels) == 0 {
		return false
	}
	dominatesAllRets := func(instr ssa.Instruction) bool {
		for _, ret := range rets {
			if !engine.Dominates(instr, ret) {
				return false
			}
		}
		return true
	}
	for _, acq := range acqs {
		if !dominatesAllRets(acq.Instr) {
			continue
		}
		for _, rel := range rels {
			if !engine.Dominates(acq.Instr, rel.Instr) || !dominatesAllRets(rel.Instr) {
				continue
			}
			if !rel.IsDefer {
				reacquired := false
				for _, acq2 := range acqs {
					if acq2 != acq && engine.MayPrecede(rel.Instr, acq2.Instr, nil) {
						reacquired = true
						break
					}
				}
				if reacquired {
					continue
				}
			}
			return true
		}
	}
	return false
}

// releaseBefore returns a release of lock g that the function of a makes
// before a, or nil.
func (r *runner) releaseBefore(a *access, g guardID) *lockset.LockRelease {
	for _, release := range r.releases[a.touch.Fn] {
		if id, ok := guardOf(a.touch, release.Key); ok && id == g && engine.MayPrecede(release.At, a.touch.At(), nil) {
			return release
		}
	}
	return nil
}

func compareFieldKeys(a, b engine.FieldKey) int {
	return cmp.Or(cmp.Compare(a.PkgPath, b.PkgPath), cmp.Compare(a.TypeName, b.TypeName), cmp.Compare(a.FieldName, b.FieldName))
}

func compareGuards(a, b guardID) int {
	if a.global != b.global {
		if b.global {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(a.name, b.name), compareFieldKeys(a.scope, b.scope))
}

// consequence returns what the access a to the field f can do without the
// lock.
func consequence(f *fieldStats, a *access) string {
	if load, ok := a.touch.At().(*ssa.UnOp); ok && a.touch.Kind != accessWrite {
		return report.ReadConsequence(load)
	}
	return report.RaceConsequence(f.v.Type())
}

// reportUnlocked reports an access without the guard. The rule tells
// whether there is proof of a defect or only a statistical outlier.
func (r *runner) reportUnlocked(s *structStats, f *fieldStats, a *access, applicable []inferredGuard, writeLocks map[guardID][]*access) {
	if r.readsInWriter(f, a) {
		r.reported[a.touch.Pos] = true // protected-data also skips it
		return
	}
	var ig inferredGuard
	var locked *access
	var beforeLock bool
	for _, cand := range applicable {
		l, b := r.provenUnlocked(s, f, a, cand.guard)
		if l != nil && r.setBeforeStart(s, f, a, cand.guard) {
			return
		}
		if l != nil && r.loadsReference(s, f, a, cand.guard) {
			continue // the access is no defect for this lock
		}
		if l != nil && (locked == nil || cand.protected > ig.protected) {
			ig, locked, beforeLock = cand, l, b
		}
	}
	if locked == nil {
		if r.reportUsedAgain(s, f, a, writeLocks) {
			return
		}
		ig = applicable[0]
		for _, cand := range applicable[1:] {
			if cand.protected > ig.protected {
				ig = cand
			}
		}
	}
	rule := report.RuleUnlockedOutlier
	if locked != nil {
		rule = report.RuleUnlockedFieldAccess
	} else if r.isBeforeUseOutlier(a, ig.guard) || r.wgWaitDominates(a, ig.guard) || r.safePointeeOnlyRead(s, f, a) || r.isPoolPutReset(a) ||
		r.loadsReference(s, f, a, ig.guard) || r.onlyReceives(s, f, a, ig.guard) || r.setBefore(s, f, a, ig.guard) || r.startsUse(s, f, a) ||
		r.isConfigured(s, f, ig.guard) || a.touch.Kind == accessWrite && isSetter(a.touch.Fn) && returnsReceiver(a.touch.Fn) ||
		r.setByStarter(s, f, a, ig.guard) {
		return
	}
	if !r.cfg.wants(rule) {
		return
	}
	verb := "read"
	if a.touch.Kind == accessWrite {
		verb = "written"
	}
	var guarded []*access
	for _, o := range f.accesses {
		if _, ok := o.guards[ig.guard]; ok && o.counted() {
			guarded = append(guarded, o)
		}
	}
	claim := r.claim(a, guarded)
	if rule == report.RuleUnlockedOutlier {
		var ok bool
		if claim, ok = r.outlierClaim(f, a, guarded); !ok {
			return
		}
	}
	examples, evidence := r.examples(guarded, "holds "+ig.name)
	msg := fmt.Sprintf("field %s.%s is %s without holding %s (guarded in %d/%d accesses; e.g. %s)",
		s.obj.Name(), f.name, verb, ig.name, ig.protected, ig.total, examples)
	title := fmt.Sprintf("%s.%s is %s without %s, which guards %d of %d accesses",
		s.obj.Name(), f.name, verb, ig.name, ig.protected, ig.total)
	if locked != nil {
		line := r.pass.Fset.Position(locked.touch.Pos).Line
		if beforeLock {
			msg = fmt.Sprintf("field %s.%s is %s without holding %s, which the function acquires for the same field at line %d (guarded in %d/%d accesses; e.g. %s)",
				s.obj.Name(), f.name, verb, ig.name, line, ig.protected, ig.total, examples)
			title = fmt.Sprintf("%s.%s is %s before %s is acquired", s.obj.Name(), f.name, verb, ig.name)
		} else {
			msg = fmt.Sprintf("field %s.%s is %s without holding %s, which the function held for the same field at line %d and then released (guarded in %d/%d accesses; e.g. %s)",
				s.obj.Name(), f.name, verb, ig.name, line, ig.protected, ig.total, examples)
			title = fmt.Sprintf("%s.%s is %s after %s was released", s.obj.Name(), f.name, verb, ig.name)
		}
		evidence = append(evidence, report.Evidence{Pos: locked.touch.Pos, Label: "this function holds " + ig.name + " here"})
	}
	evidence = append(evidence, report.Evidence{Pos: a.touch.Pos, Label: fmt.Sprintf("%s without %s", verb, ig.name), Kind: report.StepConflict})
	if finding := r.emit(s, rule, a.touch.Pos, r.symbol(a.touch.Fn, s, f), title, msg, evidence, claim); finding != nil {
		finding.Consequence = consequence(f, a)
	}
}

func (r *runner) reportRLockWrite(s *structStats, f *fieldStats, a *access, g guardID, exclusive []*access) {
	name := r.guardName(s, f, g)
	var detail string
	var evidence []report.Evidence
	if len(exclusive) > 0 {
		var examples string
		examples, evidence = r.examples(exclusive, "writes with "+name+" held exclusively")
		detail = fmt.Sprintf("written under the write lock in %d other place(s); e.g. %s", len(exclusive), examples)
	} else if ig, ok := f.inferredFor(g); ok {
		detail = fmt.Sprintf("guarded in %d/%d accesses", ig.protected, ig.total)
	} else {
		detail = "the function checks the field under the same read lock"
	}
	msg := fmt.Sprintf("field %s.%s is written while holding only a read lock on %s (%s)",
		s.obj.Name(), f.name, name, detail)
	evidence = append(evidence, report.Evidence{Pos: a.touch.Pos, Label: "written with only a read lock held", Kind: report.StepConflict})
	title := fmt.Sprintf("%s.%s is written under a read lock on %s", s.obj.Name(), f.name, name)
	if finding := r.emit(s, report.RuleWriteUnderRLock, a.touch.Pos, r.symbol(a.touch.Fn, s, f), title, msg, evidence, r.claim(a, []*access{a})); finding != nil {
		finding.Consequence = consequence(f, a)
	}
}

// reportOutliers reports the call sites that invoke a helper without a
// lock that nearly all other call sites hold. A site is reported only if
// the missing lock guards a field that the helper accesses: a helper
// that merely happens to run under a lock is not evidence.
func (r *runner) reportOutliers() {
	for _, o := range r.locks.Outliers {
		if !r.cfg.IncludeTests && r.inTestFile(o.Site.Instr.Pos()) {
			continue
		}
		var hit *access
		var hitField *fieldStats
		var guard guardID
		for _, at := range o.Affected {
			a := r.byTouch[at.Touch]
			if a == nil || !a.counted() {
				continue
			}
			f := r.fieldOf[a]
			g, ok := guardOf(a.touch, at.Lock)
			if ok && r.guards(f, a.touch, g) && !r.otherLockGuards(f, a) {
				hit, hitField, guard = a, f, g
				break
			}
		}
		if hit == nil {
			continue
		}
		s := r.structs[hit.touch.Field.TypeName]
		if s.skip != "" || r.isConfigured(s, hitField, guard) {
			continue
		}
		callee := o.Callee.Name()
		msg := fmt.Sprintf("call to %s without holding %s, which %d of %d call sites hold; %s accesses field %s.%s",
			callee, r.guardName(s, hitField, guard), o.Holders, o.Total, callee, s.obj.Name(), hitField.name)
		evidence := []report.Evidence{{Pos: hit.touch.Pos, Label: fmt.Sprintf("%s accesses %s.%s here", callee, s.obj.Name(), hitField.name)}}
		symbol := fmt.Sprintf("%s:%s", engine.Frame(o.Site.Caller).RelString(r.pass.Pkg), callee)
		evidence = append(evidence, report.Evidence{Pos: o.Site.Instr.Pos(), Label: fmt.Sprintf("%s called without %s", callee, r.guardName(s, hitField, guard)), Kind: report.StepConflict})
		title := fmt.Sprintf("%s is called without %s, which %d of %d call sites hold", callee, r.guardName(s, hitField, guard), o.Holders, o.Total)
		r.emit(s, report.RuleUnlockedOutlier, o.Site.Instr.Pos(), symbol, title, msg, evidence, nil)
	}
}

// otherLockGuards reports whether a different lock than that of an outlier call
// protects field f, also at this call: each access holds it, and each
// write holds it exclusively. Access a is the one that the call makes. A lock
// that some call of a helper of f does not hold protects nothing: the accesses
// of the helper only seem to hold it.
//
//	s.mu.Lock()
//	s.count = n
//	s.showLocked() // the other callers also hold s.reloadMu
//	s.mu.Unlock()
func (r *runner) otherLockGuards(f *fieldStats, a *access) bool {
	for g := range a.guards {
		missing := slices.ContainsFunc(r.locks.Outliers, func(x lockset.Outlier) bool {
			return slices.ContainsFunc(x.Affected, func(at lockset.AffectedTouch) bool {
				b := r.byTouch[at.Touch]
				if b == nil || r.fieldOf[b] != f {
					return false
				}
				id, ok := guardOf(b.touch, at.Lock)
				return !ok || id == g
			})
		})
		if !missing && !slices.ContainsFunc(f.accesses, func(x *access) bool {
			h, holds := x.guards[g]
			return x.counted() && (!holds || x.maybe[g] || x.touch.Kind == accessWrite && h.mode != facts.LockExclusive)
		}) {
			return true
		}
	}
	return false
}

// guards reports whether lock g guards field f for the purpose of an
// outlier call: g is the inferred guard of f, or f has too few accesses
// for an inference and every access with a known lock state holds g.
// The second case covers a field that only the helper accesses. The
// call sites of the helper are then the statistical evidence.
func (r *runner) guards(f *fieldStats, t *lockset.Touch, g guardID) bool {
	if applicable := f.guardsFor(t); len(applicable) > 0 {
		return slices.ContainsFunc(applicable, func(ig inferredGuard) bool {
			return ig.guard == g
		})
	}
	for _, a := range f.accesses {
		if _, holds := a.guards[g]; a.counted() && !holds && a.unlocked() && g.match(a.touch) != scopeDifferent {
			return false
		}
	}
	return true
}

// emit reports one finding. A position is reported once.
//
// A finding with a claim is more certain if the whole program proves the claim.
func (r *runner) emit(s *structStats, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence, about *claim.Claim) *claim.Finding {
	if r.reported[pos] {
		return nil
	}
	about, ok := r.settles(rule, about)
	if !ok {
		return nil
	}
	s.findings++
	f := report.Emit(r.pass, rule, pos, symbol, msg, evidence)
	f.Title = title
	f.Struct = s.obj.Name()
	found := claim.Of(f, about)
	if found.Final() {
		r.reported[pos] = true
	}
	r.findings = append(r.findings, found)
	return &r.findings[len(r.findings)-1]
}

// settles returns the claim of a finding of a rule. If the run reports the rule
// only with support, the finding then depends on the claim. It returns false if the
// run does not report the rule.
func (r *runner) settles(rule string, about *claim.Claim) (*claim.Claim, bool) {
	if r.cfg.enabled(rule) {
		return about, true
	}
	return claim.NeedSupport(about), r.cfg.IfSupported[rule]
}

// outlierClaim returns the claim of an unlocked-access-outlier finding for
// access a. It returns false if the finding must not be made.
//
// Code that a program wrote is not reported: the user cannot correct it
// there. Its accesses still count as evidence for the guard.
//
// A read by the run that does every write cannot see a write in progress:
// the run waits for its own writes. The goroutine that owns a field often
// writes it under the lock for its readers, and then reads it without the
// lock. Such a read is a defect only if two runs of that code can use the
// same object at the same time, as two requests can. Only the whole program
// shows this, so the finding then needs a proof.
func (r *runner) outlierClaim(f *fieldStats, a *access, others []*access) (*claim.Claim, bool) {
	if r.generated[r.pass.Fset.File(a.touch.Pos)] {
		return nil, false
	}
	about := r.claim(a, others)
	if about != nil {
		about.Private = r.privateIfCalled(a)
	}
	if a.touch.Kind == accessWrite || !r.ownWrites(f, a) {
		return about, true
	}
	if about == nil {
		return nil, false // nothing can prove the finding
	}
	about.Needs = claim.Proof
	return about, true
}

// privateIfCalled returns the parameter of the function of access a that
// makes the access private: the access is to a field of the object that the
// parameter points to, and the object is new if the parameter gets a new
// object. It returns nil if there is no such parameter. Only the
// whole program can show what the callers pass; see claim.Claim.
func (r *runner) privateIfCalled(a *access) *claim.Place {
	// Only a field of the object itself counts. An object that the new object
	// points to, such as a dependency that the caller injects, can be shared.
	var x ssa.Value = a.touch.Addr
	for {
		fa, ok := x.(*ssa.FieldAddr)
		if !ok {
			break
		}
		x = fa.X
	}
	if load, ok := x.(*ssa.UnOp); ok && load.Op == token.MUL {
		x = paramIn(load.X) // a closure of the function captures the parameter
	}
	param, ok := x.(*ssa.Parameter)
	fi := r.funcInfo[a.touch.Fn]
	if !ok || fi == nil || param.Parent() != a.touch.Fn {
		return nil
	}
	i := slices.Index(a.touch.Fn.Params, param)
	if !fi.NewIfParamAt(i, a.touch.Addr, a.touch.At()) {
		return nil
	}
	place := claim.PlaceAt(a.touch.Fn, engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: i})
	return &place
}

// paramIn returns the parameter that the local variable cell holds, if the
// function stores only that parameter in it, and other code only reads the
// variable. It returns nil otherwise. A closure that only reads the variable
// can use it.
func paramIn(cell ssa.Value) ssa.Value {
	alloc, ok := cell.(*ssa.Alloc)
	if !ok || alloc.Referrers() == nil {
		return nil
	}
	var param *ssa.Parameter
	for _, ref := range *alloc.Referrers() {
		switch r := ref.(type) {
		case *ssa.Store:
			p, ok := r.Val.(*ssa.Parameter)
			if !ok || r.Addr != alloc || param != nil && p != param {
				return nil
			}
			param = p
		case *ssa.MakeClosure:
			for i, b := range r.Bindings {
				if fv := r.Fn.(*ssa.Function).FreeVars[i]; b == alloc && fv.Referrers() != nil && !onlyReads(*fv.Referrers()) {
					return nil
				}
			}
		default:
			if !onlyReads([]ssa.Instruction{ref}) {
				return nil
			}
		}
	}
	if param == nil {
		return nil
	}
	return param
}

// onlyReads reports whether each of the uses of a variable reads it.
func onlyReads(uses []ssa.Instruction) bool {
	for _, use := range uses {
		switch u := use.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if u.Op != token.MUL {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ownWrites reports whether the one run that executes access a also does every
// write to field f, and nothing else does a write. See schedule.onlyRun. Writes
// before the object is shared and writes in tests do not count. A write that
// is exempt for another reason, such as an unknown lock state, still counts:
// another goroutine can do it.
func (r *runner) ownWrites(f *fieldStats, a *access) bool {
	sched := r.schedule()
	run, ok := sched.onlyRun(a.touch.Fn)
	if !ok {
		return false
	}
	writes := 0
	for _, o := range f.accesses {
		switch {
		case o.touch.Kind != accessWrite || o.touch.Pointee:
			continue
		case o.exempt == exemptTest || o.exempt == exemptConstructor || o.exempt == exemptImmutable:
			continue
		}
		if other, ok := sched.onlyRun(o.touch.Fn); !ok || other != run {
			return false
		}
		writes++
	}
	return writes > 0
}

// ordersUse reports whether the function of access a shows that a write of the
// field possibly cannot come at the same time. The function waits before a, it
// stops the writers, or it saw a value that no code removes, such as an error
// that closes the object.
func (r *runner) ordersUse(a *access) bool {
	if reach.WaitsBefore(a.touch.At()) {
		return true
	}
	s, f := r.structs[a.touch.Field.TypeName], r.fieldOf[a]
	var writes []*access
	for _, o := range f.accesses {
		if o.touch.Kind == accessWrite && !o.touch.Private && (!o.touch.InTest || r.cfg.IncludeTests) {
			writes = append(writes, o)
		}
	}
	return stopsWriters(s, f, a, writes) || runsIfSet(s, f, a) && !slices.ContainsFunc(writes, storesZero)
}

// claim states that access a runs while other code does one of the writes
// among others. It returns nil if the code does not name the object of a, or if
// all the writes come after a: nothing then supports the finding.
func (r *runner) claim(a *access, others []*access) *claim.Claim {
	if !a.touch.BaseOK {
		return nil
	}
	c := &claim.Claim{Use: claim.Access{Place: claim.PlaceAt(a.touch.Fn, a.touch.Base), Write: a.touch.Kind == accessWrite, Ordered: r.ordersUse(a)}}
	for _, o := range others {
		if o.counted() && o.touch.Kind == accessWrite && o.touch.BaseOK && !r.schedule().startsLater(o.touch.At(), a.touch.At()) {
			c.Changes = append(c.Changes, claim.Access{Place: claim.PlaceAt(o.touch.Fn, o.touch.Base), Write: true})
		}
	}
	for _, o := range r.fieldOf[a].accesses {
		if o.touch.Kind == accessWrite && o.exempt != exemptTest && o.exempt != exemptConstructor && o.exempt != exemptImmutable {
			c.Writers = append(c.Writers, claim.FuncID(o.touch.Fn))
		}
	}
	if len(c.Changes) == 0 {
		return nil
	}
	return c
}

// examples formats up to two accesses as "Get at store.go:42" and returns
// them as evidence steps as well.
func (r *runner) examples(accesses []*access, label string) (string, []report.Evidence) {
	sorted := slices.Clone(accesses)
	slices.SortFunc(sorted, r.byPosition)
	var parts []string
	var evidence []report.Evidence
	seen := make(map[string]bool)
	for _, a := range sorted {
		// Prefer examples from different functions.
		name := engine.Frame(a.touch.Fn).Name()
		if seen[name] && len(sorted) > 2 {
			continue
		}
		seen[name] = true
		pos := r.pass.Fset.Position(a.touch.Pos)
		parts = append(parts, fmt.Sprintf("%s at %s:%d", name, filepath.Base(pos.Filename), pos.Line))
		evidence = append(evidence, report.Evidence{Pos: a.touch.Pos, Label: name + " " + label})
		if len(parts) == 2 {
			break
		}
	}
	return strings.Join(parts, ", "), evidence
}

func (r *runner) symbol(fn *ssa.Function, s *structStats, f *fieldStats) string {
	return fmt.Sprintf("%s:%s.%s", engine.Frame(fn).RelString(r.pass.Pkg), s.obj.Name(), f.name)
}

func (r *runner) inTestFile(pos token.Pos) bool {
	return strings.HasSuffix(r.pass.Fset.Position(pos).Filename, "_test.go")
}

// byPosition orders accesses by file name, line, and column. The order
// of token.Pos values is not stable: it follows the order in which the
// loader parsed the files, which changes from run to run.
func (r *runner) byPosition(a, b *access) int {
	p, q := r.pass.Fset.Position(a.touch.Pos), r.pass.Fset.Position(b.touch.Pos)
	return cmp.Or(cmp.Compare(p.Filename, q.Filename), cmp.Compare(p.Line, q.Line), cmp.Compare(p.Column, q.Column))
}

// sortedFields returns the fields of a struct in name order.
func (r *runner) sortedFields(s *structStats) []*fieldStats {
	var out []*fieldStats
	for _, name := range slices.Sorted(maps.Keys(s.fields)) {
		out = append(out, s.fields[name])
	}
	return out
}
