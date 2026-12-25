// Package lockset computes, for every function of a package, which locks
// are held at each struct-field access and at each call.
//
// The analysis has two phases.
//
// Phase 1 (this file) runs a path-sensitive dataflow over the CFG of each
// function. The result is relative to function entry: it tells what the
// function does to each lock, whatever the caller held. One run per
// function therefore serves every calling context.
//
// Phase 2 (summary.go) decides which locks each function holds on entry.
// A closure inherits them from the place where it runs. An unexported
// helper gets them from its call sites. Phase 2 then combines the entry
// locks with the phase 1 result and exports a LockSummary fact for every
// declared function.
package lockset

import (
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// runMode selects how much of the analysis a run needs. All modes export the same
// facts.
type runMode uint8

const (
	modeFull runMode = iota
	modeAccesses
	modeSummaryOnly
)

// Analyzer computes lock sets and exports LockSummary facts.
var Analyzer = &analysis.Analyzer{
	Name:       "gotchalockset",
	Doc:        "computes the locks held at every struct-field access and exports per-function lock summaries",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.LockSummary)},
	ResultType: reflect.TypeFor[*Result](),
	Run: func(pass *analysis.Pass) (any, error) {
		return newPkgAnalysis(pass, modeFull).run(), nil
	},
}

// AccessAnalyzer exports the same facts as Analyzer. Its result has only the
// accesses from which package races makes the facts of a dependency.
var AccessAnalyzer = &analysis.Analyzer{
	Name:       "gotchalockset",
	Doc:        "exports per-function lock summaries and finds the field accesses for the facts of dependency packages",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.LockSummary)},
	ResultType: reflect.TypeFor[*Accesses](),
	Run: func(pass *analysis.Pass) (any, error) {
		res := newPkgAnalysis(pass, modeAccesses).run()
		out := new(Accesses)
		for _, fi := range res.Funcs {
			out.Funcs = append(out.Funcs, &fi.FuncAccesses)
		}
		return out, nil
	},
}

// SummaryAnalyzer exports the same facts as Analyzer, and has no result.
var SummaryAnalyzer = &analysis.Analyzer{
	Name:      "gotchalockset",
	Doc:       "exports per-function lock summaries for dependency packages",
	Requires:  []*analysis.Analyzer{engine.Analyzer},
	FactTypes: []analysis.Fact{new(facts.LockSummary)},
	Run: func(pass *analysis.Pass) (any, error) {
		newPkgAnalysis(pass, modeSummaryOnly).run()
		return nil, nil
	},
}

// Accesses is the result of AccessAnalyzer.
type Accesses struct {
	// Funcs lists every analyzed function in source order. Their touches are only
	// those of fields that the package declares: all writes, and the reads and
	// atomic operations that a fact can describe.
	Funcs []*FuncAccesses
}

// Result is the lock-set view of one package.
type Result struct {
	// Package is the analyzed package.
	Package *ssa.Package
	// Funcs lists every analyzed function in source order. A closure
	// follows the function that declares it.
	Funcs []*FuncInfo
	// Outliers lists the call sites that break an inferred helper
	// requirement.
	Outliers []Outlier
	// DynamicLockTypes holds the struct types that own a container of
	// locks which some function locks through an index or a map lookup.
	// The value is always true.
	DynamicLockTypes map[TypeKey]bool
	// ForeignSummaries holds imported LockSummary facts for foreign functions
	// referenced by this package (keyed by obj.Origin()).
	ForeignSummaries map[*types.Func]*facts.LockSummary
}

// ForeignSummary returns the imported LockSummary for fn, if any.
func (r *Result) ForeignSummary(fn *types.Func) (*facts.LockSummary, bool) {
	if r == nil || fn == nil || r.ForeignSummaries == nil {
		return nil, false
	}
	s := r.ForeignSummaries[fn.Origin()]
	return s, s != nil
}

// TypeKey identifies a named type.
type TypeKey struct {
	PkgPath  string
	TypeName string
}

// FuncAccesses has the field accesses of one function, and the locks at each one.
type FuncAccesses struct {
	Fn *ssa.Function
	// Summary is the exported form of the result. It is never nil.
	Summary *facts.LockSummary
	// Touches lists the struct-field accesses of the function body.
	// Accesses inside nested closures belong to the closure's FuncAccesses.
	Touches []*Touch
	// Entry is the context in which the function starts.
	Entry Entry
	// Opaque is true if the dataflow did not converge. The lock sets of
	// an opaque function are not reliable and its touches are ambiguous.
	Opaque bool
}

// FuncInfo is the complete lock-set result for one function.
type FuncInfo struct {
	FuncAccesses
	// Calls lists the calls of the function body, except lock operations and
	// builtin calls.
	Calls []*CallSite
	// Acquires lists blocking lock acquisitions (Lock/RLock, not TryLock).
	Acquires []*LockAcquire
	// Releases lists concrete lock releases (Unlock/RUnlock, direct or deferred).
	Releases []*LockRelease
	// InterfaceReleases lists the releases of locks that an interface such
	// as sync.Locker holds, except for deferred releases.
	InterfaceReleases []*LockRelease
	// Returns lists reachable Return instructions where at least one locally
	// acquired lock is still held.
	Returns []*LockReturn
	// Repeats lists the ends of loop iterations at which at least one locally acquired
	// lock is still held.
	Repeats []*LoopRepeat

	sites map[ssa.Instruction]*CallSite
	// points holds the lock state before each memory access.
	points map[ssa.Instruction]Held
	pkg    *pkgAnalysis
	// fresh knows the objects that are new for certain. maybeFresh also
	// accepts the results of functions that return a new object on some
	// paths only. freshParam is fresh for the case that one parameter gets a
	// new object too; see NewIfParamAt. After the run of the analyzer,
	// pkgAnalysis.queries guards the caches of all three.
	fresh, maybeFresh *engine.Freshness
	freshParam        map[int]*engine.Freshness
}

// Touch is one access to a struct field.
type Touch struct {
	Fn    *ssa.Function
	Addr  *ssa.FieldAddr
	Pos   token.Pos
	Field engine.FieldKey
	Var   *types.Var
	Kind  facts.AccessKind
	// Atomic is true if every use of the field address goes through
	// sync/atomic.
	Atomic bool
	// Element is true for a write to an element of the slice that the
	// field holds. The field itself does not change.
	Element bool
	// Pointee is true for a write to the object behind a pointer-typed
	// field (e.g. s.total.Add(...) on *big.Int). The pointer field itself
	// does not change, so unlocked nil-checks remain safe, while mutating
	// under RLock is still a write-under-rlock bug.
	Pointee bool
	// Contents is true for a write to the data behind the field: an element
	// of the map or slice, or the object of the pointer. The field itself
	// does not change.
	Contents bool

	// Base names the struct that owns the field, in the same frame as
	// Locks. BaseOK is false if the struct has no canonical key.
	Base   engine.LockKey
	BaseOK bool

	// Locks holds the locks that are held for certain at the access,
	// including the locks held on entry to the function.
	Locks LockSet
	// Maybe holds the locks that are held on some paths or in some
	// calling contexts only. The access is not evidence that such a
	// lock is missing.
	Maybe KeySet
	// Ambiguous is true if locks that the analysis cannot name may be
	// held. The access is then no evidence that any lock is missing.
	Ambiguous bool
	// Once is true if the access runs inside sync.Once.
	Once bool
	// Private is true if no other goroutine can see the struct yet: the
	// access is in a constructor before the object escapes, or in init.
	Private bool
	// MaybePrivate is true if the access can be one to an object that
	// no other goroutine can see: the object is new on some paths only,
	// or the code took it out of the shared structure. Such an access
	// is ambiguous too.
	MaybePrivate bool
	// InTest is true if the access is in a _test.go file.
	InTest bool

	held Held            // state relative to function entry
	at   ssa.Instruction // instruction that performs the access
	// detached is true if the access goes through a value that was
	// loaded from the field under a different lock state. The value may
	// no longer be the content of the field.
	detached bool
	// localUnknown is true if the function itself may hold a lock that has no
	// name.
	localUnknown bool
}

// At returns the instruction that performs the access.
func (t *Touch) At() ssa.Instruction { return t.at }

// OnlyCallersUnknown reports whether the access is ambiguous only because
// the callers of the function are not known: the analysis can name each lock
// that the function itself holds.
func (t *Touch) OnlyCallersUnknown() bool {
	return t.Ambiguous && !t.MaybePrivate && !t.localUnknown
}

// LockAcquire records one blocking lock acquisition (Lock or RLock, not
// TryLock) on a concrete sync.Mutex or sync.RWMutex and the locks held right
// before it executes.
type LockAcquire struct {
	Fn        *ssa.Function
	Instr     ssa.Instruction
	Recv      ssa.Value
	Pos       token.Pos
	Key       engine.LockKey
	Mode      facts.LockMode
	Locks     LockSet
	Maybe     KeySet
	Ambiguous bool
	InTest    bool
	InInit    bool
	Private   bool

	held Held
}

// HeldState returns the function-relative held state right before this acquire.
func (a *LockAcquire) HeldState() Held { return a.held }

// LockRelease records one concrete lock release (Unlock or RUnlock) on a
// sync.Mutex or sync.RWMutex and the locks held right before it executes.
// For a deferred release, At is the RunDefers instruction and Instr is the
// Defer instruction.
type LockRelease struct {
	Fn         *ssa.Function
	Instr      ssa.Instruction
	At         ssa.Instruction
	Recv       ssa.Value
	Pos        token.Pos
	Key        engine.LockKey
	Mode       facts.LockMode // LockExclusive for Unlock, LockShared for RUnlock
	IsDefer    bool
	MaybeDefer bool
	InTest     bool

	held Held
}

// HeldState returns the function-relative held state right before this release.
func (r *LockRelease) HeldState() Held { return r.held }

// LockReturn records a reachable Return instruction at which at least one
// locally acquired lock is still held after deferred calls run.
type LockReturn struct {
	Ret    *ssa.Return
	Pos    token.Pos
	InTest bool

	held Held
}

// HeldState returns the function-relative held state at this return.
func (r *LockReturn) HeldState() Held { return r.held }

// LoopRepeat is the end of a loop iteration: the jump from block From back to block Header.
type LoopRepeat struct {
	From, Header *ssa.BasicBlock

	held Held
}

// HeldState returns the function-relative held state at the end of the iteration.
func (r *LoopRepeat) HeldState() Held { return r.held }

// CallSite is one call, go, or defer statement.
type CallSite struct {
	Caller       *ssa.Function
	Instr        ssa.CallInstruction
	Callees      []*ssa.Function // empty if the target is unknown
	staticCallee [1]*ssa.Function
	// Held is the lock state, relative to the entry of Caller, in which
	// the callee starts. For a defer statement that is the state when
	// the deferred call runs.
	Held Held
	// Async is true for a go statement: the callee holds no locks.
	Async bool
}

// Outlier is a call to a helper from a context that does not hold a lock
// which nearly all other callers hold.
type Outlier struct {
	Site    *CallSite
	Callee  *ssa.Function
	Lock    facts.LockTransition // in the frame of Callee
	Holders int                  // call sites that hold the lock
	Total   int                  // call sites counted
	// Affected lists the field accesses that hold the lock only because
	// the helper requires it. They are unprotected at this call.
	Affected []AffectedTouch
}

// AffectedTouch is a field access that depends on a helper requirement.
type AffectedTouch struct {
	Touch *Touch
	Lock  engine.LockKey // the required lock, in the frame of Touch
}

func newPkgAnalysis(pass *analysis.Pass, mode runMode) *pkgAnalysis {
	a := &pkgAnalysis{
		pass:    pass,
		prog:    pass.ResultOf[engine.Analyzer].(*engine.Program),
		mode:    mode,
		infos:   make(map[*ssa.Function]*FuncInfo),
		dynamic: make(map[TypeKey]bool),
	}
	a.hasLocks = a.detectLocks()
	return a
}

// run analyzes the package and exports its facts. The result has only the parts
// that the mode needs.
func (a *pkgAnalysis) run() *Result {
	for _, fn := range a.prog.Funcs {
		a.info(fn)
	}
	res := &Result{Package: a.prog.SSA.Pkg, DynamicLockTypes: a.dynamic, ForeignSummaries: a.foreignSummary}
	hasTouches := false
	for _, fn := range a.prog.Funcs {
		if fi := a.infos[fn]; fi != nil {
			res.Funcs = append(res.Funcs, fi)
			hasTouches = hasTouches || len(fi.Touches) > 0
		}
	}
	switch {
	case a.mode == modeFull:
		res.Outliers = a.resolveEntries(res.Funcs, true)
	case a.mode == modeAccesses && a.hasLocks:
		a.resolveEntries(res.Funcs, false)
	case a.mode == modeAccesses && hasTouches:
		a.collectLockFreeCallSites(res.Funcs)
		a.resolveEntries(res.Funcs, false)
	}
	a.exportFacts(res.Funcs)
	a.done = true
	return res
}

// pkgAnalysis holds the state of one analyzer pass.
type pkgAnalysis struct {
	pass *analysis.Pass
	prog *engine.Program
	mode runMode
	// hasLocks is false if no function in the package performs a lock op,
	// calls sync.Once.Do, or can call a foreign function with a non-empty
	// lock effect. When false, phase 1 skips CFG lock dataflow.
	hasLocks bool
	// infos memoizes phase 1. A nil entry marks a function whose
	// analysis is in progress or impossible.
	infos   map[*ssa.Function]*FuncInfo
	dynamic map[TypeKey]bool

	// Phase 2 state, see summary.go.
	entries map[*ssa.Function]*Entry
	uses    map[*ssa.Function][]use
	// ifaceTypes holds the named types that the package converts to an
	// interface.
	ifaceTypes map[*types.TypeName]bool
	outside    outsideCalls
	// alone holds the instructions of func main that run before the program can
	// have a second goroutine; see beforeGoroutines.
	alone map[ssa.Instruction]bool

	// queries serializes the methods of FuncInfo that fill caches. Several
	// analyzers use one Result at the same time.
	queries sync.Mutex
	// done is true after the run. ForeignSummaries is then in use by other
	// analyzers, which read it without a lock.
	done bool

	// Shared Freshness callbacks reused across all functions in the package.
	privateParam     func(*ssa.Parameter) bool
	isFreshCall      func(*ssa.Call) bool
	isMaybeFreshCall func(*ssa.Call) bool

	// Memoized imported LockSummary facts for foreign functions (nil caches a miss).
	foreignSummary map[*types.Func]*facts.LockSummary
}

func hasLockEffect(s *facts.LockSummary) bool {
	if s == nil {
		return false
	}
	return len(s.Acquires) > 0 || len(s.Releases) > 0 || len(s.Uncertain) > 0 ||
		len(s.ReturnedAliases) > 0 || s.UnknownAcquired || s.UnknownReleased ||
		s.IsLockWrapper || s.Opaque
}

// foreignLockSummary returns the cached LockSummary fact for a foreign
// function, or nil if none exists. Callers must not modify the returned value.
func (a *pkgAnalysis) foreignLockSummary(obj *types.Func) *facts.LockSummary {
	if obj == nil || obj.Pkg() == nil || obj.Pkg() == a.pass.Pkg {
		return nil
	}
	orig := obj.Origin()
	if s, ok := a.foreignSummary[orig]; ok {
		return s
	}
	s, ok := facts.ImportLockSummary(a.pass, orig)
	if !ok {
		s = nil
	}
	if a.done {
		return s
	}
	if a.foreignSummary == nil {
		a.foreignSummary = make(map[*types.Func]*facts.LockSummary)
	}
	a.foreignSummary[orig] = s
	return s
}

// detectLocks performs a single linear pass over the package's SSA (without
// triggering VTA) to determine whether any lock operation, sync.Once.Do call,
// or lock-effecting foreign function is reachable in the package.
func (a *pkgAnalysis) detectLocks() bool {
	pkg := a.prog.SSA.Pkg
	seenTypes := make(map[types.Type]bool)
	foreignHasLock := func(obj *types.Func) bool {
		return hasLockEffect(a.foreignLockSummary(obj))
	}
	var ops []*ssa.Value
	scanFn := func(fn *ssa.Function) bool {
		if fn == nil {
			return false
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if mi, ok := instr.(*ssa.MakeInterface); ok {
					t := mi.X.Type()
					if _, isTP := types.Unalias(t).(*types.TypeParam); isTP {
						return true
					}
					if !seenTypes[t] {
						seenTypes[t] = true
						ms := fn.Prog.MethodSets.MethodSet(t)
						for i := range ms.Len() {
							if f, ok := ms.At(i).Obj().(*types.Func); ok && foreignHasLock(f) {
								return true
							}
						}
					}
				}
				if ci, ok := instr.(ssa.CallInstruction); ok {
					common := ci.Common()
					if _, isLock := classifyLockOp(common); isLock {
						return true
					}
					if sc := common.StaticCallee(); sc != nil {
						if onceKind(sc) != 0 {
							return true
						}
						if sc.Package() != pkg {
							if obj, ok := sc.Object().(*types.Func); ok && foreignHasLock(obj) {
								return true
							}
						}
					}
					for _, arg := range common.Args {
						if f, ok := arg.(*ssa.Function); ok {
							if onceKind(f) != 0 {
								return true
							}
							if f.Package() != pkg {
								if obj, ok := f.Object().(*types.Func); ok && foreignHasLock(obj) {
									return true
								}
							}
						}
					}
					continue
				}
				ops = instr.Operands(ops[:0])
				for _, op := range ops {
					if op == nil {
						continue
					}
					if f, ok := (*op).(*ssa.Function); ok {
						if onceKind(f) != 0 {
							return true
						}
						if f.Package() != pkg {
							if obj, ok := f.Object().(*types.Func); ok && foreignHasLock(obj) {
								return true
							}
						}
					}
				}
			}
		}
		return false
	}
	for _, fn := range a.prog.Funcs {
		if scanFn(fn) {
			return true
		}
	}
	if pkg != nil {
		if initFn := pkg.Func("init"); initFn != nil && scanFn(initFn) {
			return true
		}
	}
	return false
}

// info returns the phase 1 result for a function of this package. It
// returns nil for a function without a body and for a function whose
// analysis is in progress, which happens on a recursive call cycle.
//
// The recursion analyzes a callee before its caller, as an order by strongly
// connected components does. It needs no call graph: a search for the
// components has to resolve all dynamic calls first, and the calls that this
// recursion follows are often static.
func (a *pkgAnalysis) info(fn *ssa.Function) *FuncInfo {
	if fi, done := a.infos[fn]; done {
		return fi
	}
	a.infos[fn] = nil
	if len(fn.Blocks) == 0 {
		return nil
	}
	fi := newFuncAnalysis(a, fn).run()
	a.infos[fn] = fi
	return fi
}

// summary returns the lock summary of a callee: the phase 1 result for a
// function of this package, the imported fact for any other function. It
// returns nil if nothing is known; the caller then assumes that the
// callee has no lock effect.
func (a *pkgAnalysis) summary(fn *ssa.Function) *facts.LockSummary {
	if fn.Package() == a.prog.SSA.Pkg && len(fn.Blocks) > 0 {
		if fi := a.info(fn); fi != nil {
			return fi.Summary
		}
		return nil
	}
	if obj, ok := fn.Object().(*types.Func); ok {
		return a.foreignLockSummary(obj)
	}
	return nil
}

// soleCallee returns the one function that a call can reach, or nil.
func (a *pkgAnalysis) soleCallee(call ssa.CallInstruction) *ssa.Function {
	return a.prog.SoleCallee(call)
}

// funcAnalysis runs phase 1 for one function.
type funcAnalysis struct {
	pkg  *pkgAnalysis
	fn   *ssa.Function
	info *FuncInfo

	// unlockers holds the calls that acquire a lock and return a
	// function, as in "defer s.lockIt()()". Calling the returned
	// function most likely releases the lock.
	unlockers map[ssa.Value]bool

	// recording is true during the final pass over the converged states.
	// Only that pass creates touches and call sites.
	recording   bool
	mutatesRecv bool
	mutatesIf   uint64 // see facts.LockSummary
	touches     map[touchKey]*Touch
	loads       map[*ssa.UnOp]Held
	deferSites  map[ssa.Instruction]*CallSite
	// wrapper maps the index of a function-typed parameter to the locks
	// held at every direct call of that parameter. A nil set marks a
	// parameter that cannot be a wrapper callback.
	wrapper map[int]LockSet
	// exit is the join of the states at every return statement.
	exit *State
}

// touchKey identifies one source-level field selection. The SSA builder
// can emit several FieldAddr instructions for one selection: s.n++ gives
// one for the load and one for the store.
type touchKey struct {
	x     ssa.Value
	field int
	pos   token.Pos
}

func newFuncAnalysis(pkg *pkgAnalysis, fn *ssa.Function) *funcAnalysis {
	if pkg.mode == modeSummaryOnly && !pkg.hasLocks {
		results := fn.Signature.Results()
		if results.Len() == 0 {
			return &funcAnalysis{pkg: pkg, fn: fn, info: &FuncInfo{FuncAccesses: FuncAccesses{Fn: fn}, pkg: pkg}}
		}
		if _, isPtr := results.At(0).Type().Underlying().(*types.Pointer); !isPtr {
			return &funcAnalysis{pkg: pkg, fn: fn, info: &FuncInfo{FuncAccesses: FuncAccesses{Fn: fn}, pkg: pkg}}
		}
	}
	fa := &funcAnalysis{
		pkg:  pkg,
		fn:   fn,
		info: &FuncInfo{FuncAccesses: FuncAccesses{Fn: fn}, pkg: pkg},
	}
	if pkg.privateParam == nil {
		// Phase 2 decides which parameters are private; until then the
		// entries map is nil and no parameter is.
		pkg.privateParam = func(p *ssa.Parameter) bool {
			entry := pkg.entries[p.Parent()]
			return entry != nil && entry.PrivateParams[slices.Index(p.Parent().Params, p)]
		}
		freshCall := func(call *ssa.Call, orMaybe bool) bool {
			callee := pkg.soleCallee(call)
			if callee == nil {
				return false
			}
			if isPoolGet(callee) {
				// The caller owns an object from a sync.Pool until it
				// puts the object back.
				return true
			}
			sum := pkg.summary(callee)
			return sum != nil && (sum.ReturnsFresh || (orMaybe && sum.MaybeFresh))
		}
		pkg.isFreshCall = func(call *ssa.Call) bool { return freshCall(call, false) }
		pkg.isMaybeFreshCall = func(call *ssa.Call) bool { return freshCall(call, true) }
	}
	fa.info.fresh = &engine.Freshness{
		IsFreshCall:    pkg.isFreshCall,
		IsPrivateParam: pkg.privateParam,
	}
	if pkg.mode != modeSummaryOnly {
		fa.info.maybeFresh = &engine.Freshness{
			IsFreshCall:    pkg.isMaybeFreshCall,
			IsPrivateParam: pkg.privateParam,
		}
	}
	return fa
}

func (fa *funcAnalysis) run() *FuncInfo {
	if !fa.pkg.hasLocks {
		if fa.pkg.mode == modeSummaryOnly {
			return fa.runLockFreeSummaryOnly()
		}
		return fa.runLockFree()
	}
	in, converged := fa.fixpoint()
	fa.info.Opaque = !converged

	fa.recording = true
	for _, b := range fa.fn.Blocks {
		if in[b.Index] == nil {
			continue // unreachable
		}
		out := fa.transfer(b, in[b.Index])
		if fa.pkg.mode == modeFull && out.hasLocalHeld() {
			for _, succ := range b.Succs {
				if succ.Dominates(b) {
					fa.info.Repeats = append(fa.info.Repeats, &LoopRepeat{From: b, Header: succ, held: out.Snapshot()})
				}
			}
		}
		if ret, isReturn := b.Instrs[len(b.Instrs)-1].(*ssa.Return); isReturn {
			if fa.pkg.mode == modeFull && out.hasLocalHeld() {
				fa.info.Returns = append(fa.info.Returns, &LockReturn{
					Ret:  ret,
					Pos:  ret.Pos(),
					held: out.Snapshot(),
				})
			}
			if fa.exit == nil {
				fa.exit = out
			} else if fa.exit != out {
				fa.exit = Join(fa.exit, out)
			}
		}
	}
	fa.info.Summary = fa.buildSummary()
	return fa.info
}

// runLockFreeSummaryOnly computes only ReturnsFresh/MaybeFresh and
// MutatesRecv for a function in a lock-free dependency package when races is
// disabled, avoiding touch and call-site work.
func (fa *funcAnalysis) runLockFreeSummaryOnly() *FuncInfo {
	fresh, maybe := fa.returnsFresh()
	fa.info.Summary = &facts.LockSummary{
		ReturnsFresh:       fresh,
		MaybeFresh:         maybe,
		MutatesRecv:        fa.detectMutatesRecv(),
		MutatesIf:          fa.mutatesIf,
		MutatesChanOrWhole: fa.detectMutatesChanOrWhole(),
	}
	return fa.info
}

var emptyLockState = &State{}

func markReachable(blocks []*ssa.BasicBlock, reachable []bool) {
	var stackBuf [16]*ssa.BasicBlock
	stack := append(stackBuf[:0], blocks[0])
	reachable[0] = true
	for len(stack) > 0 {
		b := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, succ := range b.Succs {
			if !reachable[succ.Index] {
				reachable[succ.Index] = true
				stack = append(stack, succ)
			}
		}
	}
}

func hasReachableRunDefers(blocks []*ssa.BasicBlock, reachable []bool) bool {
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.RunDefers); ok {
				return true
			}
		}
	}
	return false
}

// runLockFree runs phase 1 for a function in a package with no lock operations
// and no lock-effecting foreign calls. It skips CFG lock dataflow and State
// cloning while still recording all field touches, call sites (including
// generics, method values, and interface calls), and ReturnsFresh/MaybeFresh
// summaries identically to the full path.
//
// In modeAccesses, call site collection is deferred to collectLockFreeCallSites
// so packages with no recorded touches skip both VTA call-graph construction
// and phase-2 entry resolution.
func (fa *funcAnalysis) runLockFree() *FuncInfo {
	blocks := fa.fn.Blocks
	var reachBuf [32]bool
	var reachable []bool
	if len(blocks) <= len(reachBuf) {
		reachable = reachBuf[:len(blocks)]
	} else {
		reachable = make([]bool, len(blocks))
	}
	markReachable(blocks, reachable)
	recordCalls := fa.pkg.mode != modeAccesses
	checkMut := canMutateRecv(fa.fn)
	hasRunDefers := false
	if recordCalls || checkMut {
		hasRunDefers = hasReachableRunDefers(blocks, reachable)
	}
	fa.recording = true
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			fa.observe(emptyLockState, instr)
			if d, ok := instr.(*ssa.Defer); ok && checkMut && hasRunDefers && fa.seeksMutation() && fa.callMutatesRecv(&d.Call) {
				fa.noteMutation(d)
			}
			if recordCalls {
				if ci, ok := instr.(ssa.CallInstruction); ok {
					if _, isDefer := ci.(*ssa.Defer); isDefer && !hasRunDefers {
						continue
					}
					fa.addCallSite(ci, Held{})
				}
			}
		}
	}
	fresh, maybe := fa.returnsFresh()
	mutatesRecv := fa.mutatesRecv
	if mutatesRecv && fnUsesChanSync(fa.fn) {
		mutatesRecv = false
	}
	fa.info.Summary = &facts.LockSummary{
		ReturnsFresh:       fresh,
		MaybeFresh:         maybe,
		MutatesRecv:        mutatesRecv,
		MutatesIf:          fa.mutatesIf,
		MutatesChanOrWhole: fa.detectMutatesChanOrWhole(),
	}
	return fa.info
}

// collectLockFreeCallSites populates FuncInfo.Calls for a lock-free package in
// modeAccesses when at least one function recorded a field touch and phase 2
// must resolve entry contexts for Private/Init propagation.
func (a *pkgAnalysis) collectLockFreeCallSites(infos []*FuncInfo) {
	var reachBuf [32]bool
	for _, fi := range infos {
		blocks := fi.Fn.Blocks
		if len(blocks) == 0 {
			continue
		}
		var reachable []bool
		if len(blocks) <= len(reachBuf) {
			reachable = reachBuf[:len(blocks)]
			clear(reachable)
		} else {
			reachable = make([]bool, len(blocks))
		}
		markReachable(blocks, reachable)
		hasRunDefers := hasReachableRunDefers(blocks, reachable)
		fa := funcAnalysis{pkg: a, fn: fi.Fn, info: fi}
		for _, b := range blocks {
			if !reachable[b.Index] {
				continue
			}
			for _, instr := range b.Instrs {
				if ci, ok := instr.(ssa.CallInstruction); ok {
					if _, isDefer := ci.(*ssa.Defer); isDefer && !hasRunDefers {
						continue
					}
					fa.addCallSite(ci, Held{})
				}
			}
		}
	}
}

// maxBlockVisits bounds the visits of one block, on average, in fixpoint.
const maxBlockVisits = 8

// fixpoint computes the state at the start of every reachable block. It
// returns false if the worklist does not converge within the budget of
// maxBlockVisits visits per block.
//
// The worklist always gives the first block in reverse postorder. A block
// thus waits for the changes of all its predecessors, except for those of a
// back edge. Without loops, one visit per block is enough.
func (fa *funcAnalysis) fixpoint() (in []*State, converged bool) {
	blocks := fa.fn.Blocks
	in = make([]*State, len(blocks))
	in[0] = newState()
	if len(blocks[0].Succs) == 0 {
		return in, true
	}
	order, position := reversePostorder(blocks)
	queued := make([]bool, len(order)) // by position
	queued[0] = true
	waiting := 1 // the number of queued blocks

	// No block before position next is queued.
	for next, budget := 0, len(blocks)*maxBlockVisits; waiting > 0; budget-- {
		if budget == 0 {
			return in, false
		}
		for !queued[next] {
			next++
		}
		queued[next] = false
		waiting--

		b := order[next]
		out := fa.transfer(b, in[b.Index])
		for i, succ := range b.Succs {
			state := fa.edge(b, i, out)
			if cur := in[succ.Index]; cur != nil {
				if state == cur {
					continue
				}
				state = Join(cur, state)
				if state.Equal(cur) {
					continue
				}
			}
			in[succ.Index] = state
			if at := position[succ.Index]; !queued[at] {
				queued[at] = true
				waiting++
				next = min(next, at)
			}
		}
	}
	return in, true
}

// reversePostorder returns the blocks that the first block leads to in reverse
// postorder, and the position in that order for the index of each such block.
func reversePostorder(blocks []*ssa.BasicBlock) (order []*ssa.BasicBlock, position []int) {
	order = make([]*ssa.BasicBlock, 0, len(blocks))
	position = make([]int, len(blocks))
	seen := make([]bool, len(blocks))
	var visit func(b *ssa.BasicBlock)
	visit = func(b *ssa.BasicBlock) {
		seen[b.Index] = true
		for _, succ := range b.Succs {
			if !seen[succ.Index] {
				visit(succ)
			}
		}
		order = append(order, b)
	}
	visit(blocks[0])
	slices.Reverse(order)
	for i, b := range order {
		position[b.Index] = i
	}
	return order, position
}

// transfer returns the state at the end of block b. It does not modify
// the input state, cloning lazily on the first state-mutating instruction.
func (fa *funcAnalysis) transfer(b *ssa.BasicBlock, in *State) *State {
	st := in
	cloned := false
	for _, instr := range b.Instrs {
		if fa.recording {
			if fa.pkg.mode != modeSummaryOnly {
				fa.observe(st, instr)
			} else {
				if fa.pkg.hasLocks {
					fa.recordAliasPoint(st, instr)
				}
				if fa.seeksMutation() && !st.mayHoldLocal() && fa.instrMutatesRecv(instr) {
					fa.noteMutation(instr)
				}
			}
		}
		fa.step(&st, &cloned, instr)
	}
	return st
}

// edge returns the state on the edge from b to its successor number i.
// A TryLock that is tested by a branch takes effect here: the lock is
// held on the true edge.
func (fa *funcAnalysis) edge(b *ssa.BasicBlock, i int, out *State) *State {
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok || i != 0 {
		return out
	}
	call, ok := branch.Cond.(*ssa.Call)
	if !ok {
		return out
	}
	op, ok := classifyLockOp(&call.Call)
	if !ok || !op.try {
		return out
	}
	st := out.Clone()
	st.Apply(fa.lockEffect(op), false)
	return st
}

// step applies one instruction to the state, cloning *stp before the first
// mutation in the block.
func (fa *funcAnalysis) step(stp **State, cloned *bool, instr ssa.Instruction) {
	own := func() *State {
		if !*cloned {
			*stp = (*stp).Clone()
			*cloned = true
		}
		return *stp
	}
	switch x := instr.(type) {
	case *ssa.Call:
		if op, ok := classifyLockOp(&x.Call); ok {
			// A TryLock that only feeds branches has no effect here;
			// see edge. Any other TryLock may or may not have locked.
			if !op.try {
				if fa.recording && fa.pkg.mode == modeFull {
					if key, ok := engine.ResolveLockKey(op.recv, fa.fn); !ok {
						// The lock has no name.
					} else if op.acquire {
						if !x.Call.IsInvoke() {
							fa.info.Acquires = append(fa.info.Acquires, &LockAcquire{
								Fn:    fa.fn,
								Instr: x,
								Recv:  op.recv,
								Pos:   x.Pos(),
								Key:   key,
								Mode:  op.mode,
								held:  (*stp).Snapshot(),
							})
						}
					} else {
						releases := &fa.info.Releases
						if x.Call.IsInvoke() {
							releases = &fa.info.InterfaceReleases
						}
						*releases = append(*releases, &LockRelease{
							Fn:    fa.fn,
							Instr: x,
							At:    x,
							Recv:  op.recv,
							Pos:   x.Pos(),
							Key:   key,
							Mode:  op.mode,
							held:  (*stp).Snapshot(),
						})
					}
				}
				own().Apply(fa.lockEffect(op), false)
			} else if !onlyBranchedOn(x) {
				own().Apply(fa.lockEffect(op), true)
			}
			return
		}
		if fa.recording {
			if fa.pkg.mode != modeSummaryOnly {
				fa.addCallSite(x, (*stp).Snapshot())
			}
			fa.noteWrapperCall(x, *stp)
		}
		e := fa.calleeEffect(x)
		if e.acquires() && returnsFunc(x) {
			if fa.unlockers == nil {
				fa.unlockers = make(map[ssa.Value]bool)
			}
			fa.unlockers[x] = true
		}
		if len(e.Locks) > 0 || e.UnknownAcquired || e.UnknownReleased {
			own().Apply(e, false)
		}

	case *ssa.Go:
		if _, ok := classifyLockOp(&x.Call); ok || !fa.recording {
			return
		}
		if fa.pkg.mode != modeSummaryOnly {
			fa.addCallSite(x, (*stp).Snapshot())
		} else if callee := x.Call.StaticCallee(); callee != nil {
			// The summaries of recursive functions depend on the order of the
			// analysis. The other modes use this summary in observeCall.
			fa.pkg.summary(callee)
		}

	case *ssa.Defer:
		if op, ok := classifyLockOp(&x.Call); ok {
			if !op.try {
				own().PushDefer(x, fa.lockEffect(op))
			}
			return
		}
		own().PushDefer(x, fa.calleeEffect(x))

	case *ssa.RunDefers:
		if len((*stp).DeferStack) > 0 {
			own().RunDefers(func(site *ssa.Defer, at *State, maybe bool) {
				op, isLockOp := classifyLockOp(&site.Call)
				if fa.recording && !isLockOp && fa.seeksMutation() && !at.mayHoldLocal() && fa.callMutatesRecv(&site.Call) {
					fa.noteMutation(site)
				}
				if fa.recording && fa.pkg.mode != modeSummaryOnly && !isLockOp {
					fa.addCallSite(site, at.Snapshot())
					return
				}
				if fa.recording && fa.pkg.mode == modeFull && isLockOp && !op.try && !op.acquire && !site.Call.IsInvoke() {
					if key, ok := engine.ResolveLockKey(op.recv, fa.fn); ok {
						fa.info.Releases = append(fa.info.Releases, &LockRelease{
							Fn:         fa.fn,
							Instr:      site,
							At:         x,
							Recv:       op.recv,
							Pos:        site.Pos(),
							Key:        key,
							Mode:       op.mode,
							IsDefer:    true,
							MaybeDefer: maybe,
							held:       at.Snapshot(),
						})
					}
				}
			})
		}
	}
}

// onlyBranchedOn reports whether every use of the call result is the
// condition of a branch.
func onlyBranchedOn(call *ssa.Call) bool {
	refs := call.Referrers()
	if refs == nil || len(*refs) == 0 {
		return false
	}
	for _, ref := range *refs {
		if _, ok := ref.(*ssa.If); !ok {
			return false
		}
	}
	return true
}

// returnsFunc reports whether the call returns a function value.
func returnsFunc(call *ssa.Call) bool {
	_, ok := call.Type().Underlying().(*types.Signature)
	return ok
}

// lockOp is a call to a locking method: one of sync.Mutex or
// sync.RWMutex, or one of any interface with the shape of sync.Locker.
type lockOp struct {
	recv    ssa.Value // address of the lock, or the interface that holds it
	acquire bool
	mode    facts.LockMode
	try     bool
}

// IsLockOp reports whether a call locks or unlocks a mutex or a similar
// type.
func IsLockOp(call *ssa.CallCommon) bool {
	_, ok := classifyLockOp(call)
	return ok
}

func classifyLockOp(call *ssa.CallCommon) (lockOp, bool) {
	var method *types.Func
	var recv ssa.Value
	if call.IsInvoke() {
		// A method of an interface with the right name and shape, such
		// as sync.Locker or a local "locker" interface.
		method, recv = call.Method, call.Value
	} else if callee := call.StaticCallee(); callee != nil && len(call.Args) > 0 {
		method, _ = callee.Object().(*types.Func)
		recv = call.Args[0]
		if method == nil || !isSyncMutexMethod(method) {
			return lockOp{}, false
		}
	}
	if method == nil {
		return lockOp{}, false
	}
	sig := method.Signature()
	if sig.Params().Len() != 0 {
		return lockOp{}, false
	}
	returnsBool := sig.Results().Len() == 1 && types.Identical(sig.Results().At(0).Type(), types.Typ[types.Bool])

	op := lockOp{recv: recv}
	switch method.Name() {
	case "Lock":
		op.acquire, op.mode = true, facts.LockExclusive
	case "TryLock":
		op.acquire, op.mode, op.try = true, facts.LockExclusive, true
	case "RLock":
		op.acquire, op.mode = true, facts.LockShared
	case "TryRLock":
		op.acquire, op.mode, op.try = true, facts.LockShared, true
	case "Unlock":
		op.mode = facts.LockExclusive
	case "RUnlock":
		op.mode = facts.LockShared
	default:
		return lockOp{}, false
	}
	if op.try != returnsBool || (!op.try && sig.Results().Len() != 0) {
		return lockOp{}, false
	}
	return op, true
}

// isSyncMutexMethod reports whether m is a method of sync.Mutex or
// sync.RWMutex.
func isSyncMutexMethod(m *types.Func) bool {
	recv := m.Signature().Recv()
	if recv == nil || m.Pkg() == nil || m.Pkg().Path() != "sync" {
		return false
	}
	name := recvTypeName(recv.Type())
	return name == "Mutex" || name == "RWMutex"
}

// recvTypeName returns the name of the named type behind a receiver type.
func recvTypeName(t types.Type) string {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if named, ok := types.Unalias(t).(*types.Named); ok {
		return named.Obj().Name()
	}
	return ""
}

// lockEffect returns the effect of a lock operation. A lock that has no
// canonical key becomes an unnamed lock.
func (fa *funcAnalysis) lockEffect(op lockOp) Effect {
	key, ok := engine.ResolveLockKey(op.recv, fa.fn)
	switch {
	case !ok && op.acquire:
		fa.pkg.noteDynamicLock(op.recv)
		return Effect{UnknownAcquired: true}
	case !ok:
		return Effect{UnknownReleased: true}
	case op.acquire:
		return acquireEffect(key, op.mode)
	}
	return releaseEffect(key)
}

// calleeEffect returns the net lock effect of a call, in the frame of the
// caller. An unknown callee has no effect, with one exception: a call of
// a function value that a lock-acquiring call returned releases an
// unnamed lock. For several possible callees the result is the join of
// their effects.
func (fa *funcAnalysis) calleeEffect(instr ssa.CallInstruction) Effect {
	if instr.Common().StaticCallee() != nil {
		callee := fa.pkg.prog.SoleCallee(instr)
		if callee == nil {
			return Effect{}
		}
		return effectInCaller(fa.pkg.summary(callee), instr.Common(), callee, fa.fn)
	}
	callees := fa.pkg.prog.Callees(instr)
	if len(callees) == 0 {
		if fa.unlockers[instr.Common().Value] {
			return Effect{UnknownReleased: true}
		}
		return Effect{}
	}
	var total Effect
	for i, callee := range callees {
		e := effectInCaller(fa.pkg.summary(callee), instr.Common(), callee, fa.fn)
		if i == 0 {
			total = e
		} else {
			total = joinEffects(total, e)
		}
	}
	return total
}

// joinEffects combines the effects of two alternative callees.
func joinEffects(a, b Effect) Effect {
	out := Effect{
		UnknownAcquired: a.UnknownAcquired || b.UnknownAcquired,
		UnknownReleased: a.UnknownReleased || b.UnknownReleased,
	}
	identity := status{bits: facts.EffectIdentity}
	lookup := func(e Effect, k engine.LockKey) status {
		for _, le := range e.Locks {
			if le.Lock == k {
				return status{bits: le.Bits, mode: le.Mode}
			}
		}
		return identity
	}
	add := func(k engine.LockKey) {
		for _, le := range out.Locks {
			if le.Lock == k {
				return
			}
		}
		if st := lookup(a, k).join(lookup(b, k)); st != identity {
			out.Locks = append(out.Locks, facts.LockEffect{Lock: k, Mode: st.mode, Bits: st.bits})
		}
	}
	for _, le := range a.Locks {
		add(le.Lock)
	}
	for _, le := range b.Locks {
		add(le.Lock)
	}
	return out
}

func (fa *funcAnalysis) addCallSite(instr ssa.CallInstruction, held Held) {
	if _, isBuiltin := instr.Common().Value.(*ssa.Builtin); isBuiltin {
		return
	}
	_, isDefer := instr.(*ssa.Defer)
	if isDefer {
		if site, ok := fa.deferSites[instr]; ok {
			// A defer statement can run at several return points.
			site.Held = site.Held.join(held)
			return
		}
	}
	site := &CallSite{
		Caller: fa.fn,
		Instr:  instr,
		Held:   held,
	}
	site.Callees = fa.pkg.prog.CalleesInto(instr, &site.staticCallee)
	_, site.Async = instr.(*ssa.Go)
	if isDefer {
		if fa.deferSites == nil {
			fa.deferSites = make(map[ssa.Instruction]*CallSite)
		}
		fa.deferSites[instr] = site
	}
	fa.info.Calls = append(fa.info.Calls, site)
}

// noteWrapperCall records the locks held when the function calls one of
// its own function-typed parameters. The parameter is a wrapper callback
// only if the function does nothing else with it, and only if the locks
// that were held on entry are still held at the call.
func (fa *funcAnalysis) noteWrapperCall(call *ssa.Call, st *State) {
	param, ok := call.Call.Value.(*ssa.Parameter)
	if !ok || fa.fn.Parent() != nil {
		return
	}
	for i, p := range fa.fn.Params {
		if p != param {
			continue
		}
		if fa.wrapper == nil {
			fa.wrapper = make(map[int]LockSet)
		}
		prev, seen := fa.wrapper[i]
		switch {
		case !onlyCalled(param) || !st.Snapshot().keepsEntryLocks():
			fa.wrapper[i] = nil
		case !seen:
			fa.wrapper[i] = st.MustHeld()
		case prev != nil:
			fa.wrapper[i] = prev.Meet(st.MustHeld())
		}
	}
}

// onlyCalled reports whether every use of the function-typed parameter is
// a direct, synchronous call of it.
func onlyCalled(param *ssa.Parameter) bool {
	refs := param.Referrers()
	if refs == nil {
		return false
	}
	for _, ref := range *refs {
		call, ok := ref.(*ssa.Call)
		if !ok || call.Call.Value != param {
			return false
		}
	}
	return true
}

// observe records the field accesses that instr makes. st is the state
// before instr.
func (fa *funcAnalysis) observe(st *State, instr ssa.Instruction) {
	if fa.pkg.mode == modeFull {
		fa.recordPoint(st, instr)
	} else if fa.pkg.hasLocks {
		fa.recordAliasPoint(st, instr)
	}
	if fa.seeksMutation() && !st.mayHoldLocal() && fa.instrMutatesRecv(instr) {
		fa.noteMutation(instr)
	}
	switch x := instr.(type) {
	case *ssa.Store:
		if f := fieldOfAddr(x.Addr); f != nil {
			fa.touch(f, facts.AccessWrite, false, x, st, nil)
		} else if f, load := fieldOfElem(x.Addr); f != nil {
			fa.touch(f, facts.AccessWrite, false, x, st, load)
		}
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return
		}
		if f := fieldOfAddr(x.X); f != nil {
			if fa.pkg.hasLocks {
				if fa.loads == nil {
					fa.loads = make(map[*ssa.UnOp]Held)
				}
				fa.loads[x] = st.Snapshot()
			}
			// The code can load an array only for its length, as in "for i := range s.a".
			_, isArray := x.Type().Underlying().(*types.Array)
			if forLength := isArray && len(*x.Referrers()) == 0; !forLength && !feedsOnlyWrites(x) {
				fa.touch(f, facts.AccessRead, false, x, st, nil)
			}
		}
	case *ssa.MapUpdate:
		if f, load := loadedField(x.Map); f != nil {
			fa.touch(f, facts.AccessWrite, false, x, st, load)
		}
	case ssa.CallInstruction:
		fa.observeCall(st, x)
	}
}

// observeCall records the accesses that a call makes through its
// arguments: a builtin that mutates a map or slice field, and a field
// address that is passed to the callee.
func (fa *funcAnalysis) observeCall(st *State, instr ssa.CallInstruction) {
	call := instr.Common()
	if _, isLockOp := classifyLockOp(call); isLockOp {
		return
	}
	if isMutatingBuiltin(call) && len(call.Args) > 0 {
		if f, load := loadedField(call.Args[0]); f != nil {
			fa.touch(f, facts.AccessWrite, false, instr, st, load)
		}
	}
	if mutArg, ok := fa.mutatingCallArg(call); ok {
		for {
			if ct, isCT := mutArg.(*ssa.ChangeType); isCT {
				mutArg = ct.X
				continue
			}
			break
		}
		if f := fieldOfAddr(mutArg); f != nil {
			fa.touch(f, facts.AccessWrite, false, instr, st, nil)
		} else if f, load := loadedField(mutArg); f != nil {
			if fv := fieldVar(f); fv != nil {
				_, isPtrField := fv.Type().Underlying().(*types.Pointer)
				fa.touchPointee(f, facts.AccessWrite, false, isPtrField, instr, st, load)
			}
		}
	}
	atomic, kind := false, facts.AccessRead
	if callee := call.StaticCallee(); callee != nil {
		if obj := callee.Object(); obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "sync/atomic" {
			atomic = true
			if !strings.HasPrefix(obj.Name(), "Load") {
				kind = facts.AccessWrite
			}
		}
	}
	// The callee can do anything with a field address. Without a
	// summary of its writes, the access counts as a read: that is
	// enough to require the guard and claims nothing that is not known.
	for _, arg := range call.Args {
		if f := fieldOfAddr(arg); f != nil {
			fa.touch(f, kind, atomic, instr, st, nil)
		}
	}
}

func isMutatingBuiltin(call *ssa.CallCommon) bool {
	b, ok := call.Value.(*ssa.Builtin)
	if !ok {
		return false
	}
	switch b.Name() {
	case "delete", "clear", "copy":
		return true
	}
	return false
}

// mutatingStdlibArg returns the argument (receiver, map, or slice) that a
// known standard library function mutates in place.
func mutatingStdlibArg(call *ssa.CallCommon) (ssa.Value, bool) {
	if len(call.Args) == 0 {
		return nil, false
	}
	if call.IsInvoke() {
		if named, ok := types.Unalias(call.Value.Type()).(*types.Named); ok &&
			named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "encoding/binary" && named.Obj().Name() == "ByteOrder" {
			switch call.Method.Name() {
			case "PutUint16", "PutUint32", "PutUint64":
				return call.Args[0], true
			}
		}
		return nil, false
	}
	callee := call.StaticCallee()
	if callee == nil || callee.Object() == nil || callee.Object().Pkg() == nil {
		return nil, false
	}
	if strings.HasPrefix(callee.Synthetic, "bound method") {
		return nil, false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok {
		return nil, false
	}
	pkg := obj.Pkg().Path()
	name := obj.Name()
	recv := ""
	if obj.Signature().Recv() != nil {
		recv = recvTypeName(obj.Signature().Recv().Type())
	}
	switch pkg {
	case "maps":
		switch name {
		case "Copy", "DeleteFunc", "Insert":
			return call.Args[0], true
		}
	case "slices":
		switch name {
		case "Sort", "SortFunc", "SortStableFunc", "Reverse",
			"Delete", "DeleteFunc", "Compact", "CompactFunc":
			return call.Args[0], true
		}
	case "sort":
		switch name {
		case "Ints", "Float64s", "Strings":
			return call.Args[0], true
		case "Slice", "SliceStable":
			v := call.Args[0]
			if mi, ok := v.(*ssa.MakeInterface); ok {
				v = mi.X
			}
			return v, true
		}
	case "bytes":
		switch recv {
		case "Buffer":
			switch name {
			case "Write", "WriteByte", "WriteRune", "WriteString",
				"Read", "ReadByte", "ReadBytes", "ReadFrom", "ReadRune", "ReadString",
				"Reset", "Truncate", "Grow", "Next", "UnreadByte", "UnreadRune", "WriteTo":
				return call.Args[0], true
			}
		case "Reader":
			switch name {
			case "Read", "ReadByte", "ReadRune", "Reset", "Seek", "UnreadByte", "UnreadRune", "WriteTo":
				return call.Args[0], true
			}
		}
	case "strings":
		switch recv {
		case "Builder":
			switch name {
			case "Write", "WriteByte", "WriteRune", "WriteString", "Reset", "Grow":
				return call.Args[0], true
			}
		case "Reader":
			switch name {
			case "Read", "ReadByte", "ReadRune", "Reset", "Seek", "UnreadByte", "UnreadRune", "WriteTo":
				return call.Args[0], true
			}
		}
	case "bufio":
		switch recv {
		case "Reader":
			switch name {
			case "Read", "ReadByte", "ReadBytes", "ReadLine", "ReadRune", "ReadSlice", "ReadString",
				"Discard", "Peek", "Reset", "UnreadByte", "UnreadRune", "WriteTo":
				return call.Args[0], true
			}
		case "Writer":
			switch name {
			case "Write", "WriteByte", "WriteRune", "WriteString", "Flush", "Reset", "ReadFrom":
				return call.Args[0], true
			}
		case "Scanner":
			switch name {
			case "Scan", "Buffer", "Split":
				return call.Args[0], true
			}
		}
	case "math/rand":
		if recv == "Rand" {
			switch name {
			case "Read", "Seed":
				return call.Args[0], true
			}
		}
	case "math/big":
		switch recv {
		case "Int", "Float", "Rat":
			switch name {
			case "Set", "SetInt64", "SetUint64", "SetString", "SetBytes", "SetBits", "SetFloat64", "SetFrac", "SetFrac64", "SetInt", "SetRat", "SetMode", "SetPrec",
				"Add", "Sub", "Mul", "Div", "Quo", "Rem", "Mod", "QuoRem", "DivMod", "Exp", "Abs", "Neg", "Not",
				"And", "AndNot", "Or", "Xor", "Lsh", "Rsh", "Sqrt", "GCD", "Inv", "ModInverse", "ModSqrt", "Binomial", "MulRange", "Rand", "SetBit",
				"UnmarshalText", "UnmarshalJSON", "GobDecode", "Scan":
				return call.Args[0], true
			}
		}
	case "container/list":
		if recv == "List" {
			switch name {
			case "Init", "MoveAfter", "MoveBefore", "MoveToBack", "MoveToFront",
				"PushBack", "PushBackList", "PushFront", "PushFrontList",
				"Remove", "InsertAfter", "InsertBefore":
				return call.Args[0], true
			}
		}
	case "container/heap":
		switch name {
		case "Init", "Push", "Pop", "Fix", "Remove":
			if mi, ok := call.Args[0].(*ssa.MakeInterface); ok {
				t := mi.X.Type().Underlying()
				if ptr, isPtr := t.(*types.Pointer); isPtr {
					t = ptr.Elem().Underlying()
				}
				if _, isSl := t.(*types.Slice); isSl {
					return mi.X, true
				}
			}
		}
	case "container/ring":
		if recv == "Ring" {
			switch name {
			case "Link", "Unlink":
				return call.Args[0], true
			}
		}
	case "net/http":
		if recv == "Header" {
			switch name {
			case "Set", "Add", "Del":
				return call.Args[0], true
			}
		}
	case "net/url":
		if recv == "Values" {
			switch name {
			case "Set", "Add", "Del":
				return call.Args[0], true
			}
		}
	case "encoding/binary":
		if obj.Signature().Recv() != nil {
			if len(call.Args) >= 2 {
				switch name {
				case "PutUint16", "PutUint32", "PutUint64":
					return call.Args[1], true
				}
			}
		} else {
			switch name {
			case "PutVarint", "PutUvarint":
				return call.Args[0], true
			}
		}
	case "encoding/hex":
		switch name {
		case "Encode", "Decode":
			return call.Args[0], true
		}
	case "encoding/base64", "encoding/base32":
		if recv == "Encoding" && len(call.Args) >= 2 {
			switch name {
			case "Encode", "Decode":
				return call.Args[1], true
			}
		}
	case "encoding/json":
		switch recv {
		case "Encoder":
			switch name {
			case "SetEscapeHTML", "SetIndent":
				return call.Args[0], true
			}
		case "Decoder":
			switch name {
			case "Decode", "DisallowUnknownFields", "UseNumber", "More", "Token":
				return call.Args[0], true
			}
		}
	case "encoding/csv":
		switch recv {
		case "Reader":
			switch name {
			case "Read", "ReadAll":
				return call.Args[0], true
			}
		case "Writer":
			switch name {
			case "Write", "WriteAll", "Flush":
				return call.Args[0], true
			}
		}
	case "encoding/xml":
		switch recv {
		case "Decoder":
			switch name {
			case "Decode", "DecodeElement", "Token", "RawToken", "Skip":
				return call.Args[0], true
			}
		case "Encoder":
			switch name {
			case "Encode", "EncodeElement", "EncodeToken", "Flush", "Close", "Indent":
				return call.Args[0], true
			}
		}
	case "text/tabwriter":
		if recv == "Writer" {
			switch name {
			case "Init", "Write", "Flush":
				return call.Args[0], true
			}
		}
	case "text/scanner":
		if recv == "Scanner" {
			switch name {
			case "Init", "Scan", "Next":
				return call.Args[0], true
			}
		}
	case "mime/multipart":
		switch recv {
		case "Reader":
			switch name {
			case "NextPart", "NextRawPart", "ReadForm":
				return call.Args[0], true
			}
		case "Writer":
			switch name {
			case "CreatePart", "CreateFormFile", "CreateFormField", "WriteField", "SetBoundary", "Close":
				return call.Args[0], true
			}
		}
	case "archive/tar":
		switch recv {
		case "Reader":
			switch name {
			case "Next", "Read":
				return call.Args[0], true
			}
		case "Writer":
			switch name {
			case "WriteHeader", "Write", "Flush", "Close", "AddFS":
				return call.Args[0], true
			}
		}
	case "archive/zip":
		if recv == "Writer" {
			switch name {
			case "Create", "CreateHeader", "CreateRaw", "Copy", "SetOffset", "SetComment", "Flush", "Close", "AddFS", "RegisterCompressor":
				return call.Args[0], true
			}
		}
	case "compress/gzip":
		switch recv {
		case "Writer":
			switch name {
			case "Write", "Flush", "Close", "Reset":
				return call.Args[0], true
			}
		case "Reader":
			switch name {
			case "Read", "Reset":
				return call.Args[0], true
			}
		}
	case "compress/zlib", "compress/flate":
		if recv == "Writer" {
			switch name {
			case "Write", "Flush", "Close", "Reset":
				return call.Args[0], true
			}
		}
	case "hash/maphash":
		if recv == "Hash" {
			switch name {
			case "Write", "WriteByte", "WriteString", "Reset", "SetSeed":
				return call.Args[0], true
			}
		}
	case "crypto/sha3":
		switch recv {
		case "SHA3":
			switch name {
			case "Write", "Reset", "UnmarshalBinary":
				return call.Args[0], true
			}
		case "SHAKE":
			switch name {
			case "Write", "Read", "Reset", "UnmarshalBinary":
				return call.Args[0], true
			}
		}
	}
	return nil, false
}

// canMutateRecv reports whether fn is a method whose receiver can carry
// mutable state visible to the caller (pointer, map, slice, or struct with
// reference fields).
func canMutateRecv(fn *ssa.Function) bool {
	if fn == nil || fn.Parent() != nil || fn.Signature.Recv() == nil || len(fn.Params) == 0 {
		return false
	}
	switch fn.Params[0].Type().Underlying().(type) {
	case *types.Pointer, *types.Map, *types.Slice, *types.Struct:
		return true
	}
	return false
}

// fnUsesChanSync reports whether fn contains any channel send, receive, or
// select in reachable blocks. Methods that synchronize via channels (such as
// capacity-1 semaphores) are conservatively excluded from MutatesRecv.
func fnUsesChanSync(fn *ssa.Function) bool {
	if fn == nil || len(fn.Blocks) == 0 {
		return false
	}
	blocks := fn.Blocks
	var reachBuf [32]bool
	var reachable []bool
	if len(blocks) <= len(reachBuf) {
		reachable = reachBuf[:len(blocks)]
	} else {
		reachable = make([]bool, len(blocks))
	}
	markReachable(blocks, reachable)
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Send, *ssa.Select:
				return true
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					return true
				}
			}
		}
	}
	return false
}

// detectMutatesRecv scans reachable blocks of a lock-free function to
// determine whether it mutates state reachable from its receiver.
func (fa *funcAnalysis) detectMutatesRecv() bool {
	if !canMutateRecv(fa.fn) || len(fa.fn.Blocks) == 0 || fnUsesChanSync(fa.fn) {
		return false
	}
	blocks := fa.fn.Blocks
	var reachBuf [32]bool
	var reachable []bool
	if len(blocks) <= len(reachBuf) {
		reachable = reachBuf[:len(blocks)]
	} else {
		reachable = make([]bool, len(blocks))
	}
	markReachable(blocks, reachable)
	hasRunDefers := hasReachableRunDefers(blocks, reachable)
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			d, isDefer := instr.(*ssa.Defer)
			if fa.instrMutatesRecv(instr) || hasRunDefers && isDefer && fa.callMutatesRecv(&d.Call) {
				fa.noteMutation(instr)
			}
			if !fa.seeksMutation() {
				return true
			}
		}
	}
	return fa.mutatesRecv
}

// seeksMutation reports whether another write to the state of the receiver can change
// the summary.
func (fa *funcAnalysis) seeksMutation() bool {
	return canMutateRecv(fa.fn) && (!fa.mutatesRecv || fa.mutatesIf != 0)
}

// noteMutation records that instr writes to the state of the receiver.
func (fa *funcAnalysis) noteMutation(instr ssa.Instruction) {
	needs := fa.trueParams(instr)
	if fa.mutatesRecv {
		needs &= fa.mutatesIf
	}
	fa.mutatesRecv, fa.mutatesIf = true, needs
}

// trueParams returns the boolean parameters of fa.fn that are true if instr writes, as
// the bits of LockSummary.MutatesIf.
func (fa *funcAnalysis) trueParams(instr ssa.Instruction) uint64 {
	var params uint64
	add := func(v ssa.Value) {
		if i := slices.IndexFunc(fa.fn.Params, func(p *ssa.Parameter) bool { return p == v }); i >= 0 && i < 64 {
			params |= 1 << i
		}
	}
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		if holds {
			add(branch.Cond)
		}
	})
	if call, ok := instr.(ssa.CallInstruction); ok {
		if callee := call.Common().StaticCallee(); callee != nil {
			if sum := fa.pkg.summary(callee); sum != nil {
				for i, arg := range call.Common().Args {
					if i < 64 && sum.MutatesIf&(1<<i) != 0 {
						add(arg)
					}
				}
			}
		}
	}
	return params
}

// passesFalse reports whether a call gives the constant false for one of the parameters
// that a write of the callee needs, as in names.encode(name, false).
func passesFalse(call *ssa.CallCommon, needs uint64) bool {
	for i, arg := range call.Args {
		if c, ok := arg.(*ssa.Const); ok && i < 64 && needs&(1<<i) != 0 && c.Value != nil && !constant.BoolVal(c.Value) {
			return true
		}
	}
	return false
}

// detectMutatesChanOrWhole reports whether fa.fn is a method that overwrites
// the entire receiver (*r = ...) or stores to a channel-typed field reachable
// from its receiver.
func (fa *funcAnalysis) detectMutatesChanOrWhole() bool {
	if !canMutateRecv(fa.fn) || len(fa.fn.Blocks) == 0 {
		return false
	}
	recv := fa.fn.Params[0]
	blocks := fa.fn.Blocks
	var reachBuf [32]bool
	var reachable []bool
	if len(blocks) <= len(reachBuf) {
		reachable = reachBuf[:len(blocks)]
	} else {
		reachable = make([]bool, len(blocks))
	}
	markReachable(blocks, reachable)
	hasRunDefers := hasReachableRunDefers(blocks, reachable)
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if storeMutatesChanOrWhole(x, recv) {
					return true
				}
			case *ssa.Call:
				if fa.callMutatesChanOrWhole(&x.Call, recv) {
					return true
				}
			case *ssa.Defer:
				if hasRunDefers && fa.callMutatesChanOrWhole(&x.Call, recv) {
					return true
				}
			}
		}
	}
	return false
}

func storeMutatesChanOrWhole(st *ssa.Store, target ssa.Value) bool {
	if st.Addr == target {
		return true
	}
	if unop, ok := st.Addr.(*ssa.UnOp); ok && unop.Op == token.MUL && unop.X == target {
		return true
	}
	if fa, ok := st.Addr.(*ssa.FieldAddr); ok && rootsAtValue(fa.X, target, 0, false) {
		if ptr, ok := fa.X.Type().Underlying().(*types.Pointer); ok {
			if stType, ok := ptr.Elem().Underlying().(*types.Struct); ok && fa.Field >= 0 && fa.Field < stType.NumFields() {
				if _, isChan := stType.Field(fa.Field).Type().Underlying().(*types.Chan); isChan {
					return true
				}
			}
		}
	}
	return false
}

func (fa *funcAnalysis) callMutatesChanOrWhole(call *ssa.CallCommon, target ssa.Value) bool {
	if call.IsInvoke() {
		return false
	}
	if mc, ok := call.Value.(*ssa.MakeClosure); ok {
		closureFn, ok := mc.Fn.(*ssa.Function)
		if !ok || closureFn == nil || len(closureFn.Blocks) == 0 || len(mc.Bindings) != len(closureFn.FreeVars) {
			return false
		}
		var recvVars []ssa.Value
		for i, b := range mc.Bindings {
			if rootsAtValue(b, target, 0, true) {
				recvVars = append(recvVars, closureFn.FreeVars[i])
			}
		}
		if len(recvVars) == 0 {
			return false
		}
		for _, b := range closureFn.Blocks {
			for _, instr := range b.Instrs {
				if st, ok := instr.(*ssa.Store); ok {
					for _, fv := range recvVars {
						if storeMutatesChanOrWhole(st, fv) {
							return true
						}
					}
				}
			}
		}
		return false
	}
	callee := call.StaticCallee()
	if callee == nil || callee == fa.fn || callee.Signature.Recv() == nil || len(call.Args) == 0 {
		return false
	}
	if !rootsAtValue(call.Args[0], target, 0, true) {
		return false
	}
	if origin := callee.Origin(); origin != nil {
		callee = origin
	}
	if sum := fa.pkg.summary(callee); sum != nil && (sum.Opaque || sum.MutatesChanOrWhole) {
		return true
	}
	return false
}

// instrMutatesRecv reports whether instr performs an immediate non-atomic
// write to memory reachable from the receiver of fa.fn. Deferred calls are
// evaluated at RunDefers (or when RunDefers is reachable in lock-free code)
// so they observe execution-time rather than registration-time lock state.
func (fa *funcAnalysis) instrMutatesRecv(instr ssa.Instruction) bool {
	recv := fa.fn.Params[0]
	switch x := instr.(type) {
	case *ssa.Store:
		return rootsAtValue(x.Addr, recv, 0, false)
	case *ssa.MapUpdate:
		return rootsAtValue(x.Map, recv, 0, true)
	case *ssa.Call:
		return fa.callMutatesRecv(&x.Call)
	}
	return false
}

// callMutatesRecv reports whether call performs a non-atomic write to memory
// reachable from the receiver of fa.fn.
func (fa *funcAnalysis) callMutatesRecv(call *ssa.CallCommon) bool {
	return fa.callMutatesTarget(call, fa.fn.Params[0])
}

func (fa *funcAnalysis) callMutatesTarget(call *ssa.CallCommon, target ssa.Value) bool {
	if _, isLockOp := classifyLockOp(call); isLockOp {
		return false
	}
	if callee := call.StaticCallee(); callee != nil {
		if obj := callee.Object(); obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "sync/atomic" {
			return false
		}
	}
	if isMutatingBuiltin(call) && len(call.Args) > 0 && rootsAtValue(call.Args[0], target, 0, true) {
		return true
	}
	if mutArg, ok := fa.mutatingCallArg(call); ok && rootsAtValue(mutArg, target, 0, true) &&
		!(isLocalCopy(mutArg) && fa.changesOwnFieldsOnly(call.StaticCallee(), 0)) {
		return true
	}
	if mc, ok := call.Value.(*ssa.MakeClosure); ok {
		if closureFn, ok := mc.Fn.(*ssa.Function); ok {
			return fa.closureMutatesTarget(closureFn, mc.Bindings, target)
		}
	}
	return false
}

// isLocalCopy reports whether addr is the address of a local variable that holds
// a struct or an array, or of a part of one.
func isLocalCopy(addr ssa.Value) bool {
	_, ok := objectOf(addr).(*ssa.Alloc)
	return ok
}

// objectOf goes from the address of a field or of an array element to the address
// of the object that contains it. It does not go through a pointer.
func objectOf(addr ssa.Value) ssa.Value {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
		case *ssa.IndexAddr:
			if _, isSlice := x.X.Type().Underlying().(*types.Slice); isSlice {
				return addr
			}
			addr = x.X
		default:
			return addr
		}
	}
}

// changesOwnFieldsOnly reports whether all that the method fn changes is in the
// fields of its receiver, and not in memory that a field refers to. Such a method
// changes only the copy if its receiver is a copy:
//
//	func (s *Style) unset()     { s.width = 0 }
//	func (s Style) Unset() Style { s.unset(); return s }
func (fa *funcAnalysis) changesOwnFieldsOnly(fn *ssa.Function, depth int) bool {
	if fn == nil || len(fn.Blocks) == 0 || len(fn.Params) == 0 || len(fn.AnonFuncs) > 0 || depth > 3 {
		return false
	}
	recv := fn.Params[0]
	if _, ok := recv.Type().Underlying().(*types.Pointer); !ok {
		return false
	}
	own := func(addr ssa.Value) bool { return objectOf(addr) == recv }
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if !own(x.Addr) && !isLocalCopy(x.Addr) {
					return false
				}
			case *ssa.MapUpdate:
				return false
			case ssa.CallInstruction:
				call := x.Common()
				if b, ok := call.Value.(*ssa.Builtin); ok {
					if isMutatingBuiltin(call) || b.Name() == "append" {
						return false
					}
					continue
				}
				if call.StaticCallee() == nil {
					return false
				}
				if arg, ok := fa.mutatingCallArg(call); ok && rootsAtValue(arg, recv, 0, true) &&
					!(own(arg) && fa.changesOwnFieldsOnly(call.StaticCallee(), depth+1)) {
					return false
				}
			}
		}
	}
	return true
}

// closureMutatesTarget reports whether a directly-invoked or deferred closure
// mutates state reachable from target via a captured binding, without
// performing its own lock or channel synchronization.
func (fa *funcAnalysis) closureMutatesTarget(closureFn *ssa.Function, bindings []ssa.Value, target ssa.Value) bool {
	if closureFn == nil || len(closureFn.Blocks) == 0 || len(bindings) != len(closureFn.FreeVars) {
		return false
	}
	var recvVars []ssa.Value
	for i, b := range bindings {
		if rootsAtValue(b, target, 0, true) {
			recvVars = append(recvVars, closureFn.FreeVars[i])
		}
	}
	if len(recvVars) == 0 || fnUsesChanSync(closureFn) {
		return false
	}
	blocks := closureFn.Blocks
	var reachBuf [32]bool
	var reachable []bool
	if len(blocks) <= len(reachBuf) {
		reachable = reachBuf[:len(blocks)]
	} else {
		reachable = make([]bool, len(blocks))
	}
	markReachable(blocks, reachable)
	// Skip closures that perform lock operations internally; their writes may
	// be protected by those locks.
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			if ci, ok := instr.(ssa.CallInstruction); ok {
				if _, isLockOp := classifyLockOp(ci.Common()); isLockOp {
					return false
				}
			}
		}
	}
	for _, b := range blocks {
		if !reachable[b.Index] {
			continue
		}
		for _, instr := range b.Instrs {
			for _, fv := range recvVars {
				switch x := instr.(type) {
				case *ssa.Store:
					if rootsAtValue(x.Addr, fv, 0, false) {
						return true
					}
				case *ssa.MapUpdate:
					if rootsAtValue(x.Map, fv, 0, true) {
						return true
					}
				case *ssa.Call:
					if fa.callMutatesTarget(&x.Call, fv) {
						return true
					}
				}
			}
		}
	}
	return false
}

// rootsAtValue reports whether v is a memory address or container value
// derived from target through field selections, indexing, slicing, and loads.
// deref is true once an indirection (pointer load, slice/map container op)
// has been crossed, allowing sole-store local copies of target to be unwrapped
// without misclassifying stores into a local copy itself as receiver writes.
func rootsAtValue(v, target ssa.Value, depth int, deref bool) bool {
	if depth > 8 || v == nil {
		return false
	}
	if v == target {
		return true
	}
	switch x := v.(type) {
	case *ssa.FieldAddr:
		return rootsAtValue(x.X, target, depth+1, deref)
	case *ssa.Field:
		return rootsAtValue(x.X, target, depth+1, deref)
	case *ssa.IndexAddr:
		_, isSlice := x.X.Type().Underlying().(*types.Slice)
		return rootsAtValue(x.X, target, depth+1, deref || isSlice)
	case *ssa.Slice:
		return rootsAtValue(x.X, target, depth+1, true)
	case *ssa.ChangeType:
		return rootsAtValue(x.X, target, depth+1, deref)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return rootsAtValue(x.X, target, depth+1, true)
		}
	case *ssa.Alloc:
		if deref {
			if sv, ok := soleAllocInit(x); ok {
				return rootsAtValue(sv, target, depth+1, true)
			}
		}
	}
	return false
}

// soleAllocInit returns the sole value stored directly into alloc a when no
// other store writes to a or any of its fields. Unlike engine.SoleValue, this
// permits read-only FieldAddr referrers such as &t0.m on a spilled struct
// value receiver.
func soleAllocInit(a *ssa.Alloc) (ssa.Value, bool) {
	refs := a.Referrers()
	if refs == nil {
		return nil, false
	}
	var val ssa.Value
	for _, ref := range *refs {
		switch r := ref.(type) {
		case *ssa.Store:
			if r.Addr == a {
				if val != nil {
					return nil, false
				}
				val = r.Val
			}
		case *ssa.FieldAddr:
			if faRefs := r.Referrers(); faRefs != nil {
				for _, fr := range *faRefs {
					if st, ok := fr.(*ssa.Store); ok && st.Addr == r {
						return nil, false
					}
				}
			}
		}
	}
	return val, val != nil
}

// mutatingCallArg returns the argument that call mutates in place, checking
// both known stdlib mutators and summarized methods with MutatesRecv.
func (fa *funcAnalysis) mutatingCallArg(call *ssa.CallCommon) (ssa.Value, bool) {
	if arg, ok := mutatingStdlibArg(call); ok {
		return arg, true
	}
	if call.IsInvoke() || len(call.Args) == 0 {
		return nil, false
	}
	callee := call.StaticCallee()
	if callee == nil || callee == fa.fn || strings.HasPrefix(callee.Synthetic, "bound method") {
		return nil, false
	}
	if obj, ok := callee.Object().(*types.Func); ok && obj.Pkg() != nil && obj.Pkg().Path() == "container/heap" {
		var methods []string
		switch obj.Name() {
		case "Init", "Fix":
			methods = []string{"Swap"}
		case "Push":
			methods = []string{"Push", "Swap"}
		case "Pop", "Remove":
			methods = []string{"Pop", "Swap"}
		}
		if len(methods) > 0 {
			if mi, ok := call.Args[0].(*ssa.MakeInterface); ok && fa.heapInterfaceMutates(mi.X.Type(), methods) {
				return mi.X, true
			}
		}
		return nil, false
	}
	if callee.Signature.Recv() == nil {
		return nil, false
	}
	if target := engine.UnwrapMethodWrapper(callee); target != nil {
		callee = target
	}
	if origin := callee.Origin(); origin != nil {
		callee = origin
	}
	if obj, ok := callee.Object().(*types.Func); ok && obj.Pkg() != nil && obj.Pkg() != fa.pkg.pass.Pkg && isStdlibPkg(obj.Pkg().Path()) {
		return nil, false
	}
	if sum := fa.pkg.summary(callee); sum != nil && !sum.Opaque && sum.MutatesRecv && !passesFalse(call, sum.MutatesIf) && !ReadsConnection(callee, fa.pkg.pass.Pkg) {
		return call.Args[0], true
	}
	return nil, false
}

// ReadsConnection reports whether fn is a method of a package other than pkg that reads
// from a connection, such as (*websocket.Conn).NextReader. One goroutine can read
// from a connection while another one writes to it, so a lock for the writes does
// not guard the reads. That two goroutines do not read at the same time is an
// assumption: their lock, if they need one, is another one.
func ReadsConnection(fn *ssa.Function, pkg *types.Package) bool {
	obj := fn.Object()
	if obj == nil || obj.Pkg() == nil || obj.Pkg() == pkg || fn.Signature.Recv() == nil {
		return false
	}
	if name := obj.Name(); !strings.HasPrefix(name, "Read") && !strings.HasPrefix(name, "NextReader") && !strings.HasPrefix(name, "SetRead") {
		return false
	}
	recv := fn.Signature.Recv().Type()
	for _, name := range []string{"SetReadDeadline", "SetWriteDeadline"} {
		if m, _, _ := types.LookupFieldOrMethod(recv, true, obj.Pkg(), name); m == nil {
			return false
		}
	}
	return true
}

// isStdlibPkg reports whether pkgPath is a Go standard library package.
func isStdlibPkg(pkgPath string) bool {
	if pkgPath == "" {
		return false
	}
	first := pkgPath
	if i := strings.IndexByte(first, '/'); i >= 0 {
		first = first[:i]
	}
	switch first {
	case "archive", "bufio", "bytes", "cmp", "compress", "container",
		"context", "crypto", "database", "debug", "embed", "encoding",
		"errors", "expvar", "flag", "fmt", "go", "hash", "html", "image",
		"index", "internal", "io", "iter", "log", "maps", "math", "mime",
		"net", "os", "path", "plugin", "reflect", "regexp", "runtime",
		"slices", "sort", "strconv", "strings", "structs", "sync",
		"syscall", "testing", "text", "time", "unicode", "unique",
		"unsafe", "weak":
		return true
	}
	return false
}

// heapInterfaceMutates reports whether concrete type t implements
// container/heap.Interface with any mutating method among methods.
func (fa *funcAnalysis) heapInterfaceMutates(t types.Type, methods []string) bool {
	ms := types.NewMethodSet(t)
	for _, name := range methods {
		sel := ms.Lookup(nil, name)
		if sel == nil {
			continue
		}
		obj, ok := sel.Obj().(*types.Func)
		if !ok {
			continue
		}
		var sum *facts.LockSummary
		if obj.Pkg() == fa.pkg.pass.Pkg {
			if mFn := fa.pkg.prog.SSA.Pkg.Prog.FuncValue(obj.Origin()); mFn != nil && mFn != fa.fn {
				sum = fa.pkg.summary(mFn)
			}
		} else {
			sum = fa.pkg.foreignLockSummary(obj)
		}
		if sum != nil && !sum.Opaque && sum.MutatesRecv {
			return true
		}
	}
	return false
}

// touch records an access to the field that f selects. Each source-level
// selection gives one touch: a write replaces an earlier read of the same
// selection, so that s.n++ counts as one write.
//
// via is the load of the field, if the access goes through a map or
// slice value that was loaded earlier.
func (fa *funcAnalysis) touch(f *ssa.FieldAddr, kind facts.AccessKind, atomic bool, use ssa.Instruction, st *State, via *ssa.UnOp) {
	fa.touchPointee(f, kind, atomic, false, use, st, via)
}

func (fa *funcAnalysis) touchPointee(f *ssa.FieldAddr, kind facts.AccessKind, atomic, pointee bool, use ssa.Instruction, st *State, via *ssa.UnOp) {
	pos := f.Pos()
	if !pos.IsValid() {
		pos = use.Pos()
	}
	if !pos.IsValid() {
		return
	}
	key := touchKey{x: f.X, field: f.Field, pos: pos}
	if t := fa.touches[key]; t != nil {
		t.Atomic = t.Atomic && atomic
		if kind == facts.AccessWrite && t.Kind == facts.AccessRead {
			t.Kind, t.held, t.at = kind, st.Snapshot(), use
			t.detached = fa.detached(f, via, t.held)
			t.Element = isElementStore(use)
			t.Pointee = pointee
			t.Contents = via != nil
		}
		return
	}
	field, ok := engine.ResolveFieldKey(f)
	if !ok {
		return
	}
	fv := fieldVar(f)
	if fv == nil {
		return
	}
	if fa.pkg.mode == modeAccesses {
		// The facts of package races need only these; see Accesses.
		if field.PkgPath != fa.pkg.pass.Pkg.Path() {
			return
		}
		if kind == facts.AccessRead && !atomic && (!fv.Exported() || !mayBeAtomicType(fv.Type())) {
			return
		}
	}
	t := &Touch{
		Fn:       fa.fn,
		Addr:     f,
		Pos:      pos,
		Field:    field,
		Var:      fv,
		Kind:     kind,
		Atomic:   atomic,
		Element:  kind == facts.AccessWrite && isElementStore(use),
		Pointee:  kind == facts.AccessWrite && pointee,
		Contents: kind == facts.AccessWrite && via != nil,
		held:     st.Snapshot(),
		at:       use,
	}
	t.detached = fa.detached(f, via, t.held)
	t.Base, t.BaseOK = engine.ResolveLockKey(f.X, fa.fn)
	if fa.touches == nil {
		fa.touches = make(map[touchKey]*Touch)
	}
	fa.touches[key] = t
	fa.info.Touches = append(fa.info.Touches, t)
}

// detached reports whether an access to the field f, through the loaded value via
// if it is not nil, uses a value from a different lock state; see Touch.detached.
func (fa *funcAnalysis) detached(f *ssa.FieldAddr, via *ssa.UnOp, held Held) bool {
	if len(fa.loads) == 0 {
		return false
	}
	var seen map[*ssa.Phi]bool
	return fa.stale(f.X, held, &seen) || via != nil && fa.stale(via, held, &seen)
}

// mayBeAtomicType reports whether t is a word type or sync/atomic type that
// races.exportAtomicFields inspects.
func mayBeAtomicType(t types.Type) bool {
	if named, ok := types.Unalias(t).(*types.Named); ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "sync/atomic" {
		return true
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return true
	case *types.Basic:
		switch u.Kind() {
		case types.Int32, types.Uint32, types.Int64, types.Uint64, types.Uintptr, types.UnsafePointer:
			return true
		}
	}
	return false
}

// stale reports whether v derives from a field that was loaded while a
// lock was held that is not held any more. The loaded value may then no
// longer be the content of the field: the code took it out of the shared
// structure under the lock and now owns it (the swap-and-process idiom).
// An access through such a value says nothing about the guard of the
// accessed field.
func (fa *funcAnalysis) stale(v ssa.Value, now Held, seen *map[*ssa.Phi]bool) bool {
	for {
		switch x := v.(type) {
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.IndexAddr:
			v = x.X
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return false
			}
			if atLoad, ok := fa.loads[x]; ok && atLoad.lostIn(now) {
				return true
			}
			v = x.X
		case *ssa.Phi:
			if (*seen)[x] {
				return false
			}
			if *seen == nil {
				*seen = make(map[*ssa.Phi]bool)
			}
			(*seen)[x] = true
			for _, edge := range x.Edges {
				if fa.stale(edge, now, seen) {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
}

// isElementStore reports whether instr stores to an element of a slice.
func isElementStore(instr ssa.Instruction) bool {
	store, ok := instr.(*ssa.Store)
	if !ok {
		return false
	}
	ia, ok := store.Addr.(*ssa.IndexAddr)
	if !ok {
		return false
	}
	_, isSlice := ia.X.Type().Underlying().(*types.Slice)
	return isSlice
}

// fieldVar returns the declaration of the field that f selects, or nil if f.X
// does not point to a concrete struct type.
func fieldVar(f *ssa.FieldAddr) *types.Var {
	v, _ := engine.FieldVar(f)
	return v
}

// fieldOfAddr returns the field whose storage addr points into: addr is a
// field address or the address of an element of an array-typed field.
func fieldOfAddr(addr ssa.Value) *ssa.FieldAddr {
	for {
		switch a := addr.(type) {
		case *ssa.FieldAddr:
			return a
		case *ssa.IndexAddr:
			ptr, ok := a.X.Type().Underlying().(*types.Pointer)
			if !ok {
				return nil
			}
			if _, isArray := ptr.Elem().Underlying().(*types.Array); !isArray {
				return nil
			}
			addr = a.X
		default:
			return nil
		}
	}
}

// loadedField returns the field that v was loaded from, and the load, if
// v is the direct result of a field load. v is typically a map or a
// slice.
func loadedField(v ssa.Value) (*ssa.FieldAddr, *ssa.UnOp) {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil, nil
	}
	if f := fieldOfAddr(load.X); f != nil {
		return f, load
	}
	return nil, nil
}

// fieldOfElem returns the slice-typed field whose element addr points to,
// as in s.items[i], and the load of that field.
func fieldOfElem(addr ssa.Value) (*ssa.FieldAddr, *ssa.UnOp) {
	ia, ok := addr.(*ssa.IndexAddr)
	if !ok {
		return nil, nil
	}
	return loadedField(ia.X)
}

// feedsOnlyWrites reports whether every use of a loaded map or slice is a
// write to its contents. Such a load is part of the write and does not
// count as a separate read.
func feedsOnlyWrites(load *ssa.UnOp) bool {
	refs := load.Referrers()
	if refs == nil || len(*refs) == 0 {
		return false
	}
	for _, ref := range *refs {
		switch r := ref.(type) {
		case *ssa.MapUpdate:
			if r.Map != load {
				return false
			}
		case *ssa.IndexAddr:
			if r.X != load || !onlyStoredTo(r) {
				return false
			}
		case ssa.CallInstruction:
			call := r.Common()
			if !isMutatingBuiltin(call) || len(call.Args) == 0 || call.Args[0] != load {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// onlyStoredTo reports whether every use of addr is a store through it.
func onlyStoredTo(addr *ssa.IndexAddr) bool {
	refs := addr.Referrers()
	if refs == nil || len(*refs) == 0 {
		return false
	}
	for _, ref := range *refs {
		if store, ok := ref.(*ssa.Store); !ok || store.Addr != addr {
			return false
		}
	}
	return true
}

// noteDynamicLock records the struct types that own a lock container when
// a lock is acquired through an index or a map lookup, as in
// s.shards[i].mu.Lock().
func (a *pkgAnalysis) noteDynamicLock(recv ssa.Value) {
	indexed := false
	for v := recv; ; {
		switch x := v.(type) {
		case *ssa.FieldAddr:
			if indexed {
				if key, ok := engine.ResolveFieldKey(x); ok {
					a.dynamic[TypeKey{PkgPath: key.PkgPath, TypeName: key.TypeName}] = true
				}
			}
			v = x.X
		case *ssa.IndexAddr:
			indexed, v = true, x.X
		case *ssa.Index:
			indexed, v = true, x.X
		case *ssa.Lookup:
			indexed, v = true, x.X
		case *ssa.UnOp:
			v = x.X
		case *ssa.Extract:
			v = x.Tuple
		default:
			return
		}
	}
}

// isPoolGet reports whether fn is (*sync.Pool).Get.
func isPoolGet(fn *ssa.Function) bool {
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "sync" || obj.Name() != "Get" {
		return false
	}
	recv := obj.Signature().Recv()
	return recv != nil && recvTypeName(recv.Type()) == "Pool"
}

// isSyncLockOp reports whether fn is a lock method of sync.Mutex or
// sync.RWMutex. These calls start no goroutine.
func isSyncLockOp(fn *ssa.Function) bool {
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "sync" {
		return false
	}
	recv := obj.Signature().Recv()
	if recv == nil {
		return false
	}
	name := recvTypeName(recv.Type())
	return name == "Mutex" || name == "RWMutex"
}
