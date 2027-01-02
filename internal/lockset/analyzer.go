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
	"go/token"
	"go/types"
	"reflect"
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
		out := &Accesses{CallLocks: res.CallLocks, ForeignSummaries: res.ForeignSummaries}
		for _, fi := range res.Funcs {
			out.Funcs = append(out.Funcs, &fi.FuncAccesses)
		}
		return out, nil
	},
}

// SummaryAnalyzer exports the same facts as Analyzer. Its result has only the locks at the calls.
var SummaryAnalyzer = &analysis.Analyzer{
	Name:       "gotchalockset",
	Doc:        "exports per-function lock summaries for dependency packages",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.LockSummary)},
	ResultType: reflect.TypeFor[CallLocks](),
	Run: func(pass *analysis.Pass) (any, error) {
		return newPkgAnalysis(pass, modeSummaryOnly).run().CallLocks, nil
	},
}

// CallLocks tells at which calls of a package the caller can hold a lock. The results of all
// the analyzers of this file have it.
type CallLocks struct {
	held map[ssa.CallInstruction]bool
}

// MayHoldAt reports whether the function of call can hold a lock during the call that it took itself.
func (l CallLocks) MayHoldAt(call ssa.CallInstruction) bool { return l.held[call] }

func callLocks(infos []*FuncInfo) CallLocks {
	l := CallLocks{make(map[ssa.CallInstruction]bool)}
	for _, fi := range infos {
		for _, site := range fi.Calls {
			if site.Held.MayHold() {
				l.held[site.Instr] = true
			}
		}
	}
	return l
}

// Accesses is the result of AccessAnalyzer.
type Accesses struct {
	CallLocks
	// Funcs lists every analyzed function in source order. Their touches are only
	// those of fields that the package declares: all writes, and the reads and
	// atomic operations that a fact can describe.
	Funcs []*FuncAccesses
	// ForeignSummaries is as in Result.
	ForeignSummaries map[*types.Func]*facts.LockSummary
}

// Result is the lock-set view of one package.
type Result struct {
	CallLocks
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
	// CallReleases lists the calls of other functions, also of function values, that possibly release a lock with a name, except for
	// deferred calls.
	CallReleases []*LockRelease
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

// HeldState returns the function-relative held state right before this access.
func (t *Touch) HeldState() Held { return t.held }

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

// LoopRepeat is the end of a loop iteration that still holds a lock. Block Back jumps to block Header. From is the last block of
// the iteration. It is Back, or a block before it if Back is only the last statement of a for clause, such as i++.
type LoopRepeat struct {
	From, Back, Header *ssa.BasicBlock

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
	res.CallLocks = callLocks(res.Funcs)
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
	// neverNilGlobals caches the package variables that init sets to a non-nil
	// value and no other code changes; nil until the first query.
	neverNilGlobals map[*ssa.Global]bool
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
