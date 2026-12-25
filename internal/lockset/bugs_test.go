package lockset

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

func runPassOnSource(t *testing.T, pkgPath, src string, analyzer *analysis.Analyzer) (
	res any,
	objFacts map[*types.Func]facts.LockSummary,
	pkgNoWait *facts.NoWait,
) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Implicits:  make(map[ast.Node]types.Object),
		Instances:  make(map[*ast.Ident]types.Instance),
		Scopes:     make(map[ast.Node]*types.Scope),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{Importer: importer.Default()}
	pkg, err := conf.Check(pkgPath, fset, []*ast.File{file}, info)
	if err != nil {
		t.Fatal(err)
	}

	results := make(map[*analysis.Analyzer]any)
	objFacts = make(map[*types.Func]facts.LockSummary)

	runOne := func(a *analysis.Analyzer) any {
		in := make(map[*analysis.Analyzer]any, len(a.Requires))
		for _, req := range a.Requires {
			in[req] = results[req]
		}
		pass := &analysis.Pass{
			Analyzer:          a,
			Fset:              fset,
			Files:             []*ast.File{file},
			Pkg:               pkg,
			TypesInfo:         info,
			TypesSizes:        types.SizesFor("gc", "amd64"),
			ResultOf:          in,
			Report:            func(analysis.Diagnostic) {},
			ImportObjectFact:  func(types.Object, analysis.Fact) bool { return false },
			ImportPackageFact: func(*types.Package, analysis.Fact) bool { return false },
			ExportObjectFact: func(obj types.Object, fact analysis.Fact) {
				if fn, ok := obj.(*types.Func); ok {
					if ls, ok := fact.(*facts.LockSummary); ok {
						objFacts[fn] = *ls
					}
				}
			},
			ExportPackageFact: func(fact analysis.Fact) {
				if nw, ok := fact.(*facts.NoWait); ok {
					cp := *nw
					pkgNoWait = &cp
				}
			},
		}
		out, err := a.Run(pass)
		if err != nil {
			t.Fatalf("%s: %v", a.Name, err)
		}
		results[a] = out
		return out
	}

	runOne(engine.NoReturnAnalyzer)
	runOne(engine.Analyzer)
	return runOne(analyzer), objFacts, pkgNoWait
}

func lookupExportedSummary(objFacts map[*types.Func]facts.LockSummary, name string) (facts.LockSummary, bool) {
	for fn, sum := range objFacts {
		if fn.Name() == name {
			return sum, true
		}
	}
	return facts.LockSummary{}, false
}

func findExportedSummary(t *testing.T, objFacts map[*types.Func]facts.LockSummary, name string) facts.LockSummary {
	t.Helper()
	if sum, ok := lookupExportedSummary(objFacts, name); ok {
		return sum
	}
	t.Fatalf("no exported LockSummary found for %q", name)
	return facts.LockSummary{}
}

// Bug 1: FactsOnlyAnalyzer and SummaryOnlyAnalyzer must export ReturnedAliases
// with GuardLock and Mutated: true for protected-field getters, matching Analyzer.
func TestReturnAliasExportedInDependencyModes(t *testing.T) {
	const src = `package store

import "sync"

type Store struct {
	mu sync.Mutex
	m  map[string]int
}

func (s *Store) Set(k string, v int) {
	s.mu.Lock()
	s.m[k] = v
	s.mu.Unlock()
}

func (s *Store) Get() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m
}
`
	want := facts.ReturnAlias{
		ResultIdx: 0,
		ParamIdx:  0,
		FieldPath: "m",
		Datum:     "store.Store.m",
		GuardLock: "store.Store.mu",
		Mutated:   true,
	}

	for _, tc := range []struct {
		name     string
		analyzer *analysis.Analyzer
	}{
		{"Full", Analyzer},
		{"FactsOnly", FactsOnlyAnalyzer},
		{"SummaryOnly", SummaryOnlyAnalyzer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, objFacts, _ := runPassOnSource(t, "example.com/store", src, tc.analyzer)
			sum := findExportedSummary(t, objFacts, "Get")
			if len(sum.ReturnedAliases) != 1 {
				t.Fatalf("Get ReturnedAliases = %+v, want 1 entry", sum.ReturnedAliases)
			}
			if got := sum.ReturnedAliases[0]; got != want {
				t.Errorf("Get ReturnedAlias = %+v, want %+v", got, want)
			}
		})
	}
}

// Bug 1 (extra): FactsOnlyAnalyzer also propagates entry locks to unexported
// mutation helpers and must not misattribute entry locks as local getter guards.
func TestReturnAliasHelperInFactsOnly(t *testing.T) {
	const src = `package store

import "sync"

type Store struct {
	mu sync.Mutex
	m  map[string]int
}

func (s *Store) setLocked(k string, v int) {
	s.m[k] = v
}

func (s *Store) Set(k string, v int) {
	s.mu.Lock()
	s.setLocked(k, v)
	s.mu.Unlock()
}

func (s *Store) getLocked() map[string]int {
	return s.m
}

func (s *Store) UseLocked() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getLocked()
}

func (s *Store) Get() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m
}
`
	for _, tc := range []struct {
		name     string
		analyzer *analysis.Analyzer
	}{
		{"Full", Analyzer},
		{"FactsOnly", FactsOnlyAnalyzer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, objFacts, _ := runPassOnSource(t, "example.com/store", src, tc.analyzer)
			getSum := findExportedSummary(t, objFacts, "Get")
			if len(getSum.ReturnedAliases) != 1 || !getSum.ReturnedAliases[0].Mutated || getSum.ReturnedAliases[0].GuardLock != "store.Store.mu" {
				t.Errorf("Get ReturnedAliases = %+v, want GuardLock=store.Store.mu Mutated=true", getSum.ReturnedAliases)
			}
			if lockedSum, ok := lookupExportedSummary(objFacts, "getLocked"); ok && len(lockedSum.ReturnedAliases) != 0 {
				t.Errorf("getLocked ReturnedAliases = %+v, want empty (lock required on entry)", lockedSum.ReturnedAliases)
			}
		})
	}
}

// A getter that acquires and releases a shared lock locally must still export
// ReturnAlias even when its only intra-package caller already holds RLock on entry.
func TestReturnAliasLocalRLockWithCallerRLock(t *testing.T) {
	const src = `package store

import "sync"

type Store struct {
	mu sync.RWMutex
	m  map[string]int
}

func (s *Store) Set(k string, v int) {
	s.mu.Lock()
	s.m[k] = v
	s.mu.Unlock()
}

func (s *Store) getLocal() map[string]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.m
}

func (s *Store) Caller() map[string]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.getLocal()
}
`
	want := facts.ReturnAlias{
		ResultIdx: 0,
		ParamIdx:  0,
		FieldPath: "m",
		Datum:     "store.Store.m",
		GuardLock: "store.Store.mu",
		Mutated:   true,
	}
	for _, tc := range []struct {
		name     string
		analyzer *analysis.Analyzer
	}{
		{"Full", Analyzer},
		{"FactsOnly", FactsOnlyAnalyzer},
		{"SummaryOnly", SummaryOnlyAnalyzer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, objFacts, _ := runPassOnSource(t, "example.com/store", src, tc.analyzer)
			sum := findExportedSummary(t, objFacts, "getLocal")
			if len(sum.ReturnedAliases) != 1 || sum.ReturnedAliases[0] != want {
				t.Errorf("getLocal ReturnedAliases = %+v, want [%+v]", sum.ReturnedAliases, want)
			}
		})
	}
}

// Bug 2: NoWaitAnalyzer exports NoWait for functions calling stdlib helpers
// with wait-free local callbacks and local promoted methods, while keeping
// waiting callbacks and waiting promoted methods as mayWait.
func TestNoWaitLocalCallbackAndPromotedMethod(t *testing.T) {
	const src = `package p

import "slices"

func localCmp(a, b int) int { return a - b }

func SortWithClosure(xs []int) {
	slices.SortFunc(xs, func(a, b int) int { return a - b })
}

func SortWithLocalFunc(xs []int) {
	slices.SortFunc(xs, localCmp)
}

func SortWithWaitingClosure(xs []int, ch chan int) {
	slices.SortFunc(xs, func(a, b int) int {
		<-ch
		return a - b
	})
}

type inner struct{}

func (inner) quietVal() int { return 1 }
func (*inner) quietPtr() int { return 2 }
func (*inner) waitPtr(ch chan int) int { return <-ch }

type outer struct{ inner }

func (o *outer) CallPromotedQuiet() int {
	return o.quietVal() + o.quietPtr()
}

func (o *outer) CallPromotedWait(ch chan int) int {
	return o.waitPtr(ch)
}

type waiter interface{ Wait() }
type embedIface struct{ waiter }

func (e *embedIface) CallEmbeddedIface() {
	e.Wait()
}
`
	_, _, nw := runPassOnSource(t, "example.com/p", src, NoWaitAnalyzer)
	if nw == nil {
		t.Fatal("expected NoWait package fact to be exported")
	}

	wantQuiet := []string{
		"SortWithClosure",
		"SortWithLocalFunc",
		"outer.CallPromotedQuiet",
	}
	for _, name := range wantQuiet {
		if !slices.Contains(nw.Funcs, name) {
			t.Errorf("expected %q in NoWait.Funcs, got %v", name, nw.Funcs)
		}
	}

	wantMayWait := []string{
		"SortWithWaitingClosure",
		"outer.CallPromotedWait",
		"embedIface.CallEmbeddedIface",
	}
	for _, name := range wantMayWait {
		if slices.Contains(nw.Funcs, name) {
			t.Errorf("did not expect %q in NoWait.Funcs, got %v", name, nw.Funcs)
		}
	}
}

// Bug 3: A helper called under LockExclusive with a conditional balanced
// RLock/RUnlock block must keep LockExclusive without Maybe on subsequent writes.
func TestBalancedRLockPreservesEntryExclusive(t *testing.T) {
	const src = `package p

import "sync"

type S struct {
	rw sync.RWMutex
	x  int
}

func (s *S) helper(cond bool) {
	if cond {
		s.rw.RLock()
		s.rw.RUnlock()
	}
	s.x = 1
}

func (s *S) Caller(cond bool) {
	s.rw.Lock()
	defer s.rw.Unlock()
	s.helper(cond)
}
`
	raw, _, _ := runPassOnSource(t, "example.com/p", src, Analyzer)
	res := raw.(*Result)

	var helperFI *FuncInfo
	for _, fi := range res.Funcs {
		if fi.Fn.Name() == "helper" {
			helperFI = fi
			break
		}
	}
	if helperFI == nil {
		t.Fatal("helper FuncInfo not found")
	}
	if len(helperFI.Touches) != 1 {
		t.Fatalf("expected 1 touch in helper, got %d", len(helperFI.Touches))
	}
	touch := helperFI.Touches[0]
	if got := touch.Locks.String(); got != "p0.rw:X" {
		t.Errorf("touch.Locks = %q, want %q", got, "p0.rw:X")
	}
	if len(touch.Maybe) != 0 {
		t.Errorf("touch.Maybe = %q, want empty", touch.Maybe)
	}
}

// Bug 4: useContext must set c.unnamed when wrapper lock has no name in target,
// and must not downgrade an already-held LockExclusive to LockShared.
func TestUseContextWrapperUnnamedAndModePreservation(t *testing.T) {
	const src = `package p

import "sync"

type Wrapper struct {
	mu sync.Mutex
	rw sync.RWMutex
	x  int
}

func (w *Wrapper) withMu(fn func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fn()
}

func (w *Wrapper) withRW(fn func()) {
	w.rw.RLock()
	defer w.rw.RUnlock()
	fn()
}

func unlinkedCallback() {}

func (w *Wrapper) CallUnlinked() {
	w.withMu(unlinkedCallback)
}

func (w *Wrapper) methodCallback() {
	w.x = 1
}

func (w *Wrapper) CallUnderExclusive() {
	w.rw.Lock()
	defer w.rw.Unlock()
	w.withRW(w.methodCallback)
}
`
	raw, _, _ := runPassOnSource(t, "example.com/p", src, Analyzer)
	res := raw.(*Result)

	byName := make(map[string]*FuncInfo)
	for _, fi := range res.Funcs {
		byName[fi.Fn.Name()] = fi
	}

	// Case 1: unlinkedCallback cannot name w.mu -> Entry.Unknown must be true.
	unlinked := byName["unlinkedCallback"]
	if unlinked == nil {
		t.Fatal("unlinkedCallback not found")
	}
	if !unlinked.Entry.Unknown {
		t.Errorf("unlinkedCallback Entry.Unknown = false, want true (entry=%+v)", unlinked.Entry)
	}

	// Case 2: methodCallback called via RLock wrapper while caller holds LockExclusive
	// must keep LockExclusive on w.rw (not downgraded to LockShared).
	cb := byName["methodCallback"]
	if cb == nil {
		t.Fatal("methodCallback not found")
	}
	if got := cb.Entry.Locks.String(); got != "p0.rw:X" {
		t.Errorf("methodCallback Entry.Locks = %q, want %q", got, "p0.rw:X")
	}
	if len(cb.Entry.Maybe) != 0 {
		t.Errorf("methodCallback Entry.Maybe = %q, want empty", cb.Entry.Maybe)
	}
}

// Bug 5: ReturnAlias.Datum must use the declaring package name (package store ->
// store.Store.m) rather than filepath.Base(PkgPath) ("v2.Store.m") for v2+ modules.
func TestReturnAliasDatumUsesPackageName(t *testing.T) {
	const src = `package store

import "sync"

type Store struct {
	mu sync.Mutex
	m  map[string]int
}

func (s *Store) Set(k string, v int) {
	s.mu.Lock()
	s.m[k] = v
	s.mu.Unlock()
}

func (s *Store) Get() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m
}

func (s *Store) Drain() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.m
	s.m = nil
	return out
}
`
	_, objFacts, _ := runPassOnSource(t, "example.com/store/v2", src, FactsOnlyAnalyzer)

	getSum := findExportedSummary(t, objFacts, "Get")
	if len(getSum.ReturnedAliases) != 1 {
		t.Fatalf("Get ReturnedAliases = %+v, want 1 entry", getSum.ReturnedAliases)
	}
	got := getSum.ReturnedAliases[0]
	want := facts.ReturnAlias{
		ResultIdx: 0,
		ParamIdx:  0,
		FieldPath: "m",
		Datum:     "store.Store.m",
		GuardLock: "store.Store.mu",
		Mutated:   true,
	}
	if got != want {
		t.Errorf("Get ReturnedAlias = %+v, want %+v", got, want)
	}

	if drainSum, ok := lookupExportedSummary(objFacts, "Drain"); ok && len(drainSum.ReturnedAliases) != 0 {
		t.Errorf("Drain ReturnedAliases = %+v, want empty (overwrites field)", drainSum.ReturnedAliases)
	}
}
