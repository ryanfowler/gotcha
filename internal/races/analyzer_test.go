package races_test

import (
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// diagOnly wraps a races analyzer so analysistest checks its diagnostics
// without requiring "// want" annotations for every exported RaceSummary fact.
func diagOnly(a *analysis.Analyzer) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     a.Name + "_test",
		Doc:      a.Doc,
		Requires: []*analysis.Analyzer{a},
		Run: func(pass *analysis.Pass) (any, error) {
			for _, f := range pass.ResultOf[a].(*races.Result).Findings {
				pass.Report(analysis.Diagnostic{Pos: f.Pos, Message: f.Message})
			}
			return nil, nil
		},
	}
}

func testdata(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestPositives checks the races that must be reported.
func TestPositives(t *testing.T) {
	analysistest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/positives")
}

// TestTraps checks code that looks like a race and is not: no
// diagnostics.
func TestTraps(t *testing.T) {
	analysistest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/traps", "races/idle")
}

func TestMixedAtomic(t *testing.T) {
	analysistest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/atomics")
}

func TestCrossPkg(t *testing.T) {
	analysistest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/crosspkg/caller")
}

// TestIncludeTests checks that test files are skipped by default.
func TestIncludeTests(t *testing.T) {
	analysistest.Run(t, testdata(t), diagOnly(races.NewAnalyzer(races.Config{IncludeTests: true})), "races/tests")

	for _, r := range analysistest.Run(discard{t}, testdata(t), diagOnly(races.Analyzer), "races/tests") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics without IncludeTests, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

// TestRuleFilter checks that disabled rules emit no diagnostics and that
// enabling only mixed-atomic-access still works on races/atomics.
func TestRuleFilter(t *testing.T) {
	noAtomics := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	for _, r := range analysistest.Run(discard{t}, testdata(t), diagOnly(noAtomics), "races/atomics") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics with mixed-atomic-access disabled, want 0", r.Pass.Pkg.Path(), n)
		}
	}

	onlyAtomics := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleMixedAtomic: true}})
	analysistest.Run(t, testdata(t), diagOnly(onlyAtomics), "races/atomics")

	// A reassigned mutex pointer field must still be detected by findReassigned
	// when only mixed-atomic-access is enabled.
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"sync"
	"sync/atomic"
)

type S struct {
	mu *sync.Mutex
	n  int64
}

func (s *S) Swap() { s.mu = new(sync.Mutex) }

func (s *S) Add() {
	s.mu.Lock()
	atomic.AddInt64(&s.n, 1)
	s.mu.Unlock()
}

func (s *S) Set() {
	s.mu.Lock()
	s.mu.Unlock()
	s.n = 1
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analysistest.Run(t, dir, diagOnly(onlyAtomics), "p")
}

func TestErrgroupHearing(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"golang.org/x/sync/errgroup/errgroup.go": `package errgroup

import "context"

type Group struct{}

func WithContext(ctx context.Context) (*Group, context.Context) {
	return &Group{}, ctx
}

func (g *Group) Go(f func() error)    {}
func (g *Group) TryGo(f func() error) bool { return true }
func (g *Group) Wait() error          { return nil }
func (g *Group) SetLimit(n int)       {}
`,
		"p/p.go": `package p

import (
	"context"
	"golang.org/x/sync/errgroup"
)

func UnrelatedErrgroupWaitRace() int {
	var g errgroup.Group
	g.Go(func() error { return nil })
	ch := make(chan struct{})
	x := 0
	go func() {
		x = 1
		close(ch)
	}()
	_ = g.Wait()
	return x // want ` + "`" + `x is read here and written` + "`" + `
}

func UnrelatedWithContextWaitRace(ctx context.Context) int {
	g, _ := errgroup.WithContext(ctx)
	g.Go(func() error { return nil })
	ch := make(chan struct{})
	x := 0
	go func() {
		x = 1
		close(ch)
	}()
	_ = g.Wait()
	return x // want ` + "`" + `x is read here and written` + "`" + `
}

func SameErrgroupWaitNoRace() int {
	var g errgroup.Group
	x := 0
	g.Go(func() error {
		x = 1
		return nil
	})
	_ = g.Wait()
	return x
}

func SameWithContextWaitNoRace(ctx context.Context) int {
	g, _ := errgroup.WithContext(ctx)
	x := 0
	g.Go(func() error {
		x = 1
		return nil
	})
	_ = g.Wait()
	return x
}

func RelayThroughErrgroupNoRace() int {
	var g errgroup.Group
	ch := make(chan struct{})
	x := 0
	go func() {
		x = 1
		close(ch)
	}()
	g.Go(func() error {
		<-ch
		return nil
	})
	_ = g.Wait()
	return x
}

func ErrgroupWaitCancelsContextNoRace() int {
	g, ctx := errgroup.WithContext(context.Background())
	x := 0
	go func() {
		x = 1
		_ = g.Wait()
	}()
	<-ctx.Done()
	return x
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analysistest.Run(t, dir, diagOnly(races.Analyzer), "p")
}

func TestSemaphoreHearing(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"golang.org/x/sync/semaphore/semaphore.go": `package semaphore

import "context"

type Weighted struct{}

func NewWeighted(n int64) *Weighted               { return &Weighted{} }
func (s *Weighted) Acquire(ctx context.Context, n int64) error { return nil }
func (s *Weighted) TryAcquire(n int64) bool       { return true }
func (s *Weighted) Release(n int64)               {}
`,
		"p/p.go": `package p

import (
	"context"
	"golang.org/x/sync/semaphore"
)

func UnrelatedSemaphoreAcquireRace() int {
	sem := semaphore.NewWeighted(1)
	ch := make(chan struct{})
	x := 0
	go func() {
		x = 1
		close(ch)
	}()
	_ = sem.Acquire(context.Background(), 1)
	return x // want ` + "`" + `x is read here and written` + "`" + `
}

func SameSemaphoreSyncNoRace(ctx context.Context) int {
	sem := semaphore.NewWeighted(1)
	_ = sem.Acquire(ctx, 1)
	x := 0
	go func() {
		x = 1
		sem.Release(1)
	}()
	_ = sem.Acquire(ctx, 1)
	return x
}

func SemaphoreAcquireCancelSyncNoRace() int {
	ctx, cancel := context.WithCancel(context.Background())
	sem := semaphore.NewWeighted(1)
	_ = sem.Acquire(context.Background(), 1)
	x := 0
	go func() {
		x = 1
		cancel()
	}()
	_ = sem.Acquire(ctx, 1)
	return x
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analysistest.Run(t, dir, diagOnly(races.Analyzer), "p")
}

// TestCallbackResolutionCycles checks that self-referential slice literals and
// cyclic struct callback fields terminate instead of overflowing the stack.
func TestCallbackResolutionCycles(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

func SwapSliceLiteral(a, b func()) {
	fns := []func(){a, b}
	fns[0], fns[1] = fns[1], fns[0]
	for _, fn := range fns {
		go fn()
	}
}

func SelfAssignSliceLiteral(a func()) {
	fns := []func(){a}
	fns[0] = fns[0]
	go fns[0]()
}

type holder struct {
	fn func()
}

func CyclicStructField() {
	var a, b holder
	a.fn = b.fn
	b.fn = a.fn
	go a.fn()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analysistest.Run(t, dir, diagOnly(races.Analyzer), "p")
}

// TestFactsOnlyParity verifies that FactsOnly mode exports identical
// RaceSummary and AtomicFields facts as full analysis, including relayed
// goroutine release signals, reassigned mutex fields, and field ordering.
func TestFactsOnlyParity(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"context"
	"sync"
	"sync/atomic"
)

func Relay(x *int) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		*x = 1
	}()
	wg.Wait()
	cancel()
	_ = ctx
}

type S struct {
	mu *sync.Mutex
	Z  int64
	A  int64
}

func (s *S) Swap() { s.mu = new(sync.Mutex) }

func (s *S) Inc() {
	s.mu.Lock()
	atomic.AddInt64(&s.Z, 1)
	atomic.AddInt64(&s.A, 1)
	s.mu.Unlock()
}

func (s *S) Set() {
	s.mu.Lock()
	s.mu.Unlock()
	s.Z = 1
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	extractFacts := func(cfg races.Config) (map[string][]byte, map[string][]byte) {
		res := analysistest.Run(discard{t}, dir, races.NewAnalyzer(cfg), "p")
		if len(res) != 1 {
			t.Fatalf("expected 1 result, got %d", len(res))
		}
		objFacts := make(map[string][]byte)
		for _, of := range res[0].Pass.AllObjectFacts() {
			if of.Object.Pkg() != res[0].Pass.Pkg {
				continue
			}
			b, err := facts.Encode(of.Fact)
			if err != nil {
				t.Fatal(err)
			}
			objFacts[of.Object.Name()+"/"+reflect.TypeOf(of.Fact).String()] = b
		}
		pkgFacts := make(map[string][]byte)
		for _, pf := range res[0].Pass.AllPackageFacts() {
			if pf.Package != res[0].Pass.Pkg {
				continue
			}
			b, err := facts.Encode(pf.Fact)
			if err != nil {
				t.Fatal(err)
			}
			pkgFacts[reflect.TypeOf(pf.Fact).String()] = b
		}
		return objFacts, pkgFacts
	}

	configs := []struct {
		name string
		cfg  races.Config
	}{
		{"all", races.Config{}},
		{"atomics-only", races.Config{Rules: map[string]bool{report.RuleMixedAtomic: true}}},
		{"goroutines-only", races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}}},
	}
	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			fullObj, fullPkg := extractFacts(tc.cfg)
			depCfg := tc.cfg
			depCfg.FactsOnly = true
			depObj, depPkg := extractFacts(depCfg)
			if !reflect.DeepEqual(fullObj, depObj) {
				t.Errorf("object facts differ:\nfull=%v\ndep =%v", fullObj, depObj)
			}
			if !reflect.DeepEqual(fullPkg, depPkg) {
				t.Errorf("package facts differ:\nfull=%v\ndep =%v", fullPkg, depPkg)
			}
		})
	}
}

// discard hides the "no diagnostic was reported" errors of a run whose
// diagnostics the test checks itself.
type discard struct{ *testing.T }

func (discard) Errorf(string, ...any) {}

func TestTestFatalRule(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"helper/helper.go": `package helper

import (
	"sync"
	"testing"
)

func Maybe(async bool, f func()) {
	if async {
		var wg sync.WaitGroup
		wg.Go(f)
		wg.Wait()
		return
	}
	f()
}

func Die(t *testing.T) {
	t.FailNow()
}
`,
		"p/p_test.go": `package p

import (
	"helper"
	"sync"
	"testing"
)

func TestCrossPkgConditionalCallbackSafe(t *testing.T) {
	helper.Maybe(false, func() {
		t.Fatal("runs synchronously")
	})
}

func TestCrossPkgUnconditionalDieInWGGo(t *testing.T) {
	var wg sync.WaitGroup
	wg.Go(func() {
		helper.Die(t) // want ` + "`" + `t calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
	})
	wg.Wait()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{IncludeTests: true})
	analysistest.Run(t, dir, diagOnly(a), "p")

	// With test-fatal-in-goroutine disabled, a conditional call to an
	// unconditional fatal helper must not falsely trigger test-use-after-end.
	dir2, cleanup2, err := analysistest.WriteFiles(map[string]string{
		"q/q_test.go": `package q

import "testing"

func failNow(t *testing.T) { t.FailNow() }

func TestConditionalFatalHelperNoUseAfterEnd(t *testing.T) {
	n := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		if n > 0 {
			failNow(t)
		}
	}()
	select {
	case <-done:
	default:
	}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup2()
	onlyEnd := races.NewAnalyzer(races.Config{
		IncludeTests: true,
		Rules:        map[string]bool{report.RuleTestEnd: true},
	})
	analysistest.Run(t, dir2, diagOnly(onlyEnd), "q")
}
