package races_test

import (
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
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
	t.Parallel()
	analyzertest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/positives")
}

// TestTraps checks code that looks like a race and is not: no
// diagnostics.
func TestTraps(t *testing.T) {
	t.Parallel()
	analyzertest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/traps", "races/idle")
}

// TestDerivedEffects checks the effects of the standard library that
// the analysis finds in the source of the library. The models are off.
func TestDerivedEffects(t *testing.T) {
	races.SetModelsOff(true)
	defer races.SetModelsOff(false)
	analyzertest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/derived", "races/traps")
}

func TestMixedAtomic(t *testing.T) {
	analyzertest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/atomics")
}

func TestCrossPkg(t *testing.T) {
	analyzertest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/crosspkg/caller")
}

// TestIncludeTests checks that test files are skipped by default.
func TestIncludeTests(t *testing.T) {
	t.Parallel()
	analyzertest.Run(t, testdata(t), diagOnly(races.NewAnalyzer(races.Config{IncludeTests: true})), "races/tests")

	for _, r := range analyzertest.Run(discard{t}, testdata(t), diagOnly(races.Analyzer), "races/tests") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics without IncludeTests, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

// TestRuleFilter checks that disabled rules emit no diagnostics and that
// enabling only mixed-atomic-access still works on races/atomics.
func TestRuleFilter(t *testing.T) {
	t.Parallel()
	noAtomics := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	for _, r := range analyzertest.Run(discard{t}, testdata(t), diagOnly(noAtomics), "races/atomics") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics with mixed-atomic-access disabled, want 0", r.Pass.Pkg.Path(), n)
		}
	}

	onlyAtomics := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleMixedAtomic: true}})
	analyzertest.Run(t, testdata(t), diagOnly(onlyAtomics), "races/atomics")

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
	analyzertest.Run(t, dir, diagOnly(onlyAtomics), "p")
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

// A group with a context cancels the context when a goroutine fails.
func ErrgroupFailureCancelsContextNoRace(ctx context.Context, fail error) int {
	g, ctx := errgroup.WithContext(ctx)
	x := 0
	g.Go(func() error {
		x = 1
		return fail
	})
	<-ctx.Done()
	return x
}

// A group without a context signals only through Wait.
func ErrgroupWithoutContextRace(ctx context.Context, fail error) int {
	var g errgroup.Group
	x := 0
	g.Go(func() error {
		x = 1
		return fail
	})
	<-ctx.Done()
	y := x // want ` + "`" + `x is read here and written` + "`" + `
	_ = g.Wait()
	return y
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, diagOnly(races.Analyzer), "p")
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
	analyzertest.Run(t, dir, diagOnly(races.Analyzer), "p")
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
	analyzertest.Run(t, dir, diagOnly(races.Analyzer), "p")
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

type Box struct {
	mu  sync.Mutex
	cur *Item
}

type Item struct {
	Taken int64
	Phi   int64
	Under int64
}

// Take owns the item that it takes out of the box, so the write is no evidence.
func (b *Box) Take() {
	b.mu.Lock()
	it := b.cur
	b.cur = nil
	b.mu.Unlock()
	it.Taken = 1
}

func MaybeNew(ok bool, it *Item) {
	if ok {
		it = &Item{}
	}
	it.Phi = 1
}

func (b *Box) Locked() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cur.Under = 1
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	extractFacts := func(cfg races.Config) (map[string][]byte, map[string][]byte) {
		res := analyzertest.Run(discard{t}, dir, races.NewAnalyzer(cfg), "p")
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
	t.Parallel()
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
	analyzertest.Run(t, dir, diagOnly(a), "p")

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
	analyzertest.Run(t, dir2, diagOnly(onlyEnd), "q")
}

func TestDoubleClose(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import "os"

type StableHolder struct {
	ch chan int
}

func NewStableHolder() *StableHolder {
	return &StableHolder{ch: make(chan int)}
}

type ReassignedHolder struct {
	ch chan int
}

func (r *ReassignedHolder) Reset() {
	r.ch = make(chan int)
}

// --- Positives ---

func DirectDoubleClose() {
	ch := make(chan int)
	close(ch)
	close(ch) // want ` + "`" + `channel chan int is closed again here after already being closed` + "`" + `
}

func DeferAndExplicitClose(cond bool) int {
	ch := make(chan int)
	defer close(ch)
	if cond {
		close(ch) // want ` + "`" + `channel chan int is closed here and again by deferred close` + "`" + `
		return 1
	}
	return 2
}

func DeferAndExplicitCloseMultiReturn(a, b bool) int {
	ch := make(chan int)
	defer close(ch)
	close(ch) // want ` + "`" + `channel chan int is closed here and again by deferred close` + "`" + `
	if a {
		return 1
	}
	if b {
		return 2
	}
	return 3
}

func DuplicateDeferClose(a, b bool) int {
	ch := make(chan int)
	defer close(ch)
	defer close(ch) // want ` + "`" + `channel chan int has a duplicate deferred close here` + "`" + `
	if a {
		return 1
	}
	if b {
		return 2
	}
	return 3
}

func CapturedChanDeferAndExplicitClose(cond bool) int {
	ch := make(chan int)
	go func() { <-ch }()
	defer close(ch)
	if cond {
		close(ch) // want ` + "`" + `channel ch is closed here and again by deferred close` + "`" + `
		return 1
	}
	return 2
}

func ParamDoubleClose(ch chan int) {
	close(ch)
	close(ch) // want ` + "`" + `channel ch is closed again here after already being closed` + "`" + `
}

func (s *StableHolder) StableFieldDoubleClose() {
	close(s.ch)
	close(s.ch) // want ` + "`" + `channel s\.ch is closed again here after already being closed` + "`" + `
}

func SendOnlyConversionDoubleClose() {
	ch := make(chan int)
	var sc chan<- int = ch
	close(ch)
	close(sc) // want ` + "`" + `channel chan int is closed again here after already being closed` + "`" + `
}

// --- Traps ---

func EarlyReturnWithoutDeferSafe(cond bool) {
	ch := make(chan int)
	if cond {
		close(ch)
		return
	}
	close(ch)
}

func BoolFlagGuardedCloseSafe(cond bool) {
	ch := make(chan int)
	closed := false
	if cond {
		close(ch)
		closed = true
	}
	if !closed {
		close(ch)
	}
}

func ReassignedLocalChanSafe() {
	ch := make(chan int)
	close(ch)
	ch = make(chan int)
	close(ch)
}

func ReassignedCapturedChanSafe() {
	ch := make(chan int)
	go func() { <-ch }()
	close(ch)
	ch = make(chan int)
	close(ch)
}

func (r *ReassignedHolder) ReassignedFieldSafe() {
	close(r.ch)
	r.Reset()
	close(r.ch)
}

func DeferAfterEarlyCloseSafe(cond bool) {
	ch := make(chan int)
	if cond {
		close(ch)
		return
	}
	defer close(ch)
}

func RecoverSwallowsDoubleCloseSafe(ch chan int) {
	defer func() { _ = recover() }()
	close(ch)
	close(ch)
}

const constFalse = false

func UnreachableSecondCloseSafe() {
	ch := make(chan int)
	close(ch)
	if constFalse {
		close(ch)
	}
}

func AfterOsExitSafe() {
	ch := make(chan int)
	defer close(ch)
	close(ch)
	os.Exit(1)
}

func ConditionalDeferSafe(cond bool) {
	ch := make(chan int)
	if cond {
		defer close(ch)
		return
	}
	close(ch)
}

func LoopFreshChanSafe() {
	for i := 0; i < 2; i++ {
		ch := make(chan int)
		close(ch)
	}
}

func ClosureSoleStoreSafe() {
	var ch chan int
	reset := func() { ch = make(chan int) }
	reset()
	close(ch)
	reset()
	close(ch)
}

func ClosureSetterSafe(a, b chan int) {
	var ch chan int
	set := func(c chan int) { ch = c }
	set(a)
	close(ch)
	set(b)
	close(ch)
}

func renewChan(p *chan int) { *p = make(chan int) }

var globalCh = make(chan int)

func WholeStructCopySafe(h *StableHolder) {
	close(h.ch)
	*h = *NewStableHolder()
	close(h.ch)
}

func AddressTakenFieldSafe(h *StableHolder) {
	close(h.ch)
	renewChan(&h.ch)
	close(h.ch)
}

func AddressTakenGlobalSafe() {
	close(globalCh)
	renewChan(&globalCh)
	close(globalCh)
}

type MapItem struct{ done chan struct{} }

func DistinctMapElementsSafe(m map[string]*MapItem) {
	for _, a := range m {
		for _, b := range m {
			if a != b {
				close(a.done)
				close(b.done)
			}
		}
	}
}

type PtrOuter struct{ p *StableHolder }

func (o *PtrOuter) ReassignedPtrBaseSafe() {
	close(o.p.ch)
	o.p = NewStableHolder()
	close(o.p.ch)
}

func swallowPanic() { _ = recover() }

func RecoverNamedDeferSafe(ch chan int) {
	defer swallowPanic()
	close(ch)
	close(ch)
}

func CloseNilChanSafe() {
	var ch chan int
	if constFalse {
		close(ch)
		close(ch)
	}
}

func LoopPhiChanSafe(n int) {
	ch := make(chan int)
	for i := 0; i < n; i++ {
		close(ch)
		ch = make(chan int)
	}
	close(ch)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	onlyDC := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleDoubleClose: true},
	})
	analyzertest.Run(t, dir, diagOnly(onlyDC), "p")
}

func TestWGAddAfterGo(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import "sync"

func doneHelper(wg *sync.WaitGroup) {
	defer wg.Done()
}

func addHelper(wg *sync.WaitGroup) {
	wg.Add(1)
	defer wg.Done()
}

// --- Positives ---

func DeferDoneBeforeAdd() {
	var wg sync.WaitGroup
	go func() {
		defer wg.Done()
	}()
	wg.Add(1) // want ` + "`" + `wg\.Add is called here after the goroutine` + "`" + `
	wg.Wait()
}

func DirectDoneBeforeAdd() {
	var wg sync.WaitGroup
	go func() {
		wg.Done()
	}()
	wg.Add(1) // want ` + "`" + `wg\.Add is called here after the goroutine` + "`" + `
	wg.Wait()
}

func LoopGoThenAdd(n int) {
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
		}()
		wg.Add(1) // want ` + "`" + `wg\.Add is called here after the goroutine` + "`" + `
	}
	wg.Wait()
}

func NegativeDeltaBeforeAdd() {
	var wg sync.WaitGroup
	go func() {
		defer wg.Add(-1)
	}()
	wg.Add(1) // want ` + "`" + `wg\.Add is called here after the goroutine` + "`" + `
	wg.Wait()
}

func HelperDoneBeforeAdd() {
	var wg sync.WaitGroup
	go func() {
		doneHelper(&wg)
	}()
	wg.Add(1) // want ` + "`" + `wg\.Add is called here after the goroutine` + "`" + `
	wg.Wait()
}

func HelperAddInGoroutine() {
	var wg sync.WaitGroup
	go func() {
		addHelper(&wg)
	}()
	wg.Wait() // want ` + "`" + `wg\.Add is called at .* in the goroutine` + "`" + `
}

func DeferWaitWithAddInGoroutine() {
	var wg sync.WaitGroup
	go func() {
		wg.Add(1)
		defer wg.Done()
	}()
	defer wg.Wait() // want ` + "`" + `wg\.Add is called at .* in the goroutine` + "`" + `
}

// --- Traps ---

func DeferDoneBeforeChannelRecvSafe() {
	var wg sync.WaitGroup
	start := make(chan struct{})
	go func() {
		defer wg.Done()
		<-start
	}()
	wg.Add(1)
	close(start)
	wg.Wait()
}

func NormalAddBeforeGoSafe() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
	}()
	wg.Wait()
}

func TwoGoroutinesWithPriorAddSafe() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
	}()
	wg.Wait()
}

func ChannelOrdersAddBeforeDoneSafe() {
	var wg sync.WaitGroup
	start := make(chan struct{})
	go func() {
		<-start
		defer wg.Done()
	}()
	wg.Add(1)
	close(start)
	wg.Wait()
}

func ConditionalPriorAddSafe(c bool) {
	var wg sync.WaitGroup
	if c {
		wg.Add(1)
	}
	go func() {
		defer wg.Done()
	}()
	wg.Add(1)
	wg.Wait()
}

func StarterHelperAddSafe() {
	var wg sync.WaitGroup
	addHelper(&wg)
	go func() {
		defer wg.Done()
	}()
	wg.Add(1)
	wg.Wait()
}

func LoopPreAddSafe(n int) {
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
		}()
	}
	wg.Wait()
}

func LoopPriorAddBeforeGoSafe(n int) {
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
	}
	go func() {
		defer wg.Done()
	}()
	wg.Add(1)
	wg.Wait()
}

func LockGatedFirstAddThenSecondAddSafe() {
	var wg sync.WaitGroup
	var mu sync.Mutex
	mu.Lock()
	go func() {
		mu.Lock()
		mu.Unlock()
		wg.Done()
	}()
	wg.Add(1)
	mu.Unlock()
	wg.Add(1)
	go func() {
		defer wg.Done()
	}()
	wg.Wait()
}

func SyncClosureAddHelperSafe() {
	var wg sync.WaitGroup
	func() { addHelper(&wg) }()
	go func() {
		wg.Add(1)
		wg.Done()
		wg.Done()
	}()
	wg.Wait()
}

func SyncClosureDirectAddSafe() {
	var wg sync.WaitGroup
	func() { wg.Add(1) }()
	go func() {
		wg.Add(1)
		wg.Done()
		wg.Done()
	}()
	wg.Wait()
}

type wgPtr *sync.WaitGroup

func ConvertedPointerPriorAddSafe() {
	var wg sync.WaitGroup
	var p wgPtr = &wg
	(*sync.WaitGroup)(p).Add(1)
	go func() {
		defer wg.Done()
	}()
	wg.Add(1)
	wg.Wait()
}

func StarterNegativeAddSafe() {
	var wg sync.WaitGroup
	go func() {
		wg.Done()
	}()
	wg.Add(-1)
	wg.Wait()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{
			report.RuleWGAddInGoroutine: true,
			report.RuleWGAddAfterGo:     true,
		},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")

	// Verify each WaitGroup rule works independently when enabled alone.
	t.Run("only_wg_add_after_go", func(t *testing.T) {
		d, clean, err := analysistest.WriteFiles(map[string]string{
			"p/p.go": `package p

import "sync"

func Both() {
	var wg1 sync.WaitGroup
	go func() { defer wg1.Done() }()
	wg1.Add(1) // want ` + "`" + `wg1\.Add is called here after the goroutine` + "`" + `
	wg1.Wait()

	var wg2 sync.WaitGroup
	go func() {
		wg2.Add(1)
		defer wg2.Done()
	}()
	wg2.Wait()
}
`,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer clean()
		onlyAfter := races.NewAnalyzer(races.Config{
			Rules: map[string]bool{report.RuleWGAddAfterGo: true},
		})
		analyzertest.Run(t, d, diagOnly(onlyAfter), "p")
	})

	t.Run("only_wg_add_in_goroutine", func(t *testing.T) {
		d, clean, err := analysistest.WriteFiles(map[string]string{
			"p/p.go": `package p

import "sync"

func Both() {
	var wg1 sync.WaitGroup
	go func() { defer wg1.Done() }()
	wg1.Add(1)
	wg1.Wait()

	var wg2 sync.WaitGroup
	go func() {
		wg2.Add(1)
		defer wg2.Done()
	}()
	wg2.Wait() // want ` + "`" + `wg2\.Add is called at .* in the goroutine` + "`" + `
}
`,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer clean()
		onlyIn := races.NewAnalyzer(races.Config{
			Rules: map[string]bool{report.RuleWGAddInGoroutine: true},
		})
		analyzertest.Run(t, d, diagOnly(onlyIn), "p")
	})
}

func TestSendAfterCloseAndDeferBranchDoubleClose(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"os"
	"runtime"
	"testing"
)

type stableHolder struct {
	ch chan int
}

type holder struct {
	ch chan int
}

func (h *holder) reset() {
	h.ch = make(chan int, 1)
}

// --- send-after-close positives ---

func DirectSendAfterClose() {
	ch := make(chan int, 1)
	close(ch)
	ch <- 1 // want ` + "`" + `channel .* is sent on here after already being closed` + "`" + `
}

func ConditionalSendAfterClose(x bool) {
	ch := make(chan int, 1)
	close(ch)
	if x {
		ch <- 1 // want ` + "`" + `channel .* is sent on here after already being closed` + "`" + `
	}
}

func SelectSendAfterClose() {
	ch := make(chan int, 1)
	close(ch)
	select {
	case ch <- 1: // want ` + "`" + `channel .* is sent on here after already being closed` + "`" + `
	default:
	}
}

func FieldSendAfterClose(h *stableHolder) {
	close(h.ch)
	h.ch <- 1 // want ` + "`" + `channel h\.ch is sent on here after already being closed` + "`" + `
}

// --- double-close expanded Case 3 positives ---

func DeferCloseAndConditionalDirectClose(x bool) {
	ch := make(chan int)
	defer close(ch)
	if x {
		close(ch) // want ` + "`" + `channel .* is closed here and again by deferred close` + "`" + `
	}
}

func DeferCloseAndConditionalFieldClose(h *stableHolder, x bool) {
	defer close(h.ch)
	if x {
		close(h.ch) // want ` + "`" + `channel h\.ch is closed here and again by deferred close` + "`" + `
	}
}

func DeferCloseAndPanicBranch(x bool) {
	ch := make(chan int)
	defer close(ch)
	if x {
		close(ch) // want ` + "`" + `channel .* is closed here and again by deferred close` + "`" + `
		panic("boom")
	}
}

func DeferCloseAndGoexitBranch(x bool) {
	ch := make(chan int)
	defer close(ch)
	if x {
		close(ch) // want ` + "`" + `channel .* is closed here and again by deferred close` + "`" + `
		runtime.Goexit()
	}
}

func DeferCloseAndTestFatalBranch(t *testing.T, x bool) {
	ch := make(chan int)
	defer close(ch)
	if x {
		close(ch) // want ` + "`" + `channel .* is closed here and again by deferred close` + "`" + `
		t.Fatal("boom")
	}
}

const alwaysExit = true

func DeferCloseConstBranchExitSafe() {
	ch := make(chan int)
	defer close(ch)
	close(ch)
	if alwaysExit {
		os.Exit(1)
	}
}

func CloseThenDeferCloseAndPanic() {
	ch := make(chan int)
	close(ch) // want ` + "`" + `channel .* is closed here and again by deferred close` + "`" + `
	defer close(ch)
	panic("boom")
}

func DeferCloseAndBlockingSelectForeverSafe(in, done chan int) {
	ch := make(chan int)
	defer close(ch)
	close(ch)
	for {
		select {
		case <-in:
		case <-done:
		}
	}
}

func DeferCloseAndEmptySelectSafe() {
	ch := make(chan int)
	defer close(ch)
	close(ch)
	select {}
}

func dieExit() {
	os.Exit(1)
}

func DeferCloseAndDieWrapperSafe() {
	ch := make(chan int)
	defer close(ch)
	close(ch)
	dieExit()
}

// --- Traps (must stay silent) ---

func SendBeforeCloseSafe() {
	ch := make(chan int, 1)
	ch <- 1
	close(ch)
}

func DeferCloseThenSendSafe() {
	ch := make(chan int, 1)
	defer close(ch)
	ch <- 1
}

func DisjointCloseAndSendSafe(x bool) {
	ch := make(chan int, 1)
	if x {
		close(ch)
	}
	if !x {
		ch <- 1
	}
}

func ReassignedLocalChanSendSafe() {
	ch := make(chan int, 1)
	close(ch)
	ch = make(chan int, 1)
	ch <- 1
}

func NilLocalChanSelectSendSafe() {
	ch := make(chan int, 1)
	close(ch)
	ch = nil
	select {
	case ch <- 1:
	default:
	}
}

func ReassignedFieldChanSendSafe(h *holder) {
	close(h.ch)
	h.ch = make(chan int, 1)
	h.ch <- 1
}

func ResetFieldChanSendSafe(h *holder) {
	close(h.ch)
	h.reset()
	h.ch <- 1
}

func RecoverSendAfterCloseSafe() {
	defer func() { _ = recover() }()
	ch := make(chan int, 1)
	close(ch)
	ch <- 1
}

func ExitBeforeSendSafe() {
	ch := make(chan int, 1)
	close(ch)
	os.Exit(1)
	ch <- 1
}

func DeferCloseBranchExitsSafe(x bool) {
	ch := make(chan int)
	defer close(ch)
	if x {
		close(ch)
		os.Exit(1)
	}
}

func DeferCloseBranchExitBeforeCloseSafe(x bool) {
	ch := make(chan int)
	defer close(ch)
	if x {
		os.Exit(1)
		close(ch)
	}
}

func DeferCloseFieldReassignedBeforeBranchCloseSafe(h *holder, x bool) {
	defer close(h.ch)
	if x {
		h.ch = make(chan int)
		close(h.ch)
	}
}

func LoopReassignedChanSendSafe(n int) {
	ch := make(chan int, 1)
	for i := 0; i < n; i++ {
		ch <- i
		close(ch)
		ch = make(chan int, 1)
	}
	close(ch)
}

func IndexedChansSafe(chs []chan int) {
	close(chs[0])
	chs[1] <- 1
}

func NilChanSendAfterCloseSafe() {
	var ch chan int
	close(ch)
	ch <- 1
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{
			report.RuleDoubleClose:    true,
			report.RuleSendAfterClose: true,
		},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestFieldWaitGroupRaces(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import "sync"

// --- Positives ---

type AddInGoSrv struct {
	wg sync.WaitGroup
}

func (s *AddInGoSrv) Start() {
	go func() {
		s.wg.Add(1)
		defer s.wg.Done()
	}()
	s.wg.Wait() // want ` + "`" + `s\.wg\.Add is called at .* in the goroutine` + "`" + `
}

type AddAfterGoSrv struct {
	wg sync.WaitGroup
}

func (s *AddAfterGoSrv) Start() {
	go func() {
		defer s.wg.Done()
	}()
	s.wg.Add(1) // want ` + "`" + `s\.wg\.Add is called here after the goroutine` + "`" + `
	s.wg.Wait()
}

type LoopAddAfterGoSrv struct {
	wg sync.WaitGroup
}

func (s *LoopAddAfterGoSrv) Start(n int) {
	for i := 0; i < n; i++ {
		go func() {
			defer s.wg.Done()
		}()
		s.wg.Add(1) // want ` + "`" + `s\.wg\.Add is called here after the goroutine` + "`" + `
	}
	s.wg.Wait()
}

// --- Traps (must stay silent) ---

type NormalSrv struct {
	wg sync.WaitGroup
}

func (s *NormalSrv) Start() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
	}()
	s.wg.Wait()
}

type PreAddedSrv struct {
	wg sync.WaitGroup
}

func (s *PreAddedSrv) Init() {
	s.wg.Add(1)
}

func (s *PreAddedSrv) Start() {
	go func() {
		s.wg.Add(1)
		s.wg.Done()
		s.wg.Done()
	}()
	s.wg.Wait()
}

type PreAddedAfterGoSrv struct {
	wg sync.WaitGroup
}

func (s *PreAddedAfterGoSrv) Init() {
	s.wg.Add(1)
}

func (s *PreAddedAfterGoSrv) Start() {
	go func() {
		defer s.wg.Done()
	}()
	s.wg.Add(1)
	s.wg.Wait()
}

type ExportedWGSrv struct {
	WG sync.WaitGroup
}

func (s *ExportedWGSrv) Start() {
	go func() {
		s.WG.Add(1)
		defer s.WG.Done()
	}()
	s.WG.Wait()
}

type EscapedWGSrv struct {
	wg sync.WaitGroup
}

func addExternal(wg *sync.WaitGroup) {
	wg.Add(1)
}

func (s *EscapedWGSrv) Start() {
	addExternal(&s.wg)
	go func() {
		defer s.wg.Done()
	}()
	s.wg.Add(1)
	s.wg.Wait()
}

type ChannelGatedSrv struct {
	wg sync.WaitGroup
}

func (s *ChannelGatedSrv) Start() {
	start := make(chan struct{})
	go func() {
		<-start
		defer s.wg.Done()
	}()
	s.wg.Add(1)
	close(start)
	s.wg.Wait()
}

type AnonNestedSrv struct {
	st struct {
		wg sync.WaitGroup
	}
}

func addAnonNested(p *struct{ wg sync.WaitGroup }) {
	p.wg.Add(1)
}

func (s *AnonNestedSrv) Start() {
	addAnonNested(&s.st)
	go func() {
		s.st.wg.Done()
	}()
	s.st.wg.Add(1)
}

type PrimeOnOtherBranchSrv struct {
	wg sync.WaitGroup
}

func (s *PrimeOnOtherBranchSrv) Do(prime bool) {
	if prime {
		s.wg.Add(100)
		return
	}
	go func() {
		s.wg.Done()
	}()
	s.wg.Add(1)
}

type NamedMethodAddSrv struct {
	wg sync.WaitGroup
}

func (s *NamedMethodAddSrv) work() {
	s.wg.Add(1)
	defer s.wg.Done()
}

func (s *NamedMethodAddSrv) Start() {
	go s.work()
	s.wg.Wait() // want ` + "`" + `s\.wg\.Add is called at .* in the goroutine that starts at .* and s\.wg\.Wait can run here before Add` + "`" + `
}

type NamedFuncAddSrv struct {
	wg sync.WaitGroup
}

func runNamedWorker(s *NamedFuncAddSrv) {
	s.wg.Add(1)
	defer s.wg.Done()
}

func (s *NamedFuncAddSrv) Start() {
	go runNamedWorker(s)
	s.wg.Wait() // want ` + "`" + `s\.wg\.Add is called at .* in the goroutine that starts at .* and s\.wg\.Wait can run here before Add` + "`" + `
}

// Safe: method is also called synchronously, so it may prime the WaitGroup.
type SyncAndGoMethodSrv struct {
	wg sync.WaitGroup
}

func (s *SyncAndGoMethodSrv) work() {
	s.wg.Add(1)
	defer s.wg.Done()
}

func (s *SyncAndGoMethodSrv) Start() {
	s.work()
	go s.work()
	s.wg.Wait()
}

// Safe: exported method could be called synchronously by another package.
type ExportedMethodSrv struct {
	wg sync.WaitGroup
}

func (s *ExportedMethodSrv) Work() {
	s.wg.Add(1)
	defer s.wg.Done()
}

func (s *ExportedMethodSrv) Start() {
	go s.Work()
	s.wg.Wait()
}

// Safe: unexported method dispatched through a package-local interface.
type localWorker interface {
	runWork()
}

type IfaceMethodSrv struct {
	wg sync.WaitGroup
}

func (s *IfaceMethodSrv) runWork() {
	s.wg.Add(1)
	defer s.wg.Done()
}

func (s *IfaceMethodSrv) Start() {
	var w localWorker = s
	w.runWork()
	go s.runWork()
	s.wg.Wait()
}

// Safe: method value called synchronously.
type MethodValSrv struct {
	wg sync.WaitGroup
}

func (s *MethodValSrv) mvWork() {
	s.wg.Add(1)
}

func (s *MethodValSrv) Start() {
	f := s.mvWork
	f()
	go s.mvWork()
	s.wg.Wait()
}

// Safe: method expression called synchronously.
type MethodExprSrv struct {
	wg sync.WaitGroup
}

func (s *MethodExprSrv) meWork() {
	s.wg.Add(1)
}

func (s *MethodExprSrv) Start() {
	f := (*MethodExprSrv).meWork
	f(s)
	go s.meWork()
	s.wg.Wait()
}

// Safe: referenced in global initializer.
type GlobalInitSrv struct {
	wg sync.WaitGroup
}

func initGlobalWorker(s *GlobalInitSrv) {
	s.wg.Add(1)
}

var globalHook = initGlobalWorker

func (s *GlobalInitSrv) Start() {
	globalHook(s)
	go initGlobalWorker(s)
	s.wg.Wait()
}

// Safe: dispatched via type assertion on any.
type AssertIfaceSrv struct {
	wg sync.WaitGroup
}

func (s *AssertIfaceSrv) assertWork() {
	s.wg.Add(1)
}

func callViaAssert(x any) {
	x.(interface{ assertWork() }).assertWork()
}

func (s *AssertIfaceSrv) Start() {
	callViaAssert(s)
	go s.assertWork()
	s.wg.Wait()
}

// Safe: dispatched via type-parameter constraint.
type ConstraintIface interface {
	constraintWork()
}

type ConstraintSrv struct {
	wg sync.WaitGroup
}

func (s *ConstraintSrv) constraintWork() {
	s.wg.Add(1)
}

func callViaConstraint[T ConstraintIface](t T) {
	t.constraintWork()
}

func (s *ConstraintSrv) Start() {
	callViaConstraint(s)
	go s.constraintWork()
	s.wg.Wait()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{
			report.RuleWGAddInGoroutine: true,
			report.RuleWGAddAfterGo:     true,
		},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestTestFatalExpanded(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func helperGoFailNow(t *testing.T) {
	go t.FailNow() // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
}

func TestDirectGoFatal(t *testing.T) {
	go t.Fatal("boom") // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
}

func TestDirectGoFailNow(t *testing.T) {
	go t.FailNow() // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
}

func TestDirectGoSkip(t *testing.T) {
	go t.Skip("skip") // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
}

func TestWGGoFailNow(t *testing.T) {
	var wg sync.WaitGroup
	wg.Go(t.FailNow) // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
	wg.Wait()
}

func TestAfterFuncFailNow(t *testing.T) {
	time.AfterFunc(time.Millisecond, t.FailNow) // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
}

func TestHelperGoFailNow(t *testing.T) {
	helperGoFailNow(t)
}

func TestNestedGoFailNow(t *testing.T) {
	go func() {
		go t.FailNow() // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
	}()
}

func TestBoundVarGoFailNow(t *testing.T) {
	f := t.FailNow
	go f() // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
}

func FuzzFatalInGoroutine(f *testing.F) {
	f.Fuzz(func(t *testing.T, s string) {
		var wg sync.WaitGroup
		wg.Go(func() {
			t.Fatal(s) // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
		})
		wg.Wait()
	})
}

func TestCleanupGoroutineFatal(t *testing.T) {
	t.Cleanup(func() {
		var wg sync.WaitGroup
		wg.Go(func() {
			t.Fatal("in cleanup goroutine") // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
		})
		wg.Wait()
	})
}

func TestSynctestFatalAndLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		go func() {
			t.Log("late log in synctest bubble is safe")
		}()
	})
	synctest.Test(t, func(t *testing.T) {
		go func() {
			t.Fatal("fatal in synctest goroutine") // want ` + "`" + `calls Fatal, FailNow, or Skip in the goroutine` + "`" + `
		}()
	})
}

// --- Traps (must stay silent) ---

func TestCleanupSyncFatalSafe(t *testing.T) {
	t.Cleanup(func() {
		t.Fatal("sync in cleanup is valid")
	})
}

func FuzzSyncFatalSafe(f *testing.F) {
	f.Fuzz(func(t *testing.T, s string) {
		t.Fatal(s)
	})
}

func TestDirectGoLogNotFatalSafe(t *testing.T) {
	go t.Log("ok for test-fatal-in-goroutine")
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{
		IncludeTests: true,
		Rules: map[string]bool{
			report.RuleTestFatal: true,
			report.RuleTestEnd:   true,
		},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestCSVXMLTabwriterRaces(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha3"
	"encoding/csv"
	"encoding/xml"
	"io"
	"mime/multipart"
	"strings"
	"sync"
	"text/scanner"
	"text/tabwriter"
)

func CSVWriterRace() {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	go func() {
		_ = w.Write([]string{"a", "b"})
	}()
	_ = w.Write([]string{"c", "d"}) // want ` + "`" + `w is written here and written at` + "`" + `
}

func CSVReaderRace() {
	r := csv.NewReader(strings.NewReader("a,b\nc,d\n"))
	go func() {
		_, _ = r.Read()
	}()
	_, _ = r.Read() // want ` + "`" + `r is written here and written at` + "`" + `
}

func XMLEncoderRace() {
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	go func() {
		_ = enc.Encode("a")
	}()
	_ = enc.Encode("b") // want ` + "`" + `enc is written here and written at` + "`" + `
}

func XMLDecoderRace() {
	dec := xml.NewDecoder(strings.NewReader("<a/><b/>"))
	go func() {
		_, _ = dec.Token()
	}()
	_, _ = dec.Token() // want ` + "`" + `dec is written here and written at` + "`" + `
}

func TabwriterRace() {
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 8, 1, '\t', 0)
	go func() {
		_, _ = tw.Write([]byte("a\tb\n"))
	}()
	_ = tw.Flush() // want ` + "`" + `tw is written here and written at` + "`" + `
}

func CSVWriterGuardedSafe() {
	var buf bytes.Buffer
	var mu sync.Mutex
	w := csv.NewWriter(&buf)
	go func() {
		mu.Lock()
		_ = w.Write([]string{"a"})
		mu.Unlock()
	}()
	mu.Lock()
	_ = w.Write([]string{"b"})
	mu.Unlock()
}

func DeferFlushRace() {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	go func() {
		_ = w.Write([]string{"a"})
	}()
	defer w.Flush() // want ` + "`" + `w is written here and written at` + "`" + `
}

func DeferClearRace() {
	s := []int{1, 2, 3}
	go func() {
		_ = s[0]
	}()
	defer clear(s) // want ` + "`" + `s\[\.\.\.\] is written here and read at` + "`" + `
}

func DeferFlushGuardedByLIFOUnlockSafe() {
	var buf bytes.Buffer
	var mu sync.Mutex
	w := csv.NewWriter(&buf)
	go func() {
		mu.Lock()
		_ = w.Write([]string{"a"})
		mu.Unlock()
	}()
	mu.Lock()
	defer mu.Unlock()
	defer w.Flush()
}

func DeferFlushAfterDeferWaitSafe() {
	var buf bytes.Buffer
	var wg sync.WaitGroup
	w := csv.NewWriter(&buf)
	defer w.Flush()
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = w.Write([]string{"a"})
	}()
	defer wg.Wait()
}

func BufioScannerRace() {
	sc := bufio.NewScanner(strings.NewReader("a\nb\n"))
	go func() {
		sc.Scan()
	}()
	_ = sc.Text() // want ` + "`" + `sc is read here and written at` + "`" + `
}

func TarWriterRace() {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	go func() {
		_ = tw.WriteHeader(&tar.Header{Name: "a"})
	}()
	_ = tw.Close() // want ` + "`" + `tw is written here and written at` + "`" + `
}

func ZipWriterRace() {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	go func() {
		_, _ = zw.Create("a")
	}()
	_ = zw.Close() // want ` + "`" + `zw is written here and written at` + "`" + `
}

func BufioScannerConcurrentReadSafe() {
	sc := bufio.NewScanner(strings.NewReader("a\nb\n"))
	sc.Scan()
	go func() {
		_ = sc.Text()
	}()
	_ = sc.Err()
}

func MultipartWriterRace() {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	go func() {
		_ = mw.WriteField("k", "v")
	}()
	_ = mw.Close() // want ` + "`" + `mw\.lastpart is written here and written at` + "`" + `
}

func TextScannerRace() {
	var sc scanner.Scanner
	sc.Init(strings.NewReader("a b c"))
	go func() {
		sc.Scan()
	}()
	_ = sc.TokenText() // want ` + "`" + `sc is read here and written at` + "`" + `
}

func MultipartStreamingUploadSafe() (io.Reader, string) {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		_ = mw.WriteField("k", "v")
		_ = mw.Close()
		_ = pw.Close()
	}()
	return pr, mw.FormDataContentType()
}

func SHA3WriteSumRace() {
	h := sha3.New256()
	go func() {
		_, _ = h.Write([]byte("abc"))
	}()
	_ = h.Sum(nil) // want ` + "`" + `h is read here and written at` + "`" + `
}

func SHAKEWriteReadRace() {
	xof := sha3.NewSHAKE256()
	go func() {
		_, _ = xof.Write([]byte("abc"))
	}()
	out := make([]byte, 32)
	_, _ = xof.Read(out) // want ` + "`" + `xof is written here and written at` + "`" + `
}

func SHA3ConcurrentSumSafe() {
	h := sha3.New256()
	_, _ = h.Write([]byte("abc"))
	go func() {
		_ = h.Sum(nil)
	}()
	_ = h.Sum(nil)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestPoolUseAfterPut(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"bytes"
	"fmt"
	"slices"
	"sync"
)

type item struct {
	n     int
	b     []byte
	parts [][]byte
	sub   struct{ b []byte }
}

func (x *item) reset() { x.b = nil }

var itemPool = sync.Pool{New: func() any { return new(item) }}
var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}
var slicePool = sync.Pool{New: func() any { b := make([]byte, 64); return &b }}

func putBuf(b *bytes.Buffer) {
	b.Reset()
	bufPool.Put(b)
}

func putItemReset(x *item) {
	x.b = nil
	itemPool.Put(x)
}

func takeSlice(p *[]byte) {
	*p = nil
}

// --- Positives ---

func ParamReadAfterPut(x *item) int {
	itemPool.Put(x)
	return x.n // want ` + "`" + `^x is read here after being put into sync\.Pool` + "`" + `
}

func DirectReadAfterPut() int {
	x := itemPool.Get().(*item)
	x.n = 42
	itemPool.Put(x)
	return x.n // want ` + "`" + `^pooled object is read here after being put into sync\.Pool` + "`" + `
}

func DirectWriteAfterPut() {
	x := itemPool.Get().(*item)
	itemPool.Put(x)
	x.n = 7 // want ` + "`" + `^pooled object is written here after being put into sync\.Pool` + "`" + `
}

func MethodCallAfterPut() string {
	buf := bufPool.Get().(*bytes.Buffer)
	buf.WriteString("hello")
	bufPool.Put(buf)
	return buf.String() // want ` + "`" + `^pooled object is used here after being put into sync\.Pool` + "`" + `
}

func ReturnAfterDirectPut() *item {
	x := itemPool.Get().(*item)
	itemPool.Put(x)
	return x // want ` + "`" + `^pooled object is returned here after being put into sync\.Pool` + "`" + `
}

func DeferPutReturnObject() *item {
	x := itemPool.Get().(*item)
	defer itemPool.Put(x)
	return x // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
}

func DeferPutReturnBufferBytes() []byte {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	buf.WriteString("abc")
	return buf.Bytes() // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
}

func DeferPutReturnBufferAvail() []byte {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	return buf.AvailableBuffer() // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
}

func DeferPutReturnSlicePtr() []byte {
	bp := slicePool.Get().(*[]byte)
	defer slicePool.Put(bp)
	return (*bp)[:4] // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
}

func DeferPutNamedReturnPlain() (out []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	buf.WriteString("abc")
	out = buf.Bytes() // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
	return
}

func DoubleDirectPut() {
	x := itemPool.Get().(*item)
	itemPool.Put(x)
	itemPool.Put(x) // want ` + "`" + `^pooled object is put into sync\.Pool again here` + "`" + `
}

func DoubleDeferPut() {
	x := itemPool.Get().(*item)
	defer itemPool.Put(x)
	defer itemPool.Put(x) // want ` + "`" + `^pooled object has a duplicate deferred sync\.Pool\.Put` + "`" + `
}

func DirectAndDeferPut() {
	x := itemPool.Get().(*item)
	defer itemPool.Put(x)
	itemPool.Put(x) // want ` + "`" + `^pooled object is put into sync\.Pool here and again by deferred Put` + "`" + `
}

func WrapperDeferReturnBytes() []byte {
	buf := bufPool.Get().(*bytes.Buffer)
	defer putBuf(buf)
	buf.WriteString("abc")
	return buf.Bytes() // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
}

func WrapperDirectUseAfterPut() {
	buf := bufPool.Get().(*bytes.Buffer)
	putBuf(buf)
	buf.Reset() // want ` + "`" + `^pooled object is used here after being put into sync\.Pool` + "`" + `
}

func DeferClosureReturnBytes() []byte {
	buf := bufPool.Get().(*bytes.Buffer)
	defer func() {
		buf.Reset()
		bufPool.Put(buf)
	}()
	buf.WriteString("abc")
	return buf.Bytes() // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
}

func DeferClosureParamReturnBytes() []byte {
	buf := bufPool.Get().(*bytes.Buffer)
	defer func(b *bytes.Buffer) {
		b.Reset()
		bufPool.Put(b)
	}(buf)
	buf.WriteString("abc")
	return buf.Bytes() // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
}

func DirectPutReturnWithOtherDefer(mu *sync.Mutex) *item {
	mu.Lock()
	defer mu.Unlock()
	x := itemPool.Get().(*item)
	itemPool.Put(x)
	return x // want ` + "`" + `^pooled object is returned here after being put into sync\.Pool` + "`" + `
}

func DirectPutMultiReturnWithDefer(mu *sync.Mutex, cond bool) *item {
	mu.Lock()
	defer mu.Unlock()
	x := itemPool.Get().(*item)
	if cond {
		itemPool.Put(x)
		return x // want ` + "`" + `^pooled object is returned here after being put into sync\.Pool` + "`" + `
	}
	return nil
}

func DeferClosureCapturedSlicePtr() []byte {
	bp := slicePool.Get().(*[]byte)
	defer func() {
		slicePool.Put(bp)
	}()
	return *bp // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
}

func DeferClosureResetsSlicePtr() []byte {
	bp := slicePool.Get().(*[]byte)
	defer func() {
		*bp = (*bp)[:0]
		slicePool.Put(bp)
	}()
	return *bp // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
}

func DeferClosureParamResetsSlicePtr() []byte {
	bp := slicePool.Get().(*[]byte)
	defer func(p *[]byte) {
		*p = (*p)[:0]
		slicePool.Put(p)
	}(bp)
	return *bp // want ` + "`" + `^pooled object \(or a slice/pointer backed by it\) is returned here, but deferred sync\.Pool\.Put` + "`" + `
}

func VariadicPrintlnAfterPut() {
	buf := bufPool.Get().(*bytes.Buffer)
	bufPool.Put(buf)
	_, _ = fmt.Println(buf) // want ` + "`" + `^pooled object is used here after being put into sync\.Pool` + "`" + `
}

func AppendAfterPut(list []*item) []*item {
	x := itemPool.Get().(*item)
	itemPool.Put(x)
	return append(list, x) // want ` + "`" + `^pooled object is used here after being put into sync\.Pool` + "`" + `
}

func MapValueStoreAfterPut(m map[int]*item) {
	x := itemPool.Get().(*item)
	itemPool.Put(x)
	m[1] = x // want ` + "`" + `^pooled object is stored here after being put into sync\.Pool` + "`" + `
}

func fillSlice(bp *[]byte) {
	(*bp)[0] = 1
}

func LoopSlicePtrUseAfterPut(n int) {
	for range n {
		bp := slicePool.Get().(*[]byte)
		fillSlice(bp)
		b := *bp
		slicePool.Put(bp)
		b[0] = 2 // want ` + "`" + `^pooled object is written here after being put into sync\.Pool` + "`" + `
	}
}

// --- Negatives (safe patterns) ---

func SafeDeferReturnString() string {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	buf.WriteString("abc")
	return buf.String()
}

func SafeDeferReturnCopiedBytes() []byte {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	buf.WriteString("abc")
	return append([]byte(nil), buf.Bytes()...)
}

// Finding A: named return overwritten before return or by deferred closure.
func SafeNamedReturnOverwrittenClone() (out []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	out = buf.Bytes()
	out = bytes.Clone(out)
	return
}

func SafeNamedReturnExplicitReturnClone() (out []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	out = buf.Bytes()
	return slices.Clone(out)
}

func SafeNamedReturnOverwrittenNil() (r *item) {
	x := itemPool.Get().(*item)
	defer itemPool.Put(x)
	r = x
	r = nil
	return
}

func SafeNamedReturnClonedInDefer() (out []byte) {
	buf := bufPool.Get().(*bytes.Buffer)
	defer bufPool.Put(buf)
	defer func() {
		out = bytes.Clone(out)
	}()
	return buf.Bytes()
}

// Findings B, C, D: field/element slices, helper detach, non-reused fields.
func SafeDetachViaMethodDefer() []byte {
	x := itemPool.Get().(*item)
	defer itemPool.Put(x)
	b := x.b
	x.reset()
	return b
}

func SafeDetachViaMethodDirect() byte {
	x := itemPool.Get().(*item)
	b := x.b
	x.reset()
	itemPool.Put(x)
	return b[0]
}

func SafeDetachViaWrapperDefer() []byte {
	x := itemPool.Get().(*item)
	defer putItemReset(x)
	return x.b
}

func SafeDetachViaWrapperDirect() byte {
	x := itemPool.Get().(*item)
	b := x.b
	putItemReset(x)
	return b[0]
}

func SafeDetachSlicePtrViaHelper() []byte {
	bp := slicePool.Get().(*[]byte)
	defer slicePool.Put(bp)
	b := *bp
	takeSlice(bp)
	return b
}

func SafeDetachNestedAndIndexed() ([]byte, []byte) {
	x := itemPool.Get().(*item)
	defer itemPool.Put(x)
	a := x.sub.b
	x.sub.b = nil
	b := x.parts[0]
	x.parts[0] = nil
	return a, b
}

func SafeFieldNotReused(in []byte) []byte {
	x := itemPool.Get().(*item)
	defer itemPool.Put(x)
	x.b = in
	return x.b
}

func SafeDetachedSlicePtrDefer() []byte {
	bp := slicePool.Get().(*[]byte)
	b := *bp
	*bp = nil
	defer slicePool.Put(bp)
	return b
}

// Finding E / printf %p and %T variants:
func debugf(format string, args ...any) {
	_, _ = fmt.Printf(format, args...)
}

func SafePrintfPointerAfterPut(n int) {
	x := itemPool.Get().(*item)
	itemPool.Put(x)
	_, _ = fmt.Printf("%p\n", x)
	_, _ = fmt.Printf("%T\n", x)
	_, _ = fmt.Printf("%*p\n", 20, x)
	_, _ = fmt.Printf("%[1]p\n", x)
	_, _ = fmt.Printf("%*d %p\n", 4, n, x)
	defer fmt.Printf("%p\n", x)
	go debugf("%p\n", x)
	debugf("%p\n", x)
}

func SafeDeferClosureDetachesSlicePtr() []byte {
	bp := slicePool.Get().(*[]byte)
	defer func(p *[]byte) {
		*p = nil
		slicePool.Put(p)
	}(bp)
	return *bp
}

func SafeDeferClosureDetachesBuffer() []byte {
	buf := bufPool.Get().(*bytes.Buffer)
	defer func() {
		*buf = bytes.Buffer{}
		bufPool.Put(buf)
	}()
	buf.WriteString("abc")
	return buf.Bytes()
}

func SafeDeferClosureCapturedSlicePtrDetached() []byte {
	bp := slicePool.Get().(*[]byte)
	b := *bp
	*bp = nil
	defer func() {
		slicePool.Put(bp)
	}()
	return b
}

func SafeDeferReturnValueField() int {
	x := itemPool.Get().(*item)
	defer itemPool.Put(x)
	return x.n
}

func SafeDeferReturnValueCopy() item {
	x := itemPool.Get().(*item)
	defer itemPool.Put(x)
	return *x
}

func SafeNilCheckAfterPut() bool {
	x := itemPool.Get().(*item)
	itemPool.Put(x)
	return x == nil
}

func SafeLenCapAfterSlicePut() int {
	b := make([]byte, 10)
	bufPool.Put(b)
	return len(b) + cap(b)
}

func SafeReassignedFromGet() int {
	x := itemPool.Get().(*item)
	itemPool.Put(x)
	x = itemPool.Get().(*item)
	return x.n
}

func SafeNonDominatingPut(cond bool) int {
	x := itemPool.Get().(*item)
	if cond {
		itemPool.Put(x)
		return 0
	}
	return x.n
}

func SafeNilPut() {
	itemPool.Put(nil)
}

func SafeConditionalDeferClosure(fail bool) (*item, bool) {
	x := itemPool.Get().(*item)
	var err bool
	defer func() {
		if err {
			itemPool.Put(x)
		}
	}()
	if fail {
		err = true
		return nil, false
	}
	return x, true
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RulePoolUseAfterPut: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestPoolWrappersAndCrossPackage(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"poolpkg/pool.go": `package poolpkg

import (
	"bytes"
	"sync"
	"sync/atomic"
)

var (
	bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}
	msgPool = sync.Pool{New: func() any { return new(Msg) }}
	refPool = sync.Pool{New: func() any { return new(RefMsg) }}
)

type Msg struct {
	ID   int
	Body []byte
}

func GetBuf() *bytes.Buffer { return bufPool.Get().(*bytes.Buffer) }

func PutBuf(b *bytes.Buffer) {
	if b == nil {
		return
	}
	b.Reset()
	bufPool.Put(b)
}

func GetMsg() *Msg { return msgPool.Get().(*Msg) }

func (m *Msg) Release() {
	if m == nil {
		return
	}
	m.Body = nil
	msgPool.Put(m)
}

func (m *Msg) Close() {
	m.Release()
}

type RefMsg struct {
	ID   int
	refs atomic.Int32
}

func GetRefMsg() *RefMsg {
	m := refPool.Get().(*RefMsg)
	m.refs.Store(2)
	return m
}

func (m *RefMsg) Release() {
	if m.refs.Add(-1) != 0 {
		return
	}
	refPool.Put(m)
}

type CondMsg struct {
	ID   int
	Keep bool
}

var condPool = sync.Pool{New: func() any { return new(CondMsg) }}

func GetCondMsg() *CondMsg { return condPool.Get().(*CondMsg) }

func (m *CondMsg) MaybeRelease() {
	if m.Keep {
		return
	}
	condPool.Put(m)
}

var slicePool = sync.Pool{New: func() any { b := make([]byte, 16); return &b }}

func GetSlicePtr() *[]byte { return slicePool.Get().(*[]byte) }

func PutDetached(p *[]byte) {
	*p = nil
	slicePool.Put(p)
}

func PutBufDetached(b *bytes.Buffer) {
	*b = bytes.Buffer{}
	bufPool.Put(b)
}

func AInner(m *Msg) { msgPool.Put(m) }

func OuterB(m *Msg) {
	if m.ID == 0 {
		AInner(m)
	}
	msgPool.Put(m)
}

var genPool = sync.Pool{}

func PutG[T any](p *T) {
	if p == nil {
		return
	}
	genPool.Put(p)
}
`,
		"caller/caller.go": `package caller

import "poolpkg"

func UseAfterCrossPkgRelease() int {
	m := poolpkg.GetMsg()
	m.Release()
	return m.ID // want ` + "`" + `after being put into sync\.Pool` + "`" + `
}

func UseAfterTransitiveClose() int {
	m := poolpkg.GetMsg()
	m.Close()
	return m.ID // want ` + "`" + `after being put into sync\.Pool` + "`" + `
}

func DeferCrossPkgPutReturn() []byte {
	b := poolpkg.GetBuf()
	defer poolpkg.PutBuf(b)
	b.WriteString("hello")
	return b.Bytes() // want ` + "`" + `deferred sync\.Pool\.Put` + "`" + `
}

func DoubleCrossPkgRelease() {
	m := poolpkg.GetMsg()
	m.Release()
	m.Release() // want ` + "`" + `put into sync\.Pool again` + "`" + `
}

func SafeCopyBeforeDeferPut() []byte {
	b := poolpkg.GetBuf()
	defer poolpkg.PutBuf(b)
	b.WriteString("hello")
	return append([]byte(nil), b.Bytes()...)
}

func SafeRefCountedRelease() int {
	m := poolpkg.GetRefMsg()
	m.Release()
	return m.ID
}

func SafeConditionalRelease() int {
	m := poolpkg.GetCondMsg()
	m.MaybeRelease()
	return m.ID
}

func SafePutDetachedSlice() []byte {
	p := poolpkg.GetSlicePtr()
	b := *p
	poolpkg.PutDetached(p)
	return b
}

func SafePutDetachedBuf() []byte {
	b := poolpkg.GetBuf()
	out := b.Bytes()
	poolpkg.PutBufDetached(b)
	return out
}

func SafeDeferPutDetachedBuf() []byte {
	b := poolpkg.GetBuf()
	defer poolpkg.PutBufDetached(b)
	return b.Bytes()
}

func UseAfterOuterB() int {
	m := poolpkg.GetMsg()
	poolpkg.OuterB(m)
	return m.ID // want ` + "`" + `after being put into sync\.Pool` + "`" + `
}

func UseAfterGenericPut() int {
	m := poolpkg.GetMsg()
	poolpkg.PutG(m)
	return m.ID // want ` + "`" + `after being put into sync\.Pool` + "`" + `
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RulePoolUseAfterPut: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "poolpkg", "caller")
}

func TestHTTPHandlerRaces(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"net/http"
	"sync"
	"sync/atomic"
)

var globalCount int

func GlobalHandler(w http.ResponseWriter, r *http.Request) {
	globalCount++ // want ` + "`" + `globalCount is written by concurrent requests to the HTTP handler registered` + "`" + `
}

func RegisterDefaultMux() {
	http.HandleFunc("/global", GlobalHandler)
}

func RegisterClosureCounter(mux *http.ServeMux) {
	count := 0
	mux.HandleFunc("/count", func(w http.ResponseWriter, r *http.Request) {
		count++ // want ` + "`" + `count is written by concurrent requests to the HTTP handler registered` + "`" + `
	})
}

func RegisterHandlerFuncConversion(mux *http.ServeMux) {
	m := map[string]int{}
	mux.Handle("/map", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m[r.URL.Path]++ // want ` + "`" + `m\[\.\.\.\] is written by concurrent requests to the HTTP handler registered` + "`" + `
	}))
}

type Server struct {
	hits int
	mu   sync.Mutex
	safe int
}

func (s *Server) handleHit(w http.ResponseWriter, r *http.Request) {
	s.hits++ // want ` + "`" + `s\.hits is written by concurrent requests to the HTTP handler registered` + "`" + `
}

func (s *Server) handleSafe(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.safe++
	s.mu.Unlock()
}

func (s *Server) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/hit", s.handleHit)
	mux.HandleFunc("/safe", s.handleSafe)
	return mux
}

func CrossHandlerLockMismatch(mux *http.ServeMux) {
	var mu sync.Mutex
	state := ""
	mux.HandleFunc("/set", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		state = r.URL.Path // want ` + "`" + `state is written in the HTTP handler registered at .* and read in the HTTP handler registered at` + "`" + `
		mu.Unlock()
	})
	mux.HandleFunc("/get", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(state))
	})
}

func CloseInHandler(mux *http.ServeMux) {
	ch := make(chan struct{})
	mux.HandleFunc("/close", func(w http.ResponseWriter, r *http.Request) {
		close(ch) // want ` + "`" + `ch is closed by concurrent requests to the HTTP handler registered` + "`" + `
	})
}

func DefaultMuxCrossHandler() {
	var mu sync.Mutex
	state := ""
	http.HandleFunc("/dset", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		state = r.URL.Path // want ` + "`" + `state is written in the HTTP handler registered at .* and read in the HTTP handler registered at` + "`" + `
		mu.Unlock()
	})
	http.DefaultServeMux.HandleFunc("/dget", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(state))
	})
}

func LocalMuxPublishedToServer() *http.Server {
	count := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/srv", func(w http.ResponseWriter, r *http.Request) {
		count++ // want ` + "`" + `count is written by concurrent requests to the HTTP handler registered` + "`" + `
	})
	return &http.Server{Handler: mux}
}

func LocalMuxGoListenAndServe() {
	count := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		count++ // want ` + "`" + `count is written by concurrent requests to the HTTP handler registered` + "`" + `
	})
	go http.ListenAndServe(":0", mux)
}

func LocalMuxClosureListenAndServe() {
	count := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/goclosure", func(w http.ResponseWriter, r *http.Request) {
		count++ // want ` + "`" + `count is written by concurrent requests to the HTTP handler registered` + "`" + `
	})
	go func() {
		_ = http.ListenAndServe(":0", mux)
	}()
}

func LocalMuxClosureReturnAlsoPublished() {
	count := 0
	m := http.NewServeMux()
	m.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		count++ // want ` + "`" + `count is written by concurrent requests to the HTTP handler registered` + "`" + `
	})
	get := func() *http.ServeMux { return m }
	_ = get
	_ = http.ListenAndServe(":0", m)
}

// --- Safe patterns ---

func registerReadOnly(n *int) {
	http.HandleFunc("/ro", func(w http.ResponseWriter, r *http.Request) {
		_ = *n
	})
}

func SafeSetupAfterRegistrationHelper() {
	n := 0
	registerReadOnly(&n)
	n = 1
	_ = http.ListenAndServe(":0", nil)
}

func SafeDeferRegistrationHelper() {
	n := 0
	defer registerReadOnly(&n)
	n = 1
}

func SafeZeroValueLocalMux(w http.ResponseWriter, r *http.Request) {
	count := 0
	var m http.ServeMux
	m.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		count++
	})
	m.ServeHTTP(w, r)
}

func SafeCompositeLocalMux(w http.ResponseWriter, r *http.Request) {
	count := 0
	m := &http.ServeMux{}
	m.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		count++
	})
	m.ServeHTTP(w, r)
}

func SafeDeferredServeLocalMux(w http.ResponseWriter, r *http.Request) {
	count := 0
	m := http.NewServeMux()
	m.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		count++
	})
	defer m.ServeHTTP(w, r)
}

func SafeDeferredClosureServeLocalMux(w http.ResponseWriter, r *http.Request) {
	count := 0
	m := http.NewServeMux()
	m.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		count++
	})
	defer func() {
		m.ServeHTTP(w, r)
	}()
}

func SafeClosureServeLocalMux(w http.ResponseWriter, r *http.Request) {
	count := 0
	m := http.NewServeMux()
	m.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		count++
	})
	func() {
		m.ServeHTTP(w, r)
	}()
}

func SafeClosureRegisterLocalMux(w http.ResponseWriter, r *http.Request) {
	count := 0
	m := http.NewServeMux()
	func() {
		m.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
			count++
		})
	}()
	m.ServeHTTP(w, r)
}

func SafeClosureReturnLocalMux(w http.ResponseWriter, r *http.Request) {
	count := 0
	m := http.NewServeMux()
	m.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		count++
	})
	get := func() *http.ServeMux { return m }
	get().ServeHTTP(w, r)
}

func serveHelper(m *http.ServeMux, w http.ResponseWriter, r *http.Request) {
	m.ServeHTTP(w, r)
}

func SafeHelperServeLocalMux(w http.ResponseWriter, r *http.Request) {
	count := 0
	m := http.NewServeMux()
	m.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		count++
	})
	serveHelper(m, w, r)
}

func serializeMiddleware(h http.Handler) http.Handler {
	var mu sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

func SafeMiddlewareWrappedLocalMux() {
	count := 0
	m := http.NewServeMux()
	m.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		count++
	})
	_ = http.ListenAndServe(":0", serializeMiddleware(m))
}

func SafeMutexHandler(mux *http.ServeMux) {
	var mu sync.Mutex
	count := 0
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
	})
}

func SafeAtomicHandler(mux *http.ServeMux) {
	var count atomic.Int64
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
	})
}

func SafeOnceHandler(mux *http.ServeMux) {
	var once sync.Once
	var cached string
	mux.HandleFunc("/once", func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() {
			cached = "ready"
		})
		_, _ = w.Write([]byte(cached))
	})
}

func SafeReadOnlyHandler(mux *http.ServeMux) {
	cfg := "v1"
	mux.HandleFunc("/cfg", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(cfg))
	})
}

func SafeRequestLocalWrite(mux *http.ServeMux) {
	mux.HandleFunc("/req", func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Test", "1")
		w.WriteHeader(http.StatusOK)
	})
}

func SafeLocalOnlyMux(w http.ResponseWriter, r *http.Request) {
	count := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/local", func(w http.ResponseWriter, r *http.Request) {
		count++
	})
	mux.ServeHTTP(w, r)
}

func SafeMutuallyExclusiveBranchHandlers(mux *http.ServeMux, dev bool) {
	var mu sync.Mutex
	state := ""
	if dev {
		mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			state = "dev"
			mu.Unlock()
		})
	} else {
		mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(state))
		})
	}
}
`,
		"p/p_test.go": `package p

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSingleRequestServer(t *testing.T) {
	got := ""
	mux := http.NewServeMux()
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Path
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, _ = http.Get(srv.URL + "/x")
	_ = got
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{
		IncludeTests: true,
		Rules: map[string]bool{
			report.RuleGoroutineRace: true,
			report.RuleCloseRace:     true,
		},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestLaunchGuards(t *testing.T) {
	analyzertest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/launch")
}

func TestAppendRace(t *testing.T) {
	analyzertest.Run(t, testdata(t), diagOnly(races.Analyzer), "races/appendrace")
}

func TestGoroutineLifetimesAndOrdering(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

func SignalBeforeWrite() int {
	var res int
	ch := make(chan struct{})
	go func() {
		ch <- struct{}{}
		res = 42
	}()
	<-ch
	return res // want ` + "`" + `res is read here and written` + "`" + `
}

func signalWorker(ch chan struct{}, res *int) {
	ch <- struct{}{}
	*res = 42
}

func SignalBeforeWriteNamedWorker() int {
	var res int
	ch := make(chan struct{})
	go signalWorker(ch, &res)
	<-ch
	return res // want ` + "`" + `res is read here and written` + "`" + `
}

func WriteBeforeSignalSafe() int {
	var res int
	ch := make(chan struct{})
	go func() {
		res = 42
		ch <- struct{}{}
	}()
	<-ch
	return res
}

func SingleOwnerHandoffSafe() int {
	var res int
	ch := make(chan struct{})
	go func() {
		<-ch
		res = 42
	}()
	v := res
	ch <- struct{}{}
	return v
}

func UnbufferedSendBlocksUntilAfterReadSafe() int {
	var res int
	ch := make(chan struct{})
	go func() {
		ch <- struct{}{}
		res = 42
	}()
	v := res
	<-ch
	return v
}

func LoopReceiveSafe() int {
	var res int
	ch := make(chan struct{})
	go func() {
		ch <- struct{}{}
		res = 42
	}()
	v := 0
	for range 2 {
		<-ch
		v = res
	}
	return v
}

func EscapedChannelSafe() chan struct{} {
	var res int
	ch := make(chan struct{})
	go func() {
		<-ch
		res = 42
	}()
	_ = res
	return ch
}

func ThirdGoroutineReceiverSafe() int {
	var res int
	ch := make(chan struct{})
	go func() {
		ch <- struct{}{}
		res = 42
	}()
	go func() {
		<-ch
	}()
	return res
}

func BufferedSendBeforeReadRacy() int {
	var res int
	ch := make(chan struct{}, 1)
	ch <- struct{}{}
	go func() {
		<-ch
		res = 42
	}()
	return res // want ` + "`" + `res is read here and written` + "`" + `
}

type bgWorker struct {
	table map[string]int
	stop  chan struct{}
}

func (w *bgWorker) run() {
	for {
		select {
		case <-w.stop:
			return
		case <-time.After(time.Millisecond):
			_ = w.table["a"]
		}
	}
}

func WorkerBeforeInitRacy() *bgWorker {
	w := &bgWorker{stop: make(chan struct{})}
	go w.run()
	w.table = map[string]int{"a": 1} // want ` + "`" + `bgWorker\.table is written here and read` + "`" + `
	return w
}

func WorkerAfterInitSafe() *bgWorker {
	w := &bgWorker{stop: make(chan struct{}), table: map[string]int{"a": 1}}
	go w.run()
	return w
}

func SelectTimeoutRacy(ctx context.Context) int {
	var res int
	done := make(chan struct{})
	go func() {
		res = 42
		close(done)
	}()
	select {
	case <-done:
		return res
	case <-ctx.Done():
		return res // want ` + "`" + `res is read here and written` + "`" + `
	}
}

func CancelWithoutWaitRacy() int {
	ctx, cancel := context.WithCancel(context.Background())
	var n int
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
				n++
			}
		}
	}()
	cancel()
	return n // want ` + "`" + `n is read here and written` + "`" + `
}

func CancelWithWaitSafe() int {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var n int
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			default:
				n++
			}
		}
	}()
	cancel()
	<-done
	return n
}

func MutuallyExclusivePathsSafe(cond bool) {
	var n int
	if cond {
		go func() { n++ }()
	} else {
		go func() { n++ }()
	}
}

var atomicGlobal int64

func AtomicGlobalInc() {
	atomic.AddInt64(&atomicGlobal, 1)
}

func AtomicGlobalTimeoutRead(done <-chan struct{}) int64 {
	select {
	case <-done:
		return 0
	case <-time.After(time.Millisecond):
		return atomicGlobal // want ` + "`" + `variable atomicGlobal is read without sync/atomic` + "`" + `
	}
}

func AtomicGlobalJoinedRead(done <-chan struct{}) int64 {
	<-done
	return atomicGlobal
}

func DeferCloseSafe() {
	stop := make(chan struct{})
	defer close(stop)
	var res int
	go func() {
		<-stop
		_ = res
	}()
	res = 1
}

func ErrorPathNeverClosesSafe(bad bool) int {
	var res int
	start := make(chan struct{})
	go func() {
		<-start
		res = 42
	}()
	if bad {
		return res
	}
	close(start)
	return 0
}

func TimeoutPathNeverReceivesSafe() int {
	var res int
	ch := make(chan struct{})
	go func() {
		ch <- struct{}{}
		res = 42
	}()
	select {
	case <-ch:
		return 0
	case <-time.After(time.Millisecond):
		return res
	}
}

func NoPartnerRecvSafe() int {
	var res int
	ch := make(chan struct{})
	go func() {
		<-ch
		res = 42
	}()
	return res
}

func NoPartnerSendSafe() int {
	var res int
	ch := make(chan struct{})
	go func() {
		ch <- struct{}{}
		res = 42
	}()
	return res
}

func TwoSendsOneRecvSafe() int {
	var res int
	ch := make(chan struct{})
	go func() {
		ch <- struct{}{}
		ch <- struct{}{}
		res = 42
	}()
	<-ch
	return res
}

func TwoRecvsOneBufferedTokenSafe() int {
	var res int
	ch := make(chan struct{}, 1)
	ch <- struct{}{}
	go func() {
		<-ch
		<-ch
		res = 42
	}()
	return res
}

func BufferedSendNoReceiverRacy() int {
	var res int
	ch := make(chan struct{}, 1)
	go func() {
		ch <- struct{}{}
		res = 42
	}()
	return res // want ` + "`" + `res is read here and written` + "`" + `
}

func waitTimeoutHelper(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	case <-time.After(time.Millisecond):
		return false
	}
}

func WaitTimeoutGuardAtomicSafe(done <-chan struct{}) int64 {
	if !waitTimeoutHelper(done) {
		return 0
	}
	return atomicGlobal
}

type atomicHolder struct {
	n int64
}

func (h *atomicHolder) Inc() {
	atomic.AddInt64(&h.n, 1)
}

func AtomicStructDerefTimeoutRacy(h *atomicHolder, done <-chan struct{}) atomicHolder {
	select {
	case <-done:
		return atomicHolder{}
	case <-time.After(time.Millisecond):
		return *h // want ` + "`" + `struct atomicHolder \(containing atomicHolder\.n\) is read without sync/atomic` + "`" + `
	}
}

func PartnerFollowedByJoinWGSafe(run bool, items []int) int {
	var wg sync.WaitGroup
	start := make(chan struct{})
	var n int
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		n = len(items)
	}()
	if run {
		close(start)
		wg.Wait()
	}
	return n
}

func PartnerFollowedByJoinSendSafe(run bool) int {
	done := make(chan struct{})
	ch := make(chan struct{})
	var n int
	go func() {
		defer close(done)
		ch <- struct{}{}
		n = 1
	}()
	if run {
		<-ch
		<-done
	}
	return n
}

func PartnerFollowedByJoinSelectSafe() int {
	done := make(chan struct{})
	ch := make(chan struct{})
	var n int
	go func() {
		defer close(done)
		ch <- struct{}{}
		n = 1
	}()
	select {
	case <-ch:
		<-done
	case <-time.After(time.Millisecond):
	}
	return n
}

func PhiGuardAndWaitSafe(a bool, done <-chan struct{}) int64 {
	ok := a && waitTimeoutHelper(done)
	if ok {
		return atomicGlobal
	}
	return 0
}

func PhiGuardSelectBoolSafe(done <-chan struct{}) int64 {
	ok := false
	select {
	case <-done:
		ok = true
	case <-time.After(time.Millisecond):
	}
	if ok {
		return atomicGlobal
	}
	return 0
}

func CloseOnlyRangeSafe(bad bool) int {
	ch := make(chan int)
	done := make(chan struct{})
	var sum int
	go func() {
		defer close(done)
		for v := range ch {
			sum += v
		}
	}()
	if bad {
		close(ch)
		return sum
	}
	close(ch)
	<-done
	return sum
}

func CloseOnlyCommaOkSafe(bad bool) int {
	ch := make(chan int)
	done := make(chan struct{})
	var sum int
	go func() {
		defer close(done)
		if v, ok := <-ch; ok {
			sum += v
		}
	}()
	if bad {
		close(ch)
		return sum
	}
	close(ch)
	<-done
	return sum
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{
			report.RuleGoroutineRace: true,
			report.RuleMixedAtomic:   true,
		},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}

func TestSelectiveRefinement(t *testing.T) {
	t.Parallel()
	var depFields, depWrites strings.Builder
	for i := range 50 {
		fmt.Fprintf(&depFields, "\tF%d int\n", i)
		fmt.Fprintf(&depWrites, "\tb.F%d = %d\n", i, i)
	}
	var preStarters strings.Builder
	for i := range 20 {
		fmt.Fprintf(&preStarters, "func Pre%d(b *dep.Big) { go dep.Touch(b) }\n", i)
	}
	var fields, writes, spawns strings.Builder
	for i := range 220 {
		fmt.Fprintf(&fields, "\tf%d int\n", i)
		fmt.Fprintf(&writes, "\tb.f%d = %d\n", i, i)
	}
	for i := range 44 {
		fmt.Fprintf(&spawns, "\tgo func(i int) { _ = i }(%d)\n", i)
	}
	depSrc := fmt.Sprintf("package dep\ntype Big struct {\n%s}\nfunc Touch(b *Big) {\n%s}\n", depFields.String(), depWrites.String())
	src := fmt.Sprintf(`package p

import (
	"dep"
	"sync"
)

%s
type Big struct {
%s	target int
	mu     sync.Mutex
	safe   int
}

func touchMany(b *Big) {
%s	b.target = 1
}

func touchManySafe(b *Big) {
%s	b.mu.Lock()
	b.safe = 1
	b.mu.Unlock()
}

func RacePastDefaultLimit() int {
	var b Big
	go touchMany(&b)
	return b.target // want `+"`"+`b\.target is read here and written`+"`"+`
}

func SafePastDefaultLimit() int {
	var b Big
	go touchManySafe(&b)
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.safe
}

func RacePastSpawnLimit() int {
	var x int
%s	go func() { x = 1 }()
	return x // want `+"`"+`x is read here and written`+"`"+`
}
`, preStarters.String(), fields.String(), writes.String(), writes.String(), spawns.String())
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"dep/dep.go": depSrc,
		"p/p.go":     src,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleGoroutineRace: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "dep", "p")
}

func TestFactsOnlyParityTruncatedStarter(t *testing.T) {
	var fields, writes strings.Builder
	for i := range 220 {
		fmt.Fprintf(&fields, "\tF%d int\n", i)
		fmt.Fprintf(&writes, "\tb.F%d = %d\n", i, i)
	}
	src := fmt.Sprintf(`package p

type Big struct {
%s}

func touch(b *Big) {
%s}

func Start(b *Big, cancel func()) {
	done := make(chan struct{})
	go func() {
		touch(b)
		close(done)
	}()
	go func() {
		<-done
		cancel()
	}()
}
`, fields.String(), writes.String())
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": src})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	run := func(factsOnly bool) map[string]*facts.RaceSummary {
		a := races.NewAnalyzer(races.Config{
			Rules:     map[string]bool{report.RuleGoroutineRace: true},
			FactsOnly: factsOnly,
		})
		res := analyzertest.Run(discard{t}, dir, a, "p")
		out := make(map[string]*facts.RaceSummary)
		for _, r := range res {
			for _, f := range r.Pass.AllObjectFacts() {
				if rs, ok := f.Fact.(*facts.RaceSummary); ok {
					out[f.Object.Name()] = rs
				}
			}
		}
		return out
	}
	full := run(false)
	only := run(true)
	if !reflect.DeepEqual(full, only) {
		t.Fatalf("FactsOnly parity mismatch on truncated starter:\nfull: %+v\nonly: %+v", full["Start"], only["Start"])
	}
}

func TestPoolAliasGetters(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"poolalias/p.go": `package poolalias

import (
	"io"
	"sync"
)

type cfg struct{ x int }
type item struct{ v int }

type customBuf struct {
	data  []byte
	n     int
	err   error
	cfg   *cfg
	w     io.Writer
	conns map[string]*cfg
	items []*item
	next  *customBuf
}

func (b *customBuf) Bytes() []byte {
	return b.data[:b.n]
}

func (b *customBuf) View() []byte {
	return b.Bytes()[:1]
}

func (b *customBuf) BytesOK() ([]byte, bool) {
	if b == nil {
		return nil, false
	}
	return b.data, true
}

func (b *customBuf) Take() []byte {
	out := b.data
	b.data = nil
	return out
}

func (b *customBuf) DeferTake() []byte {
	defer func() { b.data = nil }()
	return b.data
}

func (b *customBuf) reset() {
	b.data = nil
}

func (b *customBuf) softReset() {
	b.n = 0
}

func (b *customBuf) Init(in []byte) {
	b.data = in
	b.n = len(in)
}

func trimSlice(p []byte) []byte {
	return p[:1]
}

var slicePool = sync.Pool{New: func() any { b := make([]byte, 16); return &b }}

func (b *customBuf) CopyBytes() []byte {
	return append([]byte(nil), b.data...)
}

func (b *customBuf) Len() int               { return b.n }
func (b *customBuf) Err() error             { return b.err }
func (b *customBuf) Cfg() *cfg              { return b.cfg }
func (b *customBuf) Writer() io.Writer      { return b.w }
func (b *customBuf) Conn(k string) *cfg     { return b.conns[k] }
func (b *customBuf) Item(i int) *item       { return b.items[i] }
func (b *customBuf) Next() *customBuf       { return b.next }

var customPool = sync.Pool{New: func() any { return new(customBuf) }}

func DeferReturnMethodAlias() []byte {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	return b.Bytes() // want "pooled object \\(or a slice/pointer backed by it\\) is returned here"
}

func DeferReturnTransitiveAlias() []byte {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	return b.View() // want "pooled object \\(or a slice/pointer backed by it\\) is returned here"
}

func DeferReturnMultiResultAlias() []byte {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	out, ok := b.BytesOK()
	if !ok {
		return nil
	}
	return out // want "pooled object \\(or a slice/pointer backed by it\\) is returned here"
}

func DirectUseAfterPutMethodAlias() byte {
	b := customPool.Get().(*customBuf)
	out := b.Bytes()
	customPool.Put(b)
	return out[0] // want "pooled object is read here after being put into sync.Pool"
}

func SafeDeferTakeDetached() []byte {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	return b.Take()
}

func SafeDeferTakeInCalleeDefer() []byte {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	return b.DeferTake()
}

func SafeDeferCopyBytes() []byte {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	return b.CopyBytes()
}

func SafeCallerDetachBeforePut() []byte {
	b := customPool.Get().(*customBuf)
	out := b.Bytes()
	b.data = nil
	customPool.Put(b)
	return out
}

func SafeCallerOwnedSlice(in []byte) []byte {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	b.data = in
	return b.Bytes()
}

func SafeDeferClosureDetachField() []byte {
	b := customPool.Get().(*customBuf)
	defer func() {
		b.data = nil
		customPool.Put(b)
	}()
	return b.Bytes()
}

func SafeDeferClosureDetachReset() []byte {
	b := customPool.Get().(*customBuf)
	defer func() {
		b.reset()
		customPool.Put(b)
	}()
	return b.Bytes()
}

func SafeSeparateDeferReset() []byte {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	defer b.reset()
	return b.Bytes()
}

func SafeDeferReturnErr() error {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	return b.Err()
}

func SafeDeferReturnCallerCfg(c *cfg) *cfg {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	b.cfg = c
	return b.Cfg()
}

func SafeDeferReturnWriter(w io.Writer) io.Writer {
	b := customPool.Get().(*customBuf)
	b.w = w
	defer customPool.Put(b)
	return b.Writer()
}

func SafeDeferReturnMapElem(k string) *cfg {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	return b.Conn(k)
}

func SafeDeferReturnSliceElem() *item {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	return b.Item(0)
}

func SafeNextDetached() *customBuf {
	b := customPool.Get().(*customBuf)
	next := b.Next()
	b.next = nil
	customPool.Put(b)
	return next
}

func SafeDeferReturnScalar() int {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	return b.Len()
}

// N1: field stores in a deferred closure must not hide returning the pooled object itself.
func DeferClosureScalarResetReturnSelf() *customBuf {
	b := customPool.Get().(*customBuf)
	defer func() {
		b.n = 0
		customPool.Put(b)
	}()
	return b // want "pooled object \\(or a slice/pointer backed by it\\) is returned here"
}

func DeferClosureSliceClearReturnSelf() *customBuf {
	b := customPool.Get().(*customBuf)
	defer func() {
		b.data = nil
		customPool.Put(b)
	}()
	return b // want "pooled object \\(or a slice/pointer backed by it\\) is returned here"
}

func DeferClosureSoftResetReturnSelf() *customBuf {
	b := customPool.Get().(*customBuf)
	defer func() {
		b.softReset()
		customPool.Put(b)
	}()
	return b // want "pooled object \\(or a slice/pointer backed by it\\) is returned here"
}

// N3: scalar field stores must not suppress backing-slice getter reports.
func ScalarStoreBeforeGetter() []byte {
	b := customPool.Get().(*customBuf)
	b.n = 4
	defer customPool.Put(b)
	return b.Bytes() // want "pooled object \\(or a slice/pointer backed by it\\) is returned here"
}

func ScalarStoreBetweenGetterAndPut() byte {
	b := customPool.Get().(*customBuf)
	d := b.Bytes()
	b.n = 0
	customPool.Put(b)
	return d[0] // want "pooled object is read here after being put into sync.Pool"
}

func SeparateDeferSoftReset() []byte {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	defer b.softReset()
	return b.Bytes() // want "pooled object \\(or a slice/pointer backed by it\\) is returned here"
}

// N2: nested getter on *bp load or another getter respects detach/caller-owned slice.
func SafeTrimDetachedSlicePtr() byte {
	bp := slicePool.Get().(*[]byte)
	d := trimSlice(*bp)
	*bp = nil
	slicePool.Put(bp)
	return d[0]
}

func SafeTrimDetachedGetter() byte {
	b := customPool.Get().(*customBuf)
	d := trimSlice(b.Bytes())
	b.data = nil
	customPool.Put(b)
	return d[0]
}

func SafeTrimCallerOwnedSlice(in []byte) []byte {
	b := customPool.Get().(*customBuf)
	b.data = in
	defer customPool.Put(b)
	return trimSlice(b.Bytes())
}

// N4: initializer helper, whole-object store, and captured-cell separate defer.
func SafeInitHelper(in []byte) []byte {
	b := customPool.Get().(*customBuf)
	b.Init(in)
	defer customPool.Put(b)
	return b.Bytes()
}

func SafeWholeStructStore(in []byte) []byte {
	b := customPool.Get().(*customBuf)
	*b = customBuf{data: in}
	defer customPool.Put(b)
	return b.Bytes()
}

func SafeSeparateDeferClosureDetach() []byte {
	b := customPool.Get().(*customBuf)
	defer customPool.Put(b)
	defer func() { b.data = nil }()
	return b.Bytes()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RulePoolUseAfterPut: true},
	})
	analyzertest.Run(t, dir, a, "poolalias")
}

func TestChannelCloseClosuresAndHelpers(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"closehelper/p.go": `package closehelper

import (
	"log"
	"os"
)

type holder struct {
	ch chan struct{}
}

func closeDone(ch chan struct{}) {
	close(ch)
}

func closeConditional(ch chan struct{}, ok bool) {
	if ok {
		close(ch)
	}
}

func closeSafeRecover(ch chan struct{}) {
	defer func() { _ = recover() }()
	close(ch)
}

func exitOrClose(ch chan struct{}, bad bool) {
	if bad {
		os.Exit(1)
	}
	close(ch)
}

func panicOrClose(ch chan struct{}, bad bool) {
	if bad {
		panic("boom")
	}
	close(ch)
}

func DeferClosureAndDirect() {
	ch := make(chan struct{})
	defer func() { close(ch) }()
	close(ch) // want "closed here and again by deferred close"
}

func DuplicateDeferClosure() {
	ch := make(chan struct{})
	defer func() { close(ch) }()
	defer func() { close(ch) }() // want "duplicate deferred close"
}

func DeferClosureAndDeferClose() {
	ch := make(chan struct{})
	defer func() { close(ch) }()
	defer close(ch) // want "duplicate deferred close"
}

func DirectHelperDoubleClose() {
	ch := make(chan struct{})
	closeDone(ch)
	close(ch) // want "closed again here"
}

func DeferHelperAndDirect() {
	ch := make(chan struct{})
	defer closeDone(ch)
	close(ch) // want "closed here and again by deferred close"
}

func HelperSendAfterClose() {
	ch := make(chan int, 1)
	closeInt(ch)
	ch <- 1 // want "sent on here after already being closed"
}

func closeInt(ch chan int) { close(ch) }

func SafeConditionalDeferClosure(closed bool) {
	ch := make(chan struct{})
	defer func() {
		if !closed {
			close(ch)
		}
	}()
	close(ch)
	closed = true
}

func SafeRecoverDeferClosure() {
	ch := make(chan struct{})
	defer func() {
		defer func() { _ = recover() }()
		close(ch)
	}()
	close(ch)
}

func SafeConditionalHelper(ok bool) {
	ch := make(chan struct{})
	closeConditional(ch, ok)
	close(ch)
}

func SafeRecoverHelper() {
	ch := make(chan struct{})
	closeSafeRecover(ch)
	close(ch)
}

func SafeReassignedChannel() {
	ch := make(chan struct{})
	defer func() { close(ch) }()
	ch = make(chan struct{})
	close(ch)
}

// Blocking 1: deferred closure / helper with abnormal exits before close must stay silent.
func SafeDeferClosureLogFatal(err error) {
	ch := make(chan struct{})
	defer func() {
		if err != nil {
			log.Fatal(err)
		}
		close(ch)
	}()
	if err != nil {
		close(ch)
		return
	}
}

func SafeDeferClosurePanic(bad bool) {
	ch := make(chan struct{})
	defer func() {
		if bad {
			panic("boom")
		}
		close(ch)
	}()
	if bad {
		close(ch)
		return
	}
}

func SafeDeferHelperExitOrClose(bad bool) {
	ch := make(chan struct{})
	defer exitOrClose(ch, bad)
	if bad {
		close(ch)
		return
	}
}

// Blocking 2: captured channel replaced in a loop must stay silent.
func SafeCapturedReplacedInLoop(xs []int) {
	var ch chan int
	defer func() { close(ch) }()
	for i := range xs {
		if i > 0 {
			close(ch)
		}
		ch = make(chan int, 1)
	}
}

// Should-fix 3: single defer closing two channels must report both.
func OneDeferClosesTwoChannels() {
	a := make(chan struct{})
	b := make(chan struct{})
	defer close(a)
	defer func() { // want "duplicate deferred close"
		close(a)
		close(b)
	}()
	close(b) // want "closed here and again by deferred close"
}

// Parameter-passing closure and struct field cases.
func ParamDeferClosureDoubleClose() {
	ch := make(chan struct{})
	defer func(c chan struct{}) { close(c) }(ch)
	close(ch) // want "closed here and again by deferred close"
}

func SafeParamDeferClosureReassigned() {
	ch := make(chan struct{})
	defer func(c chan struct{}) { close(c) }(ch)
	ch = make(chan struct{})
	close(ch)
}

func StructFieldDeferHelperDoubleClose(h *holder) {
	defer closeDone(h.ch)
	close(h.ch) // want "closed here and again by deferred close"
}

func SafeStructReplacedBetweenCloses(h *holder) {
	defer closeDone(h.ch)
	*h = holder{ch: make(chan struct{})}
	close(h.ch)
}

func DirectHelperPanicOrClose(bad bool) {
	ch := make(chan struct{})
	panicOrClose(ch, bad)
	close(ch) // want "closed again here"
}

func SafeSendAfterConditionalHelper(ok bool) {
	ch := make(chan struct{}, 1)
	closeConditional(ch, ok)
	ch <- struct{}{}
}

func SafeSendAfterRecoverHelper() {
	ch := make(chan struct{}, 1)
	closeSafeRecover(ch)
	ch <- struct{}{}
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{
			report.RuleDoubleClose:    true,
			report.RuleSendAfterClose: true,
		},
	})
	analyzertest.Run(t, dir, a, "closehelper")
}

func TestMixedAtomicInitStructWrite(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"atomicinit/atomicinit.go": `package atomicinit

import "sync/atomic"

// Safe: unexported generic shard initialized via Init on fresh slice elements.
type genShard[T any] struct {
	capacity int
	hits     atomic.Int64
	zero     T
}

func (s *genShard[T]) Init(cap int) {
	*s = genShard[T]{capacity: cap}
	go s.loop()
}

func (s *genShard[T]) loop() {
	s.hits.Add(1)
}

type Cache[T any] struct {
	shards []genShard[T]
}

func (c *Cache[T]) Init(n int) {
	c.shards = make([]genShard[T], n)
	for i := range c.shards {
		c.shards[i].Init(10)
	}
}

func UseCache() *Cache[int] {
	c := &Cache[int]{}
	c.Init(4)
	return c
}

// Safe: unexported init method initializing fresh local struct with explicit zero value.
type localShard struct {
	capacity int
	hits     atomic.Int64
}

func (s *localShard) setup() {
	*s = localShard{}
	go s.loop()
}

func (s *localShard) loop() {
	s.hits.Add(1)
}

func UseLocalShard() *localShard {
	var s localShard
	s.setup()
	return &s
}

// Unsafe: exported type's exported Init method (callers outside package unknown).
type ExportedShard struct {
	capacity int
	hits     atomic.Int64
}

func (s *ExportedShard) Init(cap int) {
	*s = ExportedShard{capacity: cap} // want "struct ExportedShard .* is written without sync/atomic"
}

func (s *ExportedShard) Inc() {
	s.hits.Add(1)
}

// Unsafe: copying from another struct via local tmp (tmp = *other; tmp.x = 1; *s = tmp).
type shardTmpCopy struct {
	capacity int
	hits     atomic.Int64
}

func (s *shardTmpCopy) init(other *shardTmpCopy) {
	var tmp shardTmpCopy
	tmp = *other // want "struct shardTmpCopy .* is read without sync/atomic"
	tmp.capacity = 1
	*s = tmp // want "struct shardTmpCopy .* is written without sync/atomic"
}

func (s *shardTmpCopy) inc() {
	s.hits.Add(1)
}

func UseShardTmpCopy(other *shardTmpCopy) *shardTmpCopy {
	var s shardTmpCopy
	s.init(other)
	return &s
}

// Unsafe: indirect goroutine invocation via closure (go func() { s.init() }()).
type shardGoClosure struct {
	capacity int
	hits     atomic.Int64
}

func (s *shardGoClosure) init() {
	*s = shardGoClosure{capacity: 1} // want "struct shardGoClosure .* is written without sync/atomic"
}

func (s *shardGoClosure) inc() {
	s.hits.Add(1)
}

func UseShardGoClosure() {
	var s shardGoClosure
	go func() {
		s.init()
	}()
}

// Unsafe: interface invocation (go iface.Init()).
type inits interface {
	Init()
}

type shardIface struct {
	capacity int
	hits     atomic.Int64
}

func (s *shardIface) Init() {
	*s = shardIface{capacity: 1} // want "struct shardIface .* is written without sync/atomic"
}

func (s *shardIface) inc() {
	s.hits.Add(1)
}

func UseShardIface() {
	var s shardIface
	s.Init()
	var iface inits = &s
	go iface.Init()
}

// Unsafe: bound method value escape (f := s.init; go f()).
type shardBound struct {
	capacity int
	hits     atomic.Int64
}

func (s *shardBound) init() {
	*s = shardBound{capacity: 1} // want "struct shardBound .* is written without sync/atomic"
}

func (s *shardBound) inc() {
	s.hits.Add(1)
}

func UseShardBound() {
	var s shardBound
	s.init()
	f := s.init
	go f()
}

// Unsafe: receiver already published by preceding go s.inc() before s.init().
type shardPublished struct {
	capacity int
	hits     atomic.Int64
}

func (s *shardPublished) init() {
	*s = shardPublished{capacity: 1} // want "struct shardPublished .* is written without sync/atomic"
}

func (s *shardPublished) inc() {
	s.hits.Add(1)
}

func UseShardPublished() {
	var s shardPublished
	go s.inc()
	s.init()
}

// Unsafe: repeated s.init() calls where first call launches a worker.
type shardRepeated struct {
	capacity int
	hits     atomic.Int64
}

func (s *shardRepeated) init() {
	*s = shardRepeated{capacity: 1} // want "struct shardRepeated .* is written without sync/atomic"
	go s.inc()
}

func (s *shardRepeated) inc() {
	s.hits.Add(1)
}

func UseShardRepeated() {
	var s shardRepeated
	s.init()
	s.init()
}

// Unsafe: helper call launching goroutine before *s = T{} inside init.
type shardHelperGo struct {
	capacity int
	hits     atomic.Int64
}

func (s *shardHelperGo) start() {
	go s.inc()
}

func (s *shardHelperGo) init() {
	s.start()
	*s = shardHelperGo{capacity: 1} // want "struct shardHelperGo .* is written without sync/atomic"
}

func (s *shardHelperGo) inc() {
	s.hits.Add(1)
}

func UseShardHelperGo() {
	var s shardHelperGo
	s.init()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleMixedAtomic: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "atomicinit")
}

func TestDeferredSendAfterClose(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"defersend/defersend.go": `package defersend

import "os"

func sendHelper(ch chan int, v int) {
	ch <- v
}

func closeOrPanic(ch chan int, b bool) {
	if b {
		panic("boom")
	}
	close(ch)
}

// --- Positives ---

func DeferSendBeforeDirectClose() {
	ch := make(chan int, 1)
	defer func() { // want "deferred send on channel .* runs after .* was closed"
		ch <- 1
	}()
	close(ch)
}

func DirectCloseBeforeDeferSend() {
	ch := make(chan int, 1)
	close(ch)
	defer func() { // want "deferred send on channel .* runs after .* was closed"
		ch <- 1
	}()
}

func DeferHelperSendBeforeDirectClose() {
	ch := make(chan int, 1)
	defer sendHelper(ch, 1) // want "deferred send on channel .* runs after .* was closed"
	close(ch)
}

func ConditionalDeferSendBeforeClose(b bool) {
	ch := make(chan int, 1)
	if b {
		defer sendHelper(ch, 1) // want "deferred send on channel .* runs after .* was closed"
	}
	close(ch)
}

func DeferClosureCallingSendHelper() {
	ch := make(chan int, 1)
	defer func() { // want "deferred send on channel .* runs after .* was closed"
		sendHelper(ch, 1)
	}()
	close(ch)
}

func DeferSendThenPanic() {
	ch := make(chan int, 1)
	defer func() { // want "deferred send on channel .* runs after .* was closed"
		ch <- 1
		panic("after send")
	}()
	close(ch)
}

func LIFODeferSendBeforeDeferClose() {
	ch := make(chan int, 1)
	defer func() { // want "deferred send on channel .* is registered before deferred close"
		ch <- 1
	}()
	defer close(ch)
}

func LIFODeferSendBeforeDeferClosureClose() {
	ch := make(chan int, 1)
	defer sendHelper(ch, 1) // want "deferred send on channel .* is registered before deferred close"
	defer func() {
		close(ch)
	}()
}

// --- Negatives ---

// Safe: defer close registered first runs AFTER defer send registered second (LIFO).
func SafeLIFODeferCloseBeforeDeferSend() {
	ch := make(chan int, 1)
	defer close(ch)
	defer func() {
		ch <- 1
	}()
}

// Safe: later defer os.Exit prevents earlier deferred send from running.
func SafeLaterDeferOSExit() {
	ch := make(chan int, 1)
	defer sendHelper(ch, 1)
	close(ch)
	defer os.Exit(1)
}

func SafeLaterDeferOSExitLIFO() {
	ch := make(chan int, 1)
	defer sendHelper(ch, 1)
	defer close(ch)
	defer os.Exit(1)
}

// Safe: helper may panic before closing ch, in which case deferred send runs on an open ch.
func SafeHelperCloseOrPanic(b bool) {
	ch := make(chan int, 1)
	defer sendHelper(ch, 1)
	closeOrPanic(ch, b)
}

func SafeDeferSendWithRecover() {
	ch := make(chan int, 1)
	defer func() {
		defer func() { _ = recover() }()
		ch <- 1
	}()
	close(ch)
}

func SafeConditionalDeferSend(send bool) {
	ch := make(chan int, 1)
	defer func() {
		if send {
			ch <- 1
		}
	}()
	close(ch)
}

func SafeDeferSelectDefault() {
	ch := make(chan int, 1)
	defer func() {
		select {
		case ch <- 1:
		default:
		}
	}()
	close(ch)
}

type holder struct {
	ch chan int
}

func SafeDeferSendAfterReassign(h *holder) {
	defer sendHelper(h.ch, 1)
	h.ch = make(chan int, 1)
	close(h.ch)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleSendAfterClose: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "defersend")
}

func TestMixedAtomicLoopWaitAndExternalCallback(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"ext/ext.go": `package ext

type Hooks struct {
	OnBegin func()
	OnEnd   func()
}

func Register(h Hooks) {}
func Run(fn func())    { fn() }
`,
		"p/p.go": `package p

import (
	"ext"
	"sync"
	"sync/atomic"
)

// Unsafe (pebble/bec1aa20c1 pattern): plain read before Cond.Wait inside a
// genuine loop with a reachable back-edge while an external callback increments
// the counter atomically without locks.
type Runner struct {
	cond  *sync.Cond
	ended int64
	start int64
}

func (r *Runner) hooks() ext.Hooks {
	return ext.Hooks{
		OnBegin: func() {
			atomic.AddInt64(&r.start, 1)
		},
	}
}

func (r *Runner) waitLoop() {
	r.cond.L.Lock()
	for {
		if r.ended < r.start { // want "Runner.start is read without sync/atomic"
			r.cond.Wait()
		}
		if r.ended == 10 {
			r.cond.L.Unlock()
			return
		}
	}
}

// Unsafe: conditional wait leaves an unsynchronized path from entry to read.
type CondWaitCounter struct {
	done  chan struct{}
	count int64
}

func (d *CondWaitCounter) Inc() {
	atomic.AddInt64(&d.count, 1)
}

func (d *CondWaitCounter) BadCondWait(ok bool) int64 {
	if ok {
		<-d.done
	}
	return d.count // want "CondWaitCounter.count is read without sync/atomic"
}

// Safe: every path from entry to plain read passes through a signal.
type DoneCounter struct {
	done1 chan struct{}
	done2 chan struct{}
	count int64
}

func (d *DoneCounter) Inc() {
	atomic.AddInt64(&d.count, 1)
}

func (d *DoneCounter) ReadAfterDone(ok bool) int64 {
	if ok {
		<-d.done1
	} else {
		<-d.done2
	}
	return d.count
}

// Safe: external struct populated locally and invoked under lock.
type LocalExtStruct struct {
	mu    sync.Mutex
	count int64
}

func (l *LocalExtStruct) Inc() {
	h := ext.Hooks{
		OnBegin: func() {
			atomic.AddInt64(&l.count, 1)
		},
	}
	l.mu.Lock()
	h.OnBegin()
	l.mu.Unlock()
}

func (l *LocalExtStruct) Read() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count
}

// Safe: synchronous external callback invoked while caller holds unexported lock.
type SyncExtUnderLock struct {
	mu    sync.Mutex
	count int64
}

func (s *SyncExtUnderLock) Inc() {
	s.mu.Lock()
	defer s.mu.Unlock()
	ext.Run(func() {
		atomic.AddInt64(&s.count, 1)
	})
}

func (s *SyncExtUnderLock) Read() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

// Safe: local helper passes callback under lock (cannot prove disjoint locks).
type LocalLocked struct {
	mu    sync.Mutex
	count int64
}

func (l *LocalLocked) withLock(fn func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fn()
}

func (l *LocalLocked) Inc() {
	l.withLock(func() {
		atomic.AddInt64(&l.count, 1)
	})
}

func (l *LocalLocked) Read() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count
}

// Safe: exported lock field could be held by external caller invoking callback.
type ExportedLock struct {
	Mu    sync.Mutex
	count int64
}

func (e *ExportedLock) Register() {
	ext.Register(ext.Hooks{
		OnBegin: func() {
			atomic.AddInt64(&e.count, 1)
		},
	})
}

func (e *ExportedLock) Read() int64 {
	e.Mu.Lock()
	defer e.Mu.Unlock()
	return e.count
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{
		Rules: map[string]bool{report.RuleMixedAtomic: true},
	})
	analyzertest.Run(t, dir, diagOnly(a), "p")
}
