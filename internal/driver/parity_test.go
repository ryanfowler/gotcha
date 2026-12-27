package driver_test

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/driver"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
)

// TestParity compares the report of the driver with a report from the driver of
// package analyzertest, which the tests of the analyzers use. That driver is
// simple: it runs the complete analyzers also on dependencies, gives the original
// types to the importers, and frees nothing.
func TestParity(t *testing.T) {
	dir := t.TempDir()
	for name, src := range parityModule {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	t.Setenv("GOWORK", "off")
	t.Setenv("GOFLAGS", "")

	for _, test := range []struct {
		name  string
		cfg   suite.Config
		rules []string // some rules that need the facts of a dependency
	}{
		{"default", suite.Config{}, []string{report.RuleGoroutineRace, report.RuleUintptrSafepoint, report.RuleResourceLeak}},
		{"all", suite.Config{Enable: []string{suite.AllRules}}, []string{report.RuleMixedAtomic, report.RuleUnlockedOutlier, report.RuleUintptrSafepoint}},
		{"locks", suite.Config{Enable: []string{report.ModuleLocks, report.RuleUnlockedOutlier}}, []string{report.RuleUnlockedOutlier}},
		{"unsafe", suite.Config{Enable: []string{report.ModuleUnsafe}}, []string{report.RuleUintptrSafepoint}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			test.cfg.Locks = locks.DefaultConfig()
			test.cfg.IncludeTests = true // as analyzertest does
			s, err := suite.New(test.cfg)
			if err != nil {
				t.Fatal(err)
			}
			// The dependency dep is not in the patterns, so the driver runs only
			// the analyzers for its facts.
			rep, broken, err := driver.Run(t.Context(), s, []string{"./app"}, driver.Options{Jobs: 4, Unsupported: true})
			if err != nil || broken != nil {
				t.Fatalf("err = %v, broken = %v", err, broken)
			}
			want := reference(t, s, dir, "./app")
			if got, want := encode(t, rep), encode(t, want); !bytes.Equal(got, want) {
				t.Errorf("the driver gives a different report:\n%s\nwant:\n%s", got, want)
			}
			for _, rule := range test.rules {
				if !slices.ContainsFunc(rep.Findings, func(f report.Finding) bool { return f.Rule == rule }) {
					t.Errorf("no finding of the rule %s, so the test does not examine its facts", rule)
				}
			}
		})
	}
}

// reference makes a report with the driver of package analyzertest.
func reference(t *testing.T, s *suite.Suite, dir, pattern string) *report.Report {
	var findings []claim.Finding
	var matrices []report.LockMatrixReport
	var summaries []*reach.Summary
	ignores := &report.IgnoreSet{}
	ignoreReader := &analysis.Analyzer{
		Name:     "parityignores",
		Doc:      "collects ignore comments for TestParity",
		Requires: []*analysis.Analyzer{engine.Syntax},
		Run:      func(*analysis.Pass) (any, error) { return nil, nil },
	}
	var syntaxRes *analyzertest.Result
	for _, r := range analyzertest.Run(ignoreWants{}, dir, ignoreReader, pattern) {
		if r.Pass.Pkg.Name() == "app" && (syntaxRes == nil || len(r.Pass.Files) > len(syntaxRes.Pass.Files)) {
			syntaxRes = r
		}
	}
	if syntaxRes != nil {
		ignores.AddFiles(syntaxRes.Pass.Fset, syntaxRes.Pass.Files)
	}
	type analyzerOut struct {
		findings  []claim.Finding
		matrices  []report.LockMatrixReport
		summaries []*reach.Summary
	}
	perAnalyzer := make([]analyzerOut, len(s.Analyzers))
	var wg sync.WaitGroup
	for i, a := range s.Analyzers {
		wg.Go(func() {
			// The results also have the package without its tests, and the main package
			// of the tests.
			var res *analyzertest.Result
			for _, r := range analyzertest.Run(ignoreWants{}, dir, a, pattern) {
				if r.Pass.Pkg.Name() == "app" && (res == nil || len(r.Pass.Files) > len(res.Pass.Files)) {
					res = r
				}
			}
			if res == nil {
				t.Errorf("%s: no result", a)
				return
			}
			var out analyzerOut
			for _, f := range s.Findings(res.Result) {
				if !ignores.Matches(f.File, f.Line, f.Rule) {
					out.findings = append(out.findings, f)
				}
			}
			out.matrices = append(out.matrices, s.Matrices(res.Result)...)
			if r, ok := res.Result.(*reach.Summary); ok {
				r.Ignore(ignores.Matches)
				out.summaries = append(out.summaries, r)
			}
			perAnalyzer[i] = out
		})
	}
	wg.Wait()
	for _, out := range perAnalyzer {
		findings = append(findings, out.findings...)
		matrices = append(matrices, out.matrices...)
		summaries = append(summaries, out.summaries...)
	}
	for _, summary := range summaries {
		s.Examine(findings, summary, nil)
	}
	return report.NewReport(report.Prepare(s.Finish(findings, summaries, true)), matrices, dir)
}

// ignoreWants ignores the diagnostics and the facts, for which the module has no "want"
// comments. An error of an analyzer has no result, so reference sees it.
type ignoreWants struct{}

func (ignoreWants) Errorf(string, ...any) {}

func encode(t *testing.T, rep *report.Report) []byte {
	var buf bytes.Buffer
	if err := rep.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The code of app has findings that depend on the facts of dep.
var parityModule = map[string]string{
	"go.mod": "module example.com/parity\n\ngo 1.24\n",
	"dep/dep.go": `package dep

import (
	"os"
	"sync"
	"unsafe"
)

type Counter struct {
	Mu sync.Mutex
	N  int64
	wg sync.WaitGroup
}

func (c *Counter) Lock()   { c.Mu.Lock() }
func (c *Counter) Unlock() { c.Mu.Unlock() }

func (c *Counter) Add() {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	c.N++
}

func (c *Counter) Plain() { c.N++ }

// Go uses a field of the group, whose name is not exported.
func (c *Counter) Go(f func()) {
	c.wg.Add(1)
	go c.run(f)
}

func (c *Counter) run(f func()) {
	defer c.wg.Done()
	f()
}

func (c *Counter) Wait() { c.wg.Wait() }

func Start(p *int) {
	go func() { *p = 1 }()
}

func Open(name string) (*os.File, error) { return os.Open(name) }

func Address(p *int) uintptr { return uintptr(unsafe.Pointer(p)) }
`,
	"app/app.go": `package app

import (
	"sync/atomic"
	"unsafe"

	"example.com/parity/dep"
)

func Race() int {
	x := 0
	dep.Start(&x)
	return x
}

func Ignored() int {
	x := 0
	dep.Start(&x) //gotcha:ignore goroutine-race a test
	return x      //gotcha:ignore goroutine-race a test
}

func Joined() int {
	x := 0
	var c dep.Counter
	c.Go(func() { x = 1 })
	c.Wait()
	return x
}

func Atomic(c *dep.Counter) int64 { return atomic.LoadInt64(&c.N) }

func Leak() error {
	f, err := dep.Open("name")
	if err != nil {
		return err
	}
	_, err = f.Stat()
	return err
}

func Pointer(p *int) *int {
	address := dep.Address(p)
	grow(1)
	return (*int)(unsafe.Pointer(address))
}

func grow(n int) []byte { return make([]byte, n<<10) }

type Box struct {
	dep.Counter
	value int
}

func (b *Box) Set(v int) {
	b.Lock()
	b.value = v
	b.Unlock()
}

func (b *Box) Swap(v int) int {
	b.Lock()
	defer b.Unlock()
	old := b.value
	b.value = v
	return old
}

func (b *Box) Double() {
	b.Lock()
	b.value *= 2
	b.Unlock()
}

func (b *Box) Peek() int { return b.value }
`,
	"app/app_test.go": `package app

import "testing"

func TestRace(t *testing.T) {
	if Race() > 1 {
		t.Fail()
	}
}
`,
}
