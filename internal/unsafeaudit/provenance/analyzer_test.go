package provenance_test

import (
	"go/ast"
	"go/types"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/unsafeaudit/provenance"
)

func testdata(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPositives(t *testing.T) {
	analysistest.Run(t, testdata(t), provenance.Analyzer, "provenance/positives")
}

func TestTraps(t *testing.T) {
	analysistest.Run(t, testdata(t), provenance.Analyzer, "provenance/traps")
}

// TestFacts checks the exported summaries and their use in another
// package.
func TestFacts(t *testing.T) {
	analysistest.Run(t, testdata(t), provenance.Analyzer, "provenance/dep", "provenance/cross")
}

// dump reports what Result gives to other analyzers: the provenance of
// each returned value, the mutated arguments of each call, and each
// call of a C function.
var dump = &analysis.Analyzer{
	Name:     "dump",
	Doc:      "reports the results of the provenance analyzer",
	Requires: []*analysis.Analyzer{buildssa.Analyzer, provenance.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		res := pass.ResultOf[provenance.Analyzer].(*provenance.Result)
		for _, fn := range pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA).SrcFuncs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					switch x := instr.(type) {
					case *ssa.Return:
						if len(x.Results) != 1 || !ast.IsExported(fn.Name()) {
							continue
						}
						p := res.Of(x.Results[0])
						msg := "of: " + p.Kind.String()
						if p.OriginType != nil {
							msg += " " + types.TypeString(p.OriginType, nil)
						}
						if p.SafepointHit.IsValid() {
							msg += " crossed"
						}
						pass.Reportf(x.Pos(), "%s", msg)
					case *ssa.Call:
						var names []string
						for _, arg := range res.Mutated(x) {
							names = append(names, arg.Name())
						}
						if len(names) > 0 {
							pass.Reportf(x.Pos(), "mutated: %s", strings.Join(names, ", "))
						}
						if callee := x.Common().StaticCallee(); callee != nil {
							if name, ok := provenance.CFuncName(callee); ok {
								pass.Reportf(x.Pos(), "C function %s", name)
							}
						}
					}
				}
			}
		}
		return nil, nil
	},
}

// TestResult checks the API that the other checks of Module B use.
func TestResult(t *testing.T) {
	analysistest.Run(t, testdata(t), dump, "provenance/api")
}

// TestIncludeTests checks that _test.go files are skipped unless IncludeTests is set.
func TestIncludeTests(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": "package p\n\nfunc pause() {}\n",
		"p/p_test.go": `package p

import "unsafe"

func bad(p *int) *int {
	u := uintptr(unsafe.Pointer(p))
	pause()
	return (*int)(unsafe.Pointer(u)) // want "GC safepoint"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	analysistest.Run(t, dir, provenance.NewAnalyzer(provenance.Config{IncludeTests: true}), "p")
	for _, r := range analysistest.Run(discard{t}, dir, provenance.Analyzer, "p") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics without IncludeTests, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

type discard struct{ *testing.T }

func (discard) Errorf(string, ...any) {}

// TestRealPackages runs the analyzer over standard-library packages
// that are full of valid unsafe code. Every finding there is a false
// positive.
func TestRealPackages(t *testing.T) {
	if testing.Short() {
		t.Skip("loads and analyzes large packages")
	}
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax}, "syscall", "reflect", "strings", "os")
	if err != nil {
		t.Fatal(err)
	}
	graph, err := checker.Analyze([]*analysis.Analyzer{provenance.Analyzer}, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for act := range graph.All() {
		if act.Err != nil {
			t.Errorf("%s: %v", act, act.Err)
		}
		if res, ok := act.Result.(*provenance.Result); ok {
			for _, f := range res.Findings {
				t.Errorf("%s: unexpected finding: %s", act.Package.PkgPath, f.Message)
			}
		}
	}
}
