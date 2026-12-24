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
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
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

// TestFacts checks the exported unsafe summaries of provenance.Analyzer.
func TestFacts(t *testing.T) {
	analyzertest.Run(t, testdata(t), provenance.Analyzer, "provenance/dep")
}

// dump reports what Result gives to other analyzers: the provenance of
// each returned value, the mutated arguments of each call, and each
// call of a C function.
var dump = &analysis.Analyzer{
	Name:     "dump",
	Doc:      "reports the results of the provenance analyzer",
	Requires: []*analysis.Analyzer{engine.Analyzer, provenance.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		res := pass.ResultOf[provenance.Analyzer].(*provenance.Result)
		for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).SSA.SrcFuncs {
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

// TestResult checks the API that the other checks of the unsafe module use.
func TestResult(t *testing.T) {
	analyzertest.Run(t, testdata(t), dump, "provenance/api")
}

// TestRealPackages runs the analyzer over standard-library packages
// that are full of valid unsafe code. Every safepoint violation there is a false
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
			for _, sp := range res.Safepoints {
				t.Errorf("%s: unexpected finding: %s", act.Package.PkgPath, sp.Message)
			}
		}
	}
}

func TestFactsOnlyClosureReadOnly(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p // want package:"pkg-readonly"

import "unsafe"

func F(s string) []byte { // want F:"returns-readonly"
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	return func() []byte { return b }()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, provenance.FactsOnlyAnalyzer, "p")
}
