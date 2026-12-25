package lockset_test

import (
	"go/ast"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/lockset"
)

// TestRealPackages runs the analyzer over standard-library packages that
// use locks in many different ways. The test fails if the analyzer
// panics or returns an error. It also checks one property of the
// results: few exported functions return with a changed lock state.
func TestRealPackages(t *testing.T) {
	if testing.Short() {
		t.Skip("loads and analyzes large packages")
	}
	t.Parallel()
	cfg := &packages.Config{Mode: packages.LoadAllSyntax, Tests: true}
	pkgs, err := packages.Load(cfg, "sync", "net/http", "database/sql", "go/types", "iter")
	if err != nil {
		t.Fatal(err)
	}
	graph, err := checker.Analyze([]*analysis.Analyzer{lockset.Analyzer}, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	touches, exported, unbalanced := 0, 0, 0
	for act := range graph.All() {
		if act.Err != nil {
			t.Errorf("%s: %v", act, act.Err)
		}
		if res, ok := act.Result.(*lockset.Result); ok {
			for _, fi := range res.Funcs {
				touches += len(fi.Touches)
				if fi.Fn.Parent() != nil || !ast.IsExported(fi.Fn.Name()) {
					continue
				}
				exported++
				// An exported function rarely returns with a changed
				// lock state. Many such summaries mean that the
				// dataflow lost track of a lock.
				if sum := fi.Summary; len(sum.Acquires)+len(sum.Releases) > 0 {
					unbalanced++
					t.Logf("%s: %s", fi.Fn, sum)
				}
			}
		}
	}
	if touches == 0 {
		t.Error("no field accesses recorded")
	}
	if unbalanced*50 > exported {
		t.Errorf("%d of %d exported functions change the lock state; want at most 2%%", unbalanced, exported)
	}
}
