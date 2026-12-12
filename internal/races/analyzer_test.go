package races_test

import (
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/goguard/internal/races"
)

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
	analysistest.Run(t, testdata(t), races.Analyzer, "races/positives")
}

// TestTraps checks code that looks like a race and is not: no
// diagnostics.
func TestTraps(t *testing.T) {
	analysistest.Run(t, testdata(t), races.Analyzer, "races/traps", "races/idle")
}

func TestMixedAtomic(t *testing.T) {
	analysistest.Run(t, testdata(t), races.Analyzer, "races/atomics")
}

// TestIncludeTests checks that test files are skipped by default.
func TestIncludeTests(t *testing.T) {
	analysistest.Run(t, testdata(t), races.NewAnalyzer(races.Config{IncludeTests: true}), "races/tests")

	for _, r := range analysistest.Run(discard{t}, testdata(t), races.Analyzer, "races/tests") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics without IncludeTests, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

// discard hides the "no diagnostic was reported" errors of a run whose
// diagnostics the test checks itself.
type discard struct{ *testing.T }

func (discard) Errorf(string, ...any) {}
