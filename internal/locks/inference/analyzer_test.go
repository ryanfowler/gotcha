package inference_test

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/locks/inference"
	"github.com/ryanfowler/gotcha/internal/report"
)

func testdata(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestPositives checks the accesses that must be reported.
func TestPositives(t *testing.T) {
	analysistest.Run(t, testdata(t), inference.Analyzer, "inference/positives")
}

// TestProven checks the difference between a proven defect and an outlier.
func TestProven(t *testing.T) {
	res := analysistest.Run(t, testdata(t), inference.Analyzer, "inference/proven")
	for _, r := range res {
		for _, f := range r.Result.(*inference.Result).Findings {
			want := report.RuleUnlockedOutlier
			if strings.Contains(f.Message, "then released") {
				want = report.RuleUnlockedFieldAccess
			}
			if f.Rule != want {
				t.Errorf("line %d: rule %s, want %s", f.Line, f.Rule, want)
			}
		}
	}
}

// TestTraps checks code that looks unsafe and is not: no diagnostics.
func TestTraps(t *testing.T) {
	analysistest.Run(t, testdata(t), inference.Analyzer, "inference/traps")
}

// TestIncludeTests checks that test files are skipped by default and
// analyzed with -include-tests.
func TestIncludeTests(t *testing.T) {
	cfg := inference.DefaultConfig()
	cfg.IncludeTests = true
	analysistest.Run(t, testdata(t), inference.NewAnalyzer(cfg), "inference/tests")

	res := analysistest.Run(discard{t}, testdata(t), inference.Analyzer, "inference/tests")
	for _, r := range res {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics without -include-tests, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

// TestRuleFilter checks that disabled rules emit no diagnostics and that
// disabling unlocked-field-access does not relabel proven defects as outliers.
func TestRuleFilter(t *testing.T) {
	cfg := inference.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedFieldAccess: true}
	var provenCount int
	for _, r := range analysistest.Run(discard{t}, testdata(t), inference.NewAnalyzer(cfg), "inference/proven") {
		for _, f := range r.Result.(*inference.Result).Findings {
			if f.Rule != report.RuleUnlockedFieldAccess {
				t.Errorf("line %d: unexpected rule %s", f.Line, f.Rule)
			}
			provenCount++
		}
		for _, d := range r.Diagnostics {
			if d.Category != report.RuleUnlockedFieldAccess {
				t.Errorf("unexpected diagnostic category %s", d.Category)
			}
		}
	}
	if provenCount == 0 {
		t.Error("expected at least one unlocked-field-access finding")
	}

	// Enabling only unlocked-access-outlier must not emit the proven defects.
	allProven := make(map[int]bool)
	for _, r := range analysistest.Run(discard{t}, testdata(t), inference.Analyzer, "inference/proven") {
		for _, f := range r.Result.(*inference.Result).Findings {
			if f.Rule == report.RuleUnlockedFieldAccess {
				allProven[f.Line] = true
			}
		}
	}
	outlierCfg := inference.DefaultConfig()
	outlierCfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true}
	for _, r := range analysistest.Run(discard{t}, testdata(t), inference.NewAnalyzer(outlierCfg), "inference/proven") {
		for _, f := range r.Result.(*inference.Result).Findings {
			if f.Rule != report.RuleUnlockedOutlier {
				t.Errorf("line %d: unexpected rule %s", f.Line, f.Rule)
			}
			if allProven[f.Line] {
				t.Errorf("line %d: proven defect was relabeled as %s", f.Line, f.Rule)
			}
		}
	}
}

// discard hides the "no diagnostic was reported" errors of a run whose
// diagnostics the test checks itself.
type discard struct{ *testing.T }

func (discard) Errorf(string, ...any) {}

// TestMatrix checks the lock-access matrix of one struct.
func TestMatrix(t *testing.T) {
	res := analysistest.Run(t, testdata(t), inference.Analyzer, "inference/positives")
	found := false
	for _, r := range res {
		for _, m := range r.Result.(*inference.Result).Matrices {
			if m.Struct != "Store" {
				continue
			}
			found = true
			if m.Outliers != 2 {
				t.Errorf("Store has %d outliers, want 2", m.Outliers)
			}
			for _, f := range m.Fields {
				if f.Name != "items" {
					continue
				}
				if f.Guard != "Store.mu" || f.Protected != 5 || f.Total != 6 {
					t.Errorf("items: guard %q %d/%d, want Store.mu 5/6", f.Guard, f.Protected, f.Total)
				}
				status := make(map[string]string)
				for _, c := range f.Cells {
					status[c.Method] = c.Status
				}
				if status["Peek"] != "unlocked" || status["Get"] != "lock" || status["NewStore"] != "exempt" {
					t.Errorf("cell status = %v", status)
				}
			}
		}
	}
	if !found {
		t.Error("no matrix for Store")
	}
}

// TestPrecision checks small programs that are safe for a reason that
// the analysis must respect. Each directory holds one program, and none
// of them has a diagnostic.
func TestPrecision(t *testing.T) {
	analysistest.Run(t, testdata(t), inference.Analyzer, "inference/precision/...")
}

// TestThresholds checks the inference thresholds at their limits.
func TestThresholds(t *testing.T) {
	analysistest.Run(t, testdata(t), inference.Analyzer, "inference/thresholds/...")

	for name, change := range map[string]func(*inference.Config){
		"min-accesses 5":      func(c *inference.Config) { c.MinAccesses = 5 },
		"dominance-ratio 0.8": func(c *inference.Config) { c.DominanceRatio = 0.8 },
	} {
		cfg := inference.DefaultConfig()
		change(&cfg)
		res := analysistest.Run(discard{t}, testdata(t), inference.NewAnalyzer(cfg), "inference/thresholds/limit")
		for _, r := range res {
			if n := len(r.Diagnostics); n != 0 {
				t.Errorf("%s: %d diagnostics, want 0", name, n)
			}
		}
	}
}

// TestFlags checks that the analyzer flags change its configuration.
func TestFlags(t *testing.T) {
	a := inference.NewAnalyzer(inference.DefaultConfig())
	if err := a.Flags.Set("min-accesses", "5"); err != nil {
		t.Fatal(err)
	}
	res := analysistest.Run(discard{t}, testdata(t), a, "inference/thresholds/limit")
	for _, r := range res {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("-min-accesses=5: %d diagnostics, want 0", n)
		}
	}
}
