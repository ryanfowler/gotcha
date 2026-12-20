package races

import (
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestClassifyReason(t *testing.T) {
	cases := []struct {
		entry string
		want  string
	}{
		{"a.go:10: unresolved interface call", CategoryDispatch},
		{"a.go:10: unresolved goroutine target", CategoryDispatch},
		{"a.go:10: unresolved function value", CategoryDispatch},
		{"a.go:10: conditional access omitted from caller summary", CategoryBranch},
		{"a.go:10: guard is false or cannot be resolved at launch", CategoryBranch},
		{"a.go:10: analysis assumes an order or no overlap", CategoryLifetime},
		{"a.go:10: analysis assumes the return waits for the goroutine", CategoryLifetime},
		{"a.go:10: pool-use-after-put: silent (detached or caller-owned slice)", CategoryLifetime},
		{"a.go:10: protected-data: pkg.S.x silent (reference removed from container)", CategoryLifetime},
		{"a.go:10: possible common lock", CategorySync},
		{"a.go:10: mixed-atomic-access: g silent (preceding signal)", CategorySync},
		{"a.go:10: protected-data: pkg.S.x silent (holds pkg.S.mu)", CategorySync},
		{"a.go:10: goroutines work on separate values", CategoryAlias},
		{"a.go:10: summary truncated: access limit reached", CategorySummaryLimits},
		{"a.go:10: imported package fact was truncated", CategoryMissingFacts},
		{"a.go:10: no goroutine race decision recorded", CategoryMissingEffects},
		{"a.go:10: pool-use-after-put: reported", ""},
		{"a.go:10: summary refined after access limit reached", ""},
	}
	for _, tc := range cases {
		if got := ClassifyReason(tc.entry); got != tc.want {
			t.Errorf("ClassifyReason(%q) = %q, want %q", tc.entry, got, tc.want)
		}
	}
}

func TestTraceCategories(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "demo.go")
	if err := os.WriteFile(file, []byte("package demo\n"), 0644); err != nil {
		t.Fatal(err)
	}
	tr, err := NewTrace(file + ":5")
	if err != nil {
		t.Fatal(err)
	}
	if got := tr.Categories(); !slices.Equal(got, []string{CategoryMissingFacts}) {
		t.Fatalf("unanalyzed categories = %v, want [%s]", got, CategoryMissingFacts)
	}
	tr.markFile(file)
	if got := tr.Categories(); !slices.Equal(got, []string{CategoryMissingEffects}) {
		t.Fatalf("empty analyzed categories = %v, want [%s]", got, CategoryMissingEffects)
	}
	pos := token.Position{Filename: file, Line: 5, Column: 1}
	tr.Record(pos, "unresolved interface call")
	tr.Record(pos, "possible common lock")
	tr.Record(pos, "summary truncated: access limit reached")
	want := []string{CategoryDispatch, CategorySummaryLimits, CategorySync}
	if got := tr.Categories(); !slices.Equal(got, want) {
		t.Fatalf("categories = %v, want %v", got, want)
	}
}

func TestAggregateSuppressions(t *testing.T) {
	reasons := []string{
		"resource-leak: file from Open silent (unknown: ownership handed to unknown use at a.go:9)",
		"resource-leak: file from Open silent (disproven: every feasible path releases or transfers ownership)",
		"resource-leak: file from Open silent (unknown: path-state budget exceeded)",
		"goroutine-race: branch excluded (constructor invariant: serviceExport.acc is always non-nil)",
		"possible common lock",
		"resource-leak: file from Open reported (leaks at a.go:12)",
	}
	agg := AggregateSuppressions(reasons)
	if agg["resource-leak"][CategoryOwnership] != 2 {
		t.Errorf("resource-leak ownership = %d, want 2", agg["resource-leak"][CategoryOwnership])
	}
	if agg["resource-leak"][CategorySummaryLimits] != 1 {
		t.Errorf("resource-leak summary-limits = %d, want 1", agg["resource-leak"][CategorySummaryLimits])
	}
	if agg["goroutine-race"][CategoryBranch] != 1 || agg["goroutine-race"][CategorySync] != 1 {
		t.Errorf("goroutine-race = %v, want branch=1 sync=1", agg["goroutine-race"])
	}
}
