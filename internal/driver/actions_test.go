package driver

import (
	"go/types"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
)

func TestNewActions(t *testing.T) {
	base := &analysis.Analyzer{Name: "base"}
	mid := &analysis.Analyzer{Name: "mid", Requires: []*analysis.Analyzer{base}}
	dup := &analysis.Analyzer{Name: "dup", Requires: []*analysis.Analyzer{base, base}}
	top := &analysis.Analyzer{Name: "top", Requires: []*analysis.Analyzer{mid, dup}}

	actions := newActions([]*analysis.Analyzer{top, mid})
	for a, want := range map[*analysis.Analyzer]int32{
		top:  1, // the caller
		mid:  2, // the caller and top
		dup:  1, // top
		base: 3, // mid, and dup two times
	} {
		if got := actions[a].users.Load(); got != want {
			t.Errorf("%s has %d users, want %d", a.Name, got, want)
		}
	}
}

func TestFilterDepAnalyzers(t *testing.T) {
	s, err := suite.New(suite.Config{Locks: locks.DefaultConfig(), Enable: []string{"all"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &run{
		suite:   s,
		filters: factFilters(s.Analyzers, s.DepAnalyzers),
	}
	plain := types.NewPackage("example.com/plain", "plain")
	checked := &checkedPackage{types: plain, syntax: &syntax{}}
	facts := newFactSet(plain, nil)

	kept := r.filterDepAnalyzers(s.DepAnalyzers, checked, facts)
	var keptNames []string
	for _, a := range kept {
		keptNames = append(keptNames, a.Name)
	}
	for _, skipped := range []string{"gotchaprovenance", "gotcharandomtexts", "gotcharequestpanics"} {
		if slices.Contains(keptNames, skipped) {
			t.Errorf("expected %s to be filtered out for plain package, kept=%v", skipped, keptNames)
		}
	}
	for _, wanted := range []string{"gotchalockset", "gotchanowait", "gotcharaces", "gotchanoreturn"} {
		if !slices.Contains(keptNames, wanted) {
			t.Errorf("expected %s to be kept for plain package, kept=%v", wanted, keptNames)
		}
	}

	// skipFactPkg (e.g. sync) drops gotcharaces while keeping gotchalockset.
	syncPkg := types.NewPackage("sync", "sync")
	syncChecked := &checkedPackage{types: syncPkg, syntax: &syntax{}}
	syncKept := r.filterDepAnalyzers(s.DepAnalyzers, syncChecked, newFactSet(syncPkg, nil))
	var syncNames []string
	for _, a := range syncKept {
		syncNames = append(syncNames, a.Name)
	}
	if slices.Contains(syncNames, "gotcharaces") {
		t.Errorf("expected gotcharaces to be filtered out for sync, kept=%v", syncNames)
	}
	if !slices.Contains(syncNames, "gotchalockset") {
		t.Errorf("expected gotchalockset to be kept for sync, kept=%v", syncNames)
	}

	// A suite of unsafe rules without conditions skips all dep analyzers for a plain package.
	unsafeSuite, err := suite.New(suite.Config{Locks: locks.DefaultConfig(), Enable: []string{report.RuleUintptrSafepoint, report.RuleCgoNestedPtr}})
	if err != nil {
		t.Fatal(err)
	}
	ru := &run{
		suite:   unsafeSuite,
		filters: factFilters(unsafeSuite.Analyzers, unsafeSuite.DepAnalyzers),
	}
	if got := ru.filterDepAnalyzers(unsafeSuite.DepAnalyzers, checked, facts); len(got) != 0 {
		t.Errorf("unsafe-only suite kept %d dep analyzers for plain package, want 0", len(got))
	}
}
