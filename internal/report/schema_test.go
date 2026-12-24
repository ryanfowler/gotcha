package report

import (
	"go/token"
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
)

func TestEmit(t *testing.T) {
	fset := token.NewFileSet()
	file := fset.AddFile("/src/store.go", -1, 100)
	file.SetLines([]int{0, 10, 20, 30})
	var got []analysis.Diagnostic
	pass := &analysis.Pass{
		Fset:   fset,
		Pkg:    types.NewPackage("example.com/app", "app"),
		Report: func(d analysis.Diagnostic) { got = append(got, d) },
	}

	f := Emit(pass, RuleWriteUnderRLock, file.Pos(12), "Store.Put:Store.n", "message", []Evidence{
		{Pos: file.Pos(25), Label: "written here"},
		{Pos: token.NoPos, Label: "dropped: no position"},
	})

	want := Finding{
		Rule: RuleWriteUnderRLock, Severity: SeverityError, Message: "message",
		File: "/src/store.go", Line: 2, Column: 3,
		Package: "example.com/app", Symbol: "Store.Put:Store.n",
	}
	if len(f.Evidence) != 1 || f.Evidence[0] != (EvidenceStep{File: "/src/store.go", Line: 3, Column: 6, Label: "written here"}) {
		t.Errorf("evidence = %+v", f.Evidence)
	}
	f.Evidence = nil
	if f.ID != "" || f.Rule != want.Rule || f.Severity != want.Severity || f.Message != want.Message ||
		f.File != want.File || f.Line != want.Line || f.Column != want.Column ||
		f.Package != want.Package || f.Symbol != want.Symbol {
		t.Errorf("finding = %+v, want %+v", f, want)
	}

	if len(got) != 1 {
		t.Fatalf("%d diagnostics reported, want 1", len(got))
	}
	d := got[0]
	if d.Pos != file.Pos(12) || d.Category != RuleWriteUnderRLock || d.Message != "message" {
		t.Errorf("diagnostic = %+v", d)
	}
	if len(d.Related) != 1 || d.Related[0].Message != "written here" {
		t.Errorf("related information = %+v", d.Related)
	}
}

func TestRules(t *testing.T) {
	seen := make(map[string]bool)
	for _, r := range Rules {
		if seen[r.ID] {
			t.Errorf("rule %s is listed twice", r.ID)
		}
		seen[r.ID] = true
		if r.Severity != SeverityError && r.Severity != SeverityWarning {
			t.Errorf("rule %s has severity %q", r.ID, r.Severity)
		}
		if r.Module != ModuleLocks && r.Module != ModuleUnsafe && r.Module != ModuleRaces && r.Module != ModuleLeaks && r.Module != ModuleSecurity {
			t.Errorf("rule %s has module %q", r.ID, r.Module)
		}
		// The pretty output shows the fix below each finding.
		if n := len(r.Fix); n == 0 || n > 220 || !strings.HasSuffix(r.Fix, ".") {
			t.Errorf("rule %s has a fix that is not one short text: %q", r.ID, r.Fix)
		}
		if got, ok := LookupRule(r.ID); !ok || got != r {
			t.Errorf("LookupRule(%s) = %+v, %v", r.ID, got, ok)
		}
	}
	if _, ok := LookupRule("no-such-rule"); ok {
		t.Error("LookupRule accepts an unknown rule")
	}
}
