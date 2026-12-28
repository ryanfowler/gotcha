package checks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/checks"
)

const testdata = "../../../testdata"

func TestAlign(t *testing.T) {
	analyzertest.Run(t, testdata, checks.Analyzer, "unsafechecks/align")
}

func TestAtomicAlign(t *testing.T) {
	analyzertest.Run(t, testdata, checks.Analyzer, "unsafechecks/atomicalign")
}

func TestReadOnly(t *testing.T) {
	analyzertest.Run(t, testdata, checks.Analyzer, "unsafechecks/readonly")
}

// TestFindings checks the structured findings: one finding for each message
// and source line, with the data that report.Emit takes from the syntax of the
// package.
func TestFindings(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import "unsafe"

func Twice(s string) {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	b[0], b[1] = 'x', 'y' // want "write to a byte slice"
}
`,
	})
	for _, r := range analyzertest.Run(t, dir, checks.Analyzer, "p") {
		findings := r.Result.(*checks.Result).Findings
		if len(findings) != 1 {
			t.Fatalf("%d findings, want 1: %+v", len(findings), findings)
		}
		f := findings[0]
		if f.Func != "p.Twice" || f.Exposure == "" {
			t.Errorf("Func = %q, Exposure = %q: want p.Twice and an exposure", f.Func, f.Exposure)
		}
		if len(f.Evidence) != 1 {
			t.Errorf("%d evidence steps, want 1", len(f.Evidence))
		}
	}
}

// TestIncludeTests checks that _test.go files are skipped unless IncludeTests is set.
func TestIncludeTests(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": "package p\n",
		"p/p_test.go": `package p

import "unsafe"

func bad(s string) {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	b[0] = 'x' // want "write to a byte slice"
}
`,
	})

	analyzertest.Run(t, dir, checks.NewAnalyzer(checks.Config{IncludeTests: true}), "p")
	for _, r := range analyzertest.Run(discard{t}, dir, checks.Analyzer, "p") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics without IncludeTests, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

// TestRuleFilter checks that disabled rules emit no diagnostics and that
// mutating cfg.Rules after NewAnalyzer does not affect or panic the analyzer.
func TestRuleFilter(t *testing.T) {
	rules := map[string]bool{report.RuleAtomicAlign32: true}
	onlyAtomic := checks.NewAnalyzer(checks.Config{Rules: rules})
	rules[report.RuleReadonlyMutation] = true
	for _, r := range analyzertest.Run(discard{t}, testdata, onlyAtomic, "unsafechecks/readonly") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics with only atomic-align-32 enabled, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

type discard struct{ *testing.T }

func (discard) Errorf(string, ...any) {}

func TestUnsafeAddAlign(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"p/p.go": `package p

import "unsafe"

func BadAddOutOfBounds() uint64 {
	var buf [8]byte
	return *(*uint64)(unsafe.Add(unsafe.Pointer(&buf[0]), 4)) // want "the code uses 8 bytes at this address, but the object has only 4"
}

func BadAddMisalignedPtr() *int {
	var buf [16]byte
	return *(**int)(unsafe.Add(unsafe.Pointer(&buf[0]), 1)) // want "the address may not be aligned for the new type"
}

func GoodAddInBounds() uint32 {
	var buf [8]byte
	return *(*uint32)(unsafe.Add(unsafe.Pointer(&buf[0]), 4))
}

func BadAddSliceNoDoubleReport() []*int {
	var buf [16]byte
	p := (**int)(unsafe.Add(unsafe.Pointer(&buf[0]), 1)) // want "the address may not be aligned for the new type"
	return unsafe.Slice(p, 1)
}
`,
	})
	analyzertest.Run(t, dir, checks.Analyzer, "p")
}

func TestAnalyzerDoesNotNeedSyntax(t *testing.T) {
	if engine.NeedsSyntax(checks.Analyzer) {
		t.Fatal("checks.Analyzer must not require engine.Syntax")
	}
}
