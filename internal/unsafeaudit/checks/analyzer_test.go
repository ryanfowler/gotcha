package checks_test

import (
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/checks"
)

func testdata(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAlign(t *testing.T) {
	analyzertest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/align")
}

func TestAtomicAlign(t *testing.T) {
	analyzertest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/atomicalign")
}

func TestReadOnly(t *testing.T) {
	analyzertest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/readonly")
}

func TestLegacyHeader(t *testing.T) {
	analyzertest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/legacy")
}

// TestCgoStub checks the cgo rule on a package that mimics the stubs
// that cgo generates. It needs no C compiler.
func TestCgoStub(t *testing.T) {
	analyzertest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/cgostub")
}

func TestSafepointPositives(t *testing.T) {
	analyzertest.Run(t, testdata(t), checks.Analyzer, "provenance/positives")
}

func TestSafepointTraps(t *testing.T) {
	analyzertest.Run(t, testdata(t), checks.Analyzer, "provenance/traps")
}

func TestSafepointCrossPkg(t *testing.T) {
	analyzertest.Run(t, testdata(t), checks.Analyzer, "provenance/cross")
}

// TestSafepointFindings checks the structured findings of uintptr-safepoint:
// one finding for each message and source line, with a title, and with the
// data that report.Emit takes from the syntax of the package.
func TestSafepointFindings(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import "unsafe"

func pause() {}

func Twice(p *int) (*int, *int) {
	u := uintptr(unsafe.Pointer(p))
	pause()
	return (*int)(unsafe.Pointer(u)), (*int)(unsafe.Pointer(u)) // want "GC safepoint"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for _, r := range analyzertest.Run(t, dir, checks.Analyzer, "p") {
		findings := r.Result.(*checks.Result).Findings
		if len(findings) != 1 {
			t.Fatalf("%d findings, want 1: %+v", len(findings), findings)
		}
		f := findings[0]
		if want := "uintptr is converted back to unsafe.Pointer after a GC safepoint"; f.Title != want {
			t.Errorf("Title = %q, want %q", f.Title, want)
		}
		if f.Func != "p.Twice" || f.Exposure == "" {
			t.Errorf("Func = %q, Exposure = %q: want p.Twice and an exposure", f.Func, f.Exposure)
		}
		if len(f.Evidence) != 3 {
			t.Errorf("%d evidence steps, want 3", len(f.Evidence))
		}
	}
}

// TestIncludeTests checks that _test.go files are skipped unless IncludeTests is set.
func TestIncludeTests(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": "package p\n\nfunc pause() {}\n",
		"p/p_test.go": `package p

import (
	"reflect"
	"unsafe"
)

func badSafepoint(p *int) *int {
	u := uintptr(unsafe.Pointer(p))
	pause()
	return (*int)(unsafe.Pointer(u)) // want "GC safepoint"
}

func badHeader(b []byte) []byte {
	var h reflect.SliceHeader
	h.Data = uintptr(unsafe.Pointer(&b[0]))
	h.Len = len(b)
	h.Cap = len(b)
	return *(*[]byte)(unsafe.Pointer(&h)) // want "reflect.SliceHeader"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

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
	rules := map[string]bool{report.RuleUnsafeAlign: true}
	onlyAlign := checks.NewAnalyzer(checks.Config{Rules: rules})
	// Mutating the caller's map after construction must not enable provenance rules.
	rules[report.RuleUintptrSafepoint] = true
	rules[report.RuleLegacyHeader] = true
	for _, pkg := range []string{"unsafechecks/legacy", "provenance/positives"} {
		for _, r := range analyzertest.Run(discard{t}, testdata(t), onlyAlign, pkg) {
			if n := len(r.Diagnostics); n != 0 {
				t.Errorf("%s: %d diagnostics with only unsafe-align enabled, want 0", r.Pass.Pkg.Path(), n)
			}
		}
	}
}

type discard struct{ *testing.T }

func (discard) Errorf(string, ...any) {}

func TestDeferredKeepAliveAndUnsafeAddAlign(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import (
	"reflect"
	"runtime"
	"unsafe"
)

func GoodDeferredKeepAlive(s string) []byte {
	defer runtime.KeepAlive(s)
	sh := (*reflect.StringHeader)(unsafe.Pointer(&s))
	h := reflect.SliceHeader{Data: sh.Data, Len: sh.Len, Cap: sh.Len}
	return *(*[]byte)(unsafe.Pointer(&h))
}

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
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, checks.Analyzer, "p")
}
