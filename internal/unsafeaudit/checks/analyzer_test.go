package checks_test

import (
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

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
	analysistest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/align")
}

func TestAtomicAlign(t *testing.T) {
	analysistest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/atomicalign")
}

func TestReadOnly(t *testing.T) {
	analysistest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/readonly")
}

func TestLegacyHeader(t *testing.T) {
	analysistest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/legacy")
}

// TestCgoStub checks the cgo rule on a package that mimics the stubs
// that cgo generates. It needs no C compiler.
func TestCgoStub(t *testing.T) {
	analysistest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/cgostub")
}

// TestIncludeTests checks that _test.go files are skipped unless IncludeTests is set.
func TestIncludeTests(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": "package p\n",
		"p/p_test.go": `package p

import (
	"reflect"
	"unsafe"
)

func bad(b []byte) []byte {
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

	analysistest.Run(t, dir, checks.NewAnalyzers(checks.Config{IncludeTests: true})[1], "p")
	for _, r := range analysistest.Run(discard{t}, dir, checks.Analyzer, "p") {
		if n := len(r.Diagnostics); n != 0 {
			t.Errorf("%s: %d diagnostics without IncludeTests, want 0", r.Pass.Pkg.Path(), n)
		}
	}
}

type discard struct{ *testing.T }

func (discard) Errorf(string, ...any) {}
