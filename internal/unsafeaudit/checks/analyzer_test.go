package checks_test

import (
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/goguard/internal/unsafeaudit/checks"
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
