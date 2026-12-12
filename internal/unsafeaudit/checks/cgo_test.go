//go:build cgo

package checks_test

import (
	"os/exec"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/goguard/internal/unsafeaudit/checks"
)

// TestCgoReal checks the cgo rule on a package with real C code.
func TestCgoReal(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		if _, err := exec.LookPath("cc"); err != nil {
			t.Skip("no C compiler")
		}
	}
	analysistest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/cgoreal")
}
