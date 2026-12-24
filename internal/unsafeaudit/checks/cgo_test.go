//go:build cgo

package checks_test

import (
	"os/exec"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/checks"
)

// TestCgoReal checks the cgo rule on a package with real C code.
func TestCgoReal(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		if _, err := exec.LookPath("cc"); err != nil {
			t.Skip("no C compiler")
		}
	}
	analyzertest.Run(t, testdata(t), checks.Analyzer, "unsafechecks/cgoreal")
}
