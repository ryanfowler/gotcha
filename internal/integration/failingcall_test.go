package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCallFailsOnThisPlatform checks that a defect after a call that always gives an error is dead code only if the function has no other body
// for a different platform.
func TestCallFailsOnThisPlatform(t *testing.T) {
	t.Parallel()
	const (
		stub   = "//go:build !plan9\n\npackage %s\n\nimport \"errors\"\n\nfunc Check() error { return errors.New(\"not supported\") }\n"
		other  = "package %s\n\nfunc Check() error { return nil }\n"
		defect = "import (\n\t\"sync\"\n\n\t%s\n)\n\nvar mu sync.Mutex\n\nfunc F() {\n\tif err := %s; err != nil {\n\t\treturn\n\t}\n\tmu.Lock()\n\tmu.Lock()\n}\n"
	)
	files := map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.25\n",
		// The package itself has the other body.
		"own/a.go":       "package own\n\n" + fmt.Sprintf(defect, "", "Check()"),
		"own/b.go":       fmt.Sprintf(stub, "own"),
		"own/b_plan9.go": fmt.Sprintf(other, "own"),
		// A different package has it.
		"lib/b.go":       fmt.Sprintf(stub, "lib"),
		"lib/b_plan9.go": fmt.Sprintf(other, "lib"),
		"direct/a.go":    "package direct\n\n" + fmt.Sprintf(defect, `"example.com/demo/lib"`, "lib.Check()"),
		// A function without files for other platforms calls it.
		"wrap/a.go":    "package wrap\n\nimport \"example.com/demo/lib\"\n\nfunc Check() error {\n\tif err := lib.Check(); err != nil {\n\t\treturn err\n\t}\n\treturn nil\n}\n",
		"through/a.go": "package through\n\n" + fmt.Sprintf(defect, `"example.com/demo/wrap"`, "wrap.Check()"),
		// The function always fails.
		"always/a.go": "package always\n\nimport \"errors\"\n\nfunc Check() error { return errors.New(\"not supported\") }\n",
		"dead/a.go":   "package dead\n\n" + fmt.Sprintf(defect, `"example.com/demo/always"`, "always.Check()"),
	}
	found := make(map[string]string)
	for _, f := range clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=self-deadlock", "./...").Findings {
		found[filepath.Base(filepath.Dir(f.File))] = f.Confidence
	}
	for name, want := range map[string]string{"own": report.ConfidenceProven, "direct": report.ConfidenceProven, "through": report.ConfidenceProven, "dead": ""} {
		if found[name] != want {
			t.Errorf("%s: the defect is %q, want %q", name, found[name], want)
		}
	}
}
