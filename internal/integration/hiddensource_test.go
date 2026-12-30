package integration

import (
	"path/filepath"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestHiddenSources checks that a defect stays if code that is not in the Go files calls its function, or gives its condition the value.
// Without this knowledge, the code of the defect looks dead.
func TestHiddenSources(t *testing.T) {
	t.Parallel()
	const start, defect = "\n\nimport \"sync\"\n\nvar mu sync.Mutex\n\n", "{\n\tmu.Lock()\n\tmu.Lock()\n}\n"
	files := map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.25\n",
		"cresult/a.go": `package cresult

// static int work(int n) { return n; }
import "C"` + start + `func F(n int) { if C.work(C.int(n)) != 0 ` + defect + `}
`,
		"cerror/a.go": `package cerror

// static int work(int n) { return n; }
import "C"` + start + `func ok(n int) bool { code, err := C.work(C.int(n)); return err == nil && code == 0 }

func F(n int) { if !ok(n) ` + defect + `}
`,
		"cexport/a.go": `package cexport

// static void run() {}
import "C"` + start + `var state int

//export setState
func setState(n C.int) { state = int(n) }

func F() { C.run(); if state == 3 ` + defect + `}
`,
		"assembly/a.s": "TEXT ·run(SB),4,$0\n\tCALL ·helper(SB)\n\tRET\n",
		"assembly/a.go": `package assembly` + start + `func run()

func F() { run(); helper(2) }

func helper(n int) { if n == 3 ` + defect + `}
`,
		"assemblyvalue/a.s": "TEXT ·run(SB),4,$0\n\tMOVQ $3, ·level(SB)\n\tRET\n",
		"assemblyvalue/a.go": `package assemblyvalue` + start + `func run()

var level int

func F() { run(); if level == 3 ` + defect + `}
`,
		"embedded/a.txt": "text",
		"embedded/a.go": `package embedded

import _ "embed"` + start + `//go:embed a.txt
var text []byte

func F() { if len(text) > 0 ` + defect + `}
`,
		"linkname/a.go": `package linkname

import _ "unsafe"` + start + `//go:linkname helper other.helper
func helper(n int) { if n == 3 ` + defect + `}

func F() { helper(2) }
`,
		// All code is visible, and the condition is never true.
		"visible/a.go": `package visible` + start + `var level int

func F() { helper(2); if level == 3 ` + defect + `}

func helper(n int) { if n == 3 ` + defect + `}
`,
	}
	found := make(map[string]string)
	for _, f := range clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=self-deadlock", "./...").Findings {
		found[filepath.Base(filepath.Dir(f.File))] = f.Confidence
	}
	for _, name := range []string{"cresult", "cerror", "cexport", "assembly", "assemblyvalue", "embedded", "linkname"} {
		if found[name] != report.ConfidenceProven {
			t.Errorf("%s: the defect is %q, want %q", name, found[name], report.ConfidenceProven)
		}
	}
	if found["visible"] != "" {
		t.Errorf("visible: there is a finding in dead code")
	}
}
