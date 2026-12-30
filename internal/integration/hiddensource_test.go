package integration

import (
	"path/filepath"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestHiddenSources checks that a defect stays if code that the analysis does not read calls its function, or gives its condition the value, or if
// the code changes a variable through a pointer.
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
		// The code changes the variable through a different pointer.
		"pointer/a.go": `package pointer` + start + `func F(c bool) {
	var x, y int
	p := &y
	if c {
		p = &x
	}
	*p = 1
	if x != 0 ` + defect + `}
`,
		"returned/a.go": `package returned` + start + `func same(p *int) *int { return p }

func F() {
	var x int
	p := same(&x)
	x = 0
	*p = 1
	if x != 0 ` + defect + `}
`,
		// The code of a different package changes the variable, and the condition is never true.
		"setter/a.go": "package setter\n\nfunc Set(p *int) { *p = 1 }\n",
		"imported/a.go": `package imported

import "example.com/demo/setter"` + start + `func F() {
	var x int
	setter.Set(&x)
	if x == 0 ` + defect + `}
`,
		"address/a.go": `package address

import "unsafe"` + start + `func F() {
	var x int
	p := (*int)(unsafe.Pointer(uintptr(unsafe.Pointer(&x))))
	*p = 1
	if x != 0 ` + defect + `}
`,
		"bytes/a.go": `package bytes

import "unsafe"` + start + `func F() {
	var x byte
	list := unsafe.Slice(&x, 1)
	list[0] = 1
	if x != 0 ` + defect + `}
`,
		"neighbor/a.go": `package neighbor

import "unsafe"` + start + `type pair struct{ a, b int }

func F() {
	var x pair
	list := unsafe.Slice(&x.a, 2)
	list[1] = 1
	if x.b != 0 ` + defect + `}
`,
		"neighborhelper/a.go": `package neighborhelper

import "unsafe"` + start + `type pair struct{ a, b int }

func F() {
	var x pair
	fill(&x.a)
	if x.b != 0 ` + defect + `}

func fill(first *int) { unsafe.Slice(first, 2)[1] = 1 }
`,
		// Only the code for a different platform gives the value, or calls the function with the value.
		"platform/a_plan9.go": "package platform\n\nfunc init() { level = 3; object.level = 3; helper(3) }\n",
		"platform/a.go": `package platform` + start + `var level int

func Variable() { if level == 3 ` + defect + `}

type T struct { level int }

var object T

func Field() { if object.level == 3 ` + defect + `}

func Caller() { helper(2) }

func helper(n int) { if n == 3 ` + defect + `}
`,
		// All code is visible, and the condition is never true.
		"visible/a.go": `package visible` + start + `var level int

func F() { helper(2); if level == 3 ` + defect + `}

func helper(n int) { if n == 3 ` + defect + `}
`,
	}
	found := make(map[string]string)
	platform := 0
	for _, f := range clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=self-deadlock", "./...").Findings {
		name := filepath.Base(filepath.Dir(f.File))
		if found[name] = f.Confidence; name == "platform" && f.Confidence == report.ConfidenceLikely {
			platform++
		}
	}
	if platform != 3 {
		t.Errorf("platform: %d likely findings, want 3", platform)
	}
	for _, name := range []string{"cresult", "cerror", "cexport", "assembly", "assemblyvalue", "embedded", "linkname", "pointer", "returned", "address", "bytes"} {
		if found[name] != report.ConfidenceProven {
			t.Errorf("%s: the defect is %q, want %q", name, found[name], report.ConfidenceProven)
		}
	}
	if found["imported"] != report.ConfidenceLikely {
		t.Errorf("imported: the defect is %q, want %q", found["imported"], report.ConfidenceLikely)
	}
	for _, name := range []string{"neighbor", "neighborhelper"} { // proven is correct too
		if found[name] != report.ConfidenceLikely {
			t.Errorf("%s: the defect is %q, want %q", name, found[name], report.ConfidenceLikely)
		}
	}
	if found["visible"] != "" {
		t.Errorf("visible: there is a finding in dead code")
	}
}
