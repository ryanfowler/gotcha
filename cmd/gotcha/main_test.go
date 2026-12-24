package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

// runTests runs the tests with one cache that all of them share, so that they
// analyze the standard library only one time for each set of rules. The cache
// is new for each process, or is the directory GOTCHA_TEST_CACHE, which
// testdata/parallel.sh makes. A test never sees the user's cache.
//
// If a test analyzes the same package again with the same rules, the second run
// takes the findings from the cache. A test that compares such runs, or that
// tests the analysis without a cache, must use -cache=false. The tests of the
// corpus never use the cache, because they measure the default analysis.
func runTests(m *testing.M) int {
	cache := os.Getenv("GOTCHA_TEST_CACHE")
	if os.Getenv("GOTCHA_CORPUS") != "" || os.Getenv("GOTCHA_HOLDOUT") != "" {
		cache = "off"
	} else if cache == "" {
		dir, err := os.MkdirTemp("", "gotcha-test-cache")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer os.RemoveAll(dir)
		cache = dir
	}
	os.Setenv("GOTCHA_CACHE", cache)
	return m.Run()
}

// demo is a package with one finding of the locks module, in Peek, and one of
// the unsafe module, in Bad.
const demo = `package demo

import (
	"sync"
	"unsafe"
)

type Store struct {
	mu sync.Mutex
	n  int
}

func (s *Store) Add()   { s.mu.Lock(); s.n++; s.mu.Unlock() }
func (s *Store) Sub()   { s.mu.Lock(); s.n--; s.mu.Unlock() }
func (s *Store) Reset() { s.mu.Lock(); s.n = 0; s.mu.Unlock() }
func (s *Store) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

func (s *Store) Peek() int { s.mu.Lock(); n := s.n; s.mu.Unlock(); return n + s.n }

func pause() {}

func Bad(p *int) *int {
	u := uintptr(unsafe.Pointer(p))
	pause()
	return (*int)(unsafe.Pointer(u))
}
`

// module writes a Go module with the given files to a new directory
// and makes it the working directory.
func module(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	// The go command gives the real path of the module directory.
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	files["go.mod"] = "module example.com/demo\n\ngo 1.24\n"
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	return dir
}

// gotcha runs one command and returns the exit status and the output.
func gotcha(t *testing.T, args ...string) (status int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	status = run(t.Context(), args, &out, &errOut)
	return status, out.String(), errOut.String()
}

func TestCheckText(t *testing.T) {
	module(t, map[string]string{"demo.go": demo})
	status, out, errOut := gotcha(t, "./...")
	if status != exitFindings {
		t.Fatalf("status = %d, want %d; stderr: %s", status, exitFindings, errOut)
	}
	for _, want := range []string{
		"demo.go:22:81: warning: field Store.n is read without holding Store.mu",
		"[unlocked-field-access]",
		"demo.go:29:30: error: uintptr is converted back to unsafe.Pointer after a GC safepoint",
		"\tdemo.go:28:7: GC safepoint: call to demo.pause",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not contain %q:\n%s", want, out)
		}
	}
}

// The pretty format shows the source lines and a summary. Output that
// is not to a terminal has the text format and no colors.
func TestCheckPretty(t *testing.T) {
	module(t, map[string]string{"demo.go": demo})
	status, out, errOut := gotcha(t, "-format=pretty", "./...")
	if status != exitFindings {
		t.Fatalf("status = %d, want %d; stderr: %s", status, exitFindings, errOut)
	}
	for _, want := range []string{
		"error: uintptr is converted back to unsafe.Pointer after a GC",
		"  demo.go:29:30 in Bad\n  proven · corruption in library code\n",
		"warning: Store.n is read after Store.mu was released [unlocked-field-access]\n",
		"  28 │ pause()\n",
		"     │ ~~~~~ 2 GC safepoint: call to demo.pause\n",
		"4 read without Store.mu\n",
		"  fix  Convert to uintptr and back to unsafe.Pointer in one expression",
		"✖ 2 findings (1 error, 1 warning) in 1 file · 1 proven · 1 package",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not contain %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") || errOut != "" {
		t.Errorf("colors or a status line without a terminal: stdout %q, stderr %q", out, errOut)
	}
	if _, out, _ := gotcha(t, "-format=pretty", "-color=always", "./..."); !strings.Contains(out, "\x1b[1;31merror:\x1b[0m") {
		t.Errorf("-color=always gives no colors:\n%q", out)
	}

	// A baseline accepts the findings; the summary counts them.
	if status, _, errOut := gotcha(t, "-write-baseline=base.json", "./..."); status != exitClean {
		t.Fatalf("write-baseline: status = %d; stderr: %s", status, errOut)
	}
	status, out, _ = gotcha(t, "-format=pretty", "-baseline=base.json", "./...")
	if status != exitClean || !strings.Contains(out, "✔ no findings · 1 package") || !strings.Contains(out, "not shown: 2 findings accepted by the baseline") {
		t.Errorf("with a baseline: status = %d, output:\n%s", status, out)
	}
}

// TestCheckRaces checks a package that has data races and no mutex.
func TestCheckRaces(t *testing.T) {
	module(t, map[string]string{"race.go": `package race

import "sync/atomic"

type Counter struct{ n int }

func (c *Counter) Inc() { c.n++ }

func Run(c *Counter) {
	go c.Inc()
	go c.Inc()
}

type Stats struct{ hits int64 }

func (s *Stats) Hit()        { atomic.AddInt64(&s.hits, 1) }
func (s *Stats) Hits() int64 { return s.hits }
`})
	if _, out, _ := gotcha(t); strings.Contains(out, "mixed-atomic-access") {
		t.Errorf("an opt-in rule runs by default:\n%s", out)
	}
	status, out, errOut := gotcha(t, "-enable=races,mixed-atomic-access")
	if status != exitFindings {
		t.Fatalf("status = %d, want %d; stderr: %s", status, exitFindings, errOut)
	}
	for _, want := range []string{
		"race.go:7:29: error: c.n is written in the goroutine that starts at race.go:11",
		"[goroutine-race]",
		"race.go:17:41: warning: field Stats.hits is read without sync/atomic",
		"[mixed-atomic-access]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not contain %q:\n%s", want, out)
		}
	}
}

func TestCheckClean(t *testing.T) {
	module(t, map[string]string{"ok.go": "package ok\n\nfunc F() int { return 1 }\n"})
	if status, out, errOut := gotcha(t); status != exitClean || out != "" {
		t.Errorf("status = %d, output = %q, stderr = %q; want a clean run", status, out, errOut)
	}
}

func TestCheckInlineIgnore(t *testing.T) {
	dir := module(t, map[string]string{"race.go": `package race

func Sum(values []int) int {
	total := 0
	go func() {
		for _, v := range values {
			total += v
		}
	}()
	//gotcha:ignore goroutine-race intentional test suppression
	return total
}
`})
	if status, out, errOut := gotcha(t, "."); status != exitClean || out != "" {
		t.Fatalf("status = %d, output = %q, stderr = %q; want clean run with inline ignore", status, out, errOut)
	}
	basePath := filepath.Join(dir, "base.json")
	if status, _, errOut := gotcha(t, "-write-baseline="+basePath, "."); status != exitClean {
		t.Fatalf("write-baseline status = %d, stderr = %s", status, errOut)
	}
	base, err := report.LoadBaseline(basePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(base.Entries) != 0 {
		t.Errorf("baseline entries = %d, want 0 (ignored finding must be excluded)", len(base.Entries))
	}
}

func TestCheckFormats(t *testing.T) {
	dir := module(t, map[string]string{"demo.go": demo})

	status, out, _ := gotcha(t, "-format=json", ".")
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("the JSON output does not parse: %v\n%s", err, out)
	}
	if status != exitFindings || rep.Summary.Total != 2 || len(rep.Findings) != 2 || len(rep.LockMatrices) != 0 {
		t.Errorf("status %d, %d findings, %d matrices; want status 1, 2 findings, no matrices", status, len(rep.Findings), len(rep.LockMatrices))
	}
	for _, f := range rep.Findings {
		if f.ID == "" || f.Package != "example.com/demo" || f.File != filepath.Join(dir, "demo.go") {
			t.Errorf("incomplete finding: %+v", f)
		}
	}

	// SARIF, to a file. The schema check is in package report.
	sarif := filepath.Join(dir, "out.sarif")
	ui := filepath.Join(dir, "ui.json")
	status, out, _ = gotcha(t, "-format=sarif", "-out="+sarif, "-export-ui-data="+ui, ".")
	if status != exitFindings || out != "" {
		t.Errorf("status = %d, stdout = %q; want status 1 and no output on stdout", status, out)
	}
	var log struct {
		Version string
		Runs    []struct {
			Results []struct {
				RuleID    string
				CodeFlows []any
			}
		}
	}
	data, err := os.ReadFile(sarif)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF log:\n%s", data)
	}
	for _, res := range log.Runs[0].Results {
		if len(res.CodeFlows) != 1 {
			t.Errorf("%s: want one code flow from the evidence", res.RuleID)
		}
	}

	// The UI data has the lock matrix of Store.
	data, err = os.ReadFile(ui)
	if err != nil {
		t.Fatal(err)
	}
	rep = report.Report{}
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 2 || len(rep.LockMatrices) != 1 || rep.LockMatrices[0].Struct != "Store" {
		t.Errorf("UI data: %d findings, matrices %+v", len(rep.Findings), rep.LockMatrices)
	}
}

// TestConfidence checks the impact of the findings in each format, and the
// filter. The race of the locks module depends on an assumption: that another
// goroutine uses the same object. The unsafe conversion does not.
func TestConfidence(t *testing.T) {
	module(t, map[string]string{"demo.go": demo})

	_, out, _ := gotcha(t, "-format=json", ".")
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{report.RuleUnlockedFieldAccess: report.ConfidenceLikely, report.RuleUintptrSafepoint: report.ConfidenceProven}
	for _, f := range rep.Findings {
		if f.Confidence != want[f.Rule] || (f.Confidence == report.ConfidenceLikely) != (len(f.Assumptions) > 0) {
			t.Errorf("%s: confidence %q with the assumptions %q", f.Rule, f.Confidence, f.Assumptions)
		}
		if f.Consequence == "" || f.Exposure == "" || f.Trigger == "" {
			t.Errorf("%s: incomplete impact: %+v", f.Rule, f.Impact)
		}
	}
	if rep.Summary.ByConfidence[report.ConfidenceLikely] != 1 || rep.Summary.ByConsequence[report.ConsequenceCorruption] != 1 {
		t.Errorf("summary: %+v", rep.Summary)
	}

	_, out, _ = gotcha(t, "-format=sarif", ".")
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID     string
				Properties report.Impact
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatal(err)
	}
	for _, res := range log.Runs[0].Results {
		if res.Properties.Confidence != want[res.RuleID] {
			t.Errorf("SARIF: %s has the confidence %q", res.RuleID, res.Properties.Confidence)
		}
	}

	_, out, _ = gotcha(t, "-format=pretty", "-confidence=proven", ".")
	for _, text := range []string{"  proven · corruption in library code\n", "  why  The garbage collector runs", "not shown: 1 finding without proof"} {
		if !strings.Contains(out, text) {
			t.Errorf("the output does not contain %q:\n%s", text, out)
		}
	}
	if strings.Contains(out, report.RuleUnlockedFieldAccess) {
		t.Errorf("-confidence=proven shows a likely finding:\n%s", out)
	}

	// The file sets the default, and the flag replaces it.
	if err := os.WriteFile(".gotcha.json", []byte(`{"confidence": "proven"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		args   []string
		likely bool
	}{{[]string{"."}, false}, {[]string{"-confidence=likely", "."}, true}} {
		if _, out, _ := gotcha(t, tt.args...); strings.Contains(out, report.RuleUnlockedFieldAccess) != tt.likely {
			t.Errorf("gotcha %v with a configuration file:\n%s", tt.args, out)
		}
	}
	if status, _, errOut := gotcha(t, "-confidence=sure", "."); status != exitError || !strings.Contains(errOut, `unknown confidence "sure"`) {
		t.Errorf("-confidence=sure: status %d, %q", status, errOut)
	}
}

func TestCheckModulesAndTuning(t *testing.T) {
	// Peek writes the field after it releases the lock. Not every write holds the
	// lock, so only the statistics show the guard, and the tuning has an effect.
	module(t, map[string]string{"demo.go": strings.Replace(demo, "s.mu.Lock(); n := s.n; s.mu.Unlock(); return n + s.n",
		"s.mu.Lock(); n := s.n; s.mu.Unlock(); s.n = n + 1; return n", 1)})
	for _, tc := range []struct {
		args       []string
		want       int
		in, absent string
	}{
		{[]string{"-disable=unsafe"}, exitFindings, "unlocked-field-access", "uintptr-safepoint"},
		{[]string{"-enable=unsafe"}, exitFindings, "uintptr-safepoint", "unlocked-field-access"},
		{[]string{"-enable=locks", "-disable=unlocked-field-access"}, exitClean, "", "unlocked-field-access"},
		{[]string{"-enable=races"}, exitClean, "", "unlocked-field-access"},
		{[]string{"-disable=uintptr-safepoint"}, exitFindings, "unlocked-field-access", "uintptr-safepoint"},
		// Six accesses are not enough for a guard that needs seven.
		{[]string{"-enable=locks", "-min-accesses=7"}, exitClean, "", "unlocked-field-access"},
		// Five of six accesses hold the lock: 83%.
		{[]string{"-enable=locks", "-dominance-ratio=0.9"}, exitClean, "", "unlocked-field-access"},
	} {
		status, out, errOut := gotcha(t, append(tc.args, ".")...)
		if status != tc.want {
			t.Errorf("%v: status = %d, want %d; stderr: %s", tc.args, status, tc.want, errOut)
		}
		if !strings.Contains(out, tc.in) || (tc.absent != "" && strings.Contains(out, tc.absent)) {
			t.Errorf("%v: want %q and not %q in:\n%s", tc.args, tc.in, tc.absent, out)
		}
	}
}

func TestCheckIncludeTests(t *testing.T) {
	module(t, map[string]string{
		"demo.go":      demo,
		"demo_test.go": "package demo\n\nimport (\n\t\"reflect\"\n\t\"unsafe\"\n)\n\nfunc bad2(p *int) *int {\n\tu := uintptr(unsafe.Pointer(p))\n\tpause()\n\treturn (*int)(unsafe.Pointer(u))\n}\n\nfunc badHeader(b []byte) []byte {\n\tvar h reflect.SliceHeader\n\th.Data = uintptr(unsafe.Pointer(&b[0]))\n\th.Len = len(b)\n\th.Cap = len(b)\n\treturn *(*[]byte)(unsafe.Pointer(&h))\n}\n",
	})
	if _, out, _ := gotcha(t, "-enable=unsafe", "."); strings.Contains(out, "demo_test.go") {
		t.Errorf("test files must not be analyzed by default:\n%s", out)
	}
	_, out, _ := gotcha(t, "-enable=unsafe", "-include-tests", ".")
	if !strings.Contains(out, "demo_test.go:11:") {
		t.Errorf("want a provenance finding in the test file:\n%s", out)
	}
	if !strings.Contains(out, "demo_test.go:19:") {
		t.Errorf("want a checks finding in the test file:\n%s", out)
	}
	// The package is analyzed alone and with its tests. Each finding
	// must appear once.
	if n := strings.Count(out, "demo.go:29:30: error"); n != 1 {
		t.Errorf("the finding in demo.go appears %d times:\n%s", n, out)
	}
}

// With tests, the accesses in the test files change the counts in the
// message of a lock finding. The finding must still appear once.
func TestCheckIncludeTestsLocks(t *testing.T) {
	module(t, map[string]string{
		"demo.go": demo,
		"demo_test.go": "package demo\n\nfunc (s *Store) double() { s.mu.Lock(); s.n *= 2; s.mu.Unlock() }\n" +
			"func (s *Store) half() { s.mu.Lock(); s.n /= 2; s.mu.Unlock() }\n",
		"ext_test.go": "package demo_test\n\nimport \"example.com/demo\"\n\nvar _ = demo.Bad\n",
	})
	status, out, errOut := gotcha(t, "-enable=locks", "-include-tests", ".")
	if status != exitFindings || strings.Count(out, "demo.go:22:81: warning") != 1 || strings.Count(out, "[unlocked-field-access]") != 1 {
		t.Errorf("want the finding in demo.go once; status %d:\n%s%s", status, out, errOut)
	}
	if !strings.Contains(out, "7/8") {
		t.Errorf("the finding must count the accesses in the test file:\n%s", out)
	}
}

// TestDeterministic checks that two runs give the same output. The
// loader parses the files of a package in an order that changes.
func TestDeterministic(t *testing.T) {
	files := map[string]string{"store.go": "package demo\n\nimport \"sync\"\n\ntype Store struct {\n\tmu sync.Mutex\n\tn  int\n}\n\nfunc (s *Store) Peek() int { s.mu.Lock(); n := s.n; s.mu.Unlock(); return n + s.n }\n"}
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		files[name+".go"] = "package demo\n\nfunc (s *Store) M" + name + "() { s.mu.Lock(); s.n++; s.mu.Unlock() }\n"
	}
	dir := module(t, files)
	ui := filepath.Join(dir, "ui.json")
	var first string
	for i := range 6 {
		status, out, errOut := gotcha(t, "-cache=false", "-format=json", "-export-ui-data="+ui, ".")
		if status != exitFindings {
			t.Fatalf("status = %d: %s", status, errOut)
		}
		data, err := os.ReadFile(ui)
		if err != nil {
			t.Fatal(err)
		}
		out += string(data)
		if i == 0 {
			first = out
		} else if out != first {
			t.Fatalf("run %d gives another output:\n%s\nfirst run:\n%s", i+1, out, first)
		}
	}
}

// TestWorkspace checks a workspace with two modules: the paths in the
// output, and a baseline that is used in a second checkout.
func TestWorkspace(t *testing.T) {
	checkout := func() string {
		dir := module(t, map[string]string{
			"a/go.mod":  "module example.com/a\n\ngo 1.24\n",
			"a/demo.go": demo,
			"b/go.mod":  "module example.com/b\n\ngo 1.24\n",
			"b/demo.go": demo,
			"go.work":   "go 1.24\n\nuse (\n\t./a\n\t./b\n)\n",
		})
		if err := os.Remove(filepath.Join(dir, "go.mod")); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dir := checkout()
	status, out, errOut := gotcha(t, "-format=json", "./b", "./a")
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || status != exitFindings {
		t.Fatalf("status %d, error %v: %s%s", status, err, out, errOut)
	}
	if rep.Root != dir || len(rep.Findings) != 4 {
		t.Errorf("root = %q with %d findings; want %q with 4", rep.Root, len(rep.Findings), dir)
	}
	// The text output names the files from the working directory.
	t.Chdir(filepath.Join(dir, "b"))
	if _, out, _ := gotcha(t, "."); !strings.HasPrefix(out, "demo.go:22:81: ") {
		t.Errorf("want paths relative to the working directory:\n%s", out)
	}
	t.Chdir(dir)
	data := filepath.Join(t.TempDir(), "ws.json")
	if status, _, errOut := gotcha(t, "-write-baseline="+data, "./a", "./b"); status != exitClean {
		t.Fatalf("write-baseline: status = %d: %s", status, errOut)
	}
	if text, _ := os.ReadFile(data); strings.Contains(string(text), dir) || !strings.Contains(string(text), `"b/demo.go"`) {
		t.Errorf("the baseline must name files relative to the workspace:\n%s", text)
	}

	checkout()
	for _, patterns := range [][]string{{"./a", "./b"}, {"./b", "./a"}, {"./b"}} {
		if status, out, errOut := gotcha(t, append([]string{"-baseline=" + data}, patterns...)...); status != exitClean {
			t.Errorf("%v in a second checkout: status = %d\n%s%s", patterns, status, out, errOut)
		}
	}
}

// TestBaseline checks that a baseline hides the old findings after an
// edit moves them, and that it does not hide new findings.
func TestBaseline(t *testing.T) {
	dir := module(t, map[string]string{"demo.go": demo})
	baseline := filepath.Join(dir, "baseline.json")

	status, out, errOut := gotcha(t, "-write-baseline="+baseline, ".")
	if status != exitClean || out != "" {
		t.Fatalf("write-baseline: status = %d, output = %q, stderr = %q", status, out, errOut)
	}
	if status, out, _ := gotcha(t, "-baseline="+baseline, "."); status != exitClean || out != "" {
		t.Fatalf("with the baseline: status = %d, output:\n%s", status, out)
	}

	// A new baseline that is made with the old one holds all the
	// findings, not only the new ones.
	status, _, errOut = gotcha(t, "-baseline="+baseline, "-write-baseline="+baseline, ".")
	if status != exitClean || !strings.Contains(errOut, "wrote 2 findings") {
		t.Fatalf("baseline and write-baseline: status = %d, stderr = %q", status, errOut)
	}
	if status, out, _ := gotcha(t, "-baseline="+baseline, "."); status != exitClean {
		t.Fatalf("the new baseline lost findings:\n%s", out)
	}
	// The UI data keeps the findings that the new baseline accepts.
	ui := filepath.Join(dir, "ui.json")
	if status, _, errOut := gotcha(t, "-write-baseline="+filepath.Join(dir, "b2.json"), "-export-ui-data="+ui, "."); status != exitClean {
		t.Fatalf("status = %d: %s", status, errOut)
	}
	var exported report.Report
	if data, err := os.ReadFile(ui); err != nil || json.Unmarshal(data, &exported) != nil || len(exported.Findings) != 2 || exported.LockMatrices[0].Outliers != 1 {
		t.Errorf("UI data with write-baseline: error %v, report %+v", err, exported.Summary)
	}

	// Ten blank lines above the findings.
	moved := strings.Replace(demo, "type Store struct", strings.Repeat("\n", 10)+"type Store struct", 1)
	source := filepath.Join(dir, "demo.go")
	if err := os.WriteFile(source, []byte(moved), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, out, _ := gotcha(t, "."); status != exitFindings || !strings.Contains(out, "demo.go:32:81") {
		t.Fatalf("without the baseline, the finding must be at line 32; status %d:\n%s", status, out)
	}
	if status, out, _ := gotcha(t, "-baseline="+baseline, "."); status != exitClean || out != "" {
		t.Errorf("findings that moved by 10 lines must stay hidden; status %d:\n%s", status, out)
	}

	// A new finding in another function is reported, alone.
	added := moved + "\nfunc Bad2(p *int) *int {\n\tu := uintptr(unsafe.Pointer(p))\n\tpause()\n\treturn (*int)(unsafe.Pointer(u))\n}\n"
	if err := os.WriteFile(source, []byte(added), 0o644); err != nil {
		t.Fatal(err)
	}
	status, out, _ = gotcha(t, "-baseline="+baseline, ".")
	if status != exitFindings || !strings.Contains(out, "demo.go:45:30: error") || strings.Count(out, "[uintptr-safepoint]") != 1 || strings.Contains(out, "unlocked-field-access") {
		t.Errorf("want only the new finding at line 45; status %d:\n%s", status, out)
	}
}

func TestErrors(t *testing.T) {
	dir := module(t, map[string]string{
		"demo.go":       demo,
		"broken/bad.go": "package broken\n\nfunc F() int { return undefined }\n",
		"bad.json":      "{",
	})
	for name, args := range map[string][]string{
		"unknown flag":           {"-nope"},
		"unknown format":         {"-format=xml", "."},
		"unknown color mode":     {"-color=blue", "."},
		"unknown module":         {"-enable=lock", "."},
		"nothing enabled":        {"-disable=locks,unsafe,races,leaks,security", "."},
		"bad ratio":              {"-dominance-ratio=0.3", "."},
		"bad min-accesses":       {"-min-accesses=0", "."},
		"ratio is not a number":  {"-dominance-ratio=NaN", "."},
		"flag after package":     {".", "-format=json"},
		"type error":             {"./broken"},
		"baseline with an error": {"-write-baseline=" + filepath.Join(dir, "new.json"), "./..."},
		"fix with an error":      {"-fix", "./..."},
		"no such package":        {"./missing"},
		"missing baseline":       {"-baseline=" + filepath.Join(dir, "none.json"), "."},
		"broken baseline":        {"-baseline=" + filepath.Join(dir, "bad.json"), "."},
		"unwritable output":      {"-out=" + filepath.Join(dir, "no", "such", "dir", "out.txt"), "."},
		"port without serve":     {"-port=8080", "."},
		"from-json without serve": {"-from-json=" + filepath.Join(dir, "bad.json")},
		"serve with format":      {"-serve", "-format=json", "."},
		"serve with fix":         {"-serve", "-fix", "."},
	} {
		if status, _, errOut := gotcha(t, args...); status != exitError || errOut == "" {
			t.Errorf("%s: status = %d, stderr = %q; want status %d and a message", name, status, errOut, exitError)
		}
	}
}

// A package that does not compile must not hide the findings of the others.
func TestBrokenPackage(t *testing.T) {
	module(t, map[string]string{
		"demo.go":       demo,
		"broken/bad.go": "package broken\n\nfunc F() int { return undefined }\n",
	})
	status, out, errOut := gotcha(t, "-cache=false", "-format=text", "./...")
	if status != exitError || !strings.Contains(out, "unlocked-field-access") {
		t.Errorf("status = %d, want %d and the findings of demo.go:\n%s", status, exitError, out)
	}
	if !strings.Contains(errOut, "not complete") || !strings.Contains(errOut, "example.com/demo/broken") {
		t.Errorf("want an error that names the package, got %q", errOut)
	}
}

func TestModuleHint(t *testing.T) {
	module(t, map[string]string{
		"a/go.mod":          "module example.com/a\n",
		"b/c/go.mod":        "module example.com/b/c\n",
		"testdata/x/go.mod": "module example.com/x\n",
	})
	_, _, errOut := gotcha(t, "./...")
	if want := "each module: a, " + filepath.Join("b", "c"); !strings.Contains(errOut, want) || strings.Contains(errOut, "testdata") {
		t.Errorf("want a hint with %q, got %q", want, errOut)
	}
}

// A wrong flag value is reported before the packages load.
func TestFlagErrorsFirst(t *testing.T) {
	module(t, map[string]string{"demo.go": demo})
	_, _, errOut := gotcha(t, "-enable=nope", "./missing")
	if !strings.Contains(errOut, `"nope"`) || strings.Contains(errOut, "missing") {
		t.Errorf("want only the error about the flag, got %q", errOut)
	}
	if _, _, errOut := gotcha(t, ".", "-format=json"); !strings.Contains(errOut, "before the packages") || strings.Contains(errOut, "-: ") {
		t.Errorf("want advice about the flag order, got %q", errOut)
	}
}

func TestRepositoryRoot(t *testing.T) {
	repo := t.TempDir()
	module := filepath.Join(repo, "svc", "api")
	if err := os.MkdirAll(module, 0o755); err != nil {
		t.Fatal(err)
	}
	// Without a repository here, the answer is not this directory tree.
	if got := repositoryRoot(module); got == repo {
		t.Errorf("without a repository, got %q", got)
	}
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := repositoryRoot(module); got != repo {
		t.Errorf("repositoryRoot = %q, want %q", got, repo)
	}
}

func TestVersionAndHelp(t *testing.T) {
	if status, out, _ := gotcha(t, "version"); status != exitClean || !strings.HasPrefix(out, "gotcha ") {
		t.Errorf("version: status = %d, output = %q", status, out)
	}
	for _, args := range [][]string{{"help"}, {"-h"}} {
		status, out, errOut := gotcha(t, args...)
		if status != exitClean || !strings.Contains(out, "gotcha [flags] [packages]") || !strings.Contains(out, "-baseline") || !strings.Contains(out, "-serve") || !strings.Contains(out, "Rule selection:") || errOut != "" {
			t.Errorf("%v: status = %d, stdout = %q, stderr = %q", args, status, out, errOut)
		}
	}
	// A wrong flag gives the error and a hint, not the whole help text.
	if _, _, errOut := gotcha(t, "-nope"); !strings.Contains(errOut, "-nope") || strings.Count(errOut, "\n") != 1 {
		t.Errorf("-nope: stderr = %q", errOut)
	}
}

func TestExplain(t *testing.T) {
	status, out, _ := gotcha(t, "explain")
	if status != exitClean || strings.Count(out, "\n") < len(report.Rules) ||
		!strings.Contains(out, "Races:\n") ||
		!regexp.MustCompile(`(?m)^  goroutine-race +error  `).MatchString(out) ||
		!strings.Contains(out, "(opt-in)") || !strings.Contains(out, "(if supported)") {
		t.Errorf("explain: status = %d, output:\n%s", status, out)
	}
	status, out, _ = gotcha(t, "explain", "mixed-atomic-access")
	for _, want := range []string{
		"mixed-atomic-access · races module · warning\n",
		"gotcha -enable=races,mixed-atomic-access ./...\n",
		"//gotcha:ignore mixed-atomic-access <reason>\n",
	} {
		if status != exitClean || !strings.Contains(out, want) {
			t.Errorf("explain mixed-atomic-access: status = %d, want %q in the output:\n%s", status, want, out)
		}
	}
	if _, out, _ = gotcha(t, "explain", "goroutine-race"); !strings.Contains(out, "gotcha -disable=goroutine-race ./...\n") {
		t.Errorf("explain goroutine-race:\n%s", out)
	}
	if status, _, errOut := gotcha(t, "explain", "nope"); status != exitError || !strings.Contains(errOut, `unknown rule "nope"`) {
		t.Errorf("explain nope: status = %d, stderr = %q", status, errOut)
	}
}

// The JSON output has the short title and the kinds of the evidence
// steps, for other tools that show findings.
func TestTitleAndKinds(t *testing.T) {
	module(t, map[string]string{"sum.go": `package demo

func Sum(values []int) int {
	total := 0
	go func() {
		for _, v := range values {
			total += v
		}
	}()
	return total
}
`})
	_, out, errOut := gotcha(t, "-format=json", ".")
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Findings) != 1 {
		t.Fatalf("output: %v\n%s%s", err, out, errOut)
	}
	f := rep.Findings[0]
	if f.Title != "data race on total" || len(f.Evidence) != 3 ||
		f.Evidence[0].Kind != "" || f.Evidence[1].Kind != report.StepConflict || f.Evidence[2].Kind != report.StepConflict {
		t.Errorf("title = %q, evidence = %+v", f.Title, f.Evidence)
	}
}

// TestSelfCheck runs gotcha on its own source. The repository must
// have no findings. It does not use the cache, so it also tests the default
// analysis on a program with many packages.
func TestSelfCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("loads and analyzes the whole module")
	}
	t.Chdir(filepath.Join("..", ".."))
	if status, out, errOut := gotcha(t, "-cache=false", "./..."); status != exitClean {
		t.Errorf("status = %d\n%s%s", status, out, errOut)
	}
}

// TestServe starts the server from a UI data file and from an
// analysis, reads the report through HTTP, and stops the server.
func TestServe(t *testing.T) {
	dir := module(t, map[string]string{
		"demo.go":       demo,
		"broken/bad.go": "package broken\n\nfunc F() int { return undefined }\n",
		"user/user.go":  "package user\n\nimport \"example.com/demo/broken\"\n\nvar X = broken.F()\n",
	})
	ui := filepath.Join(dir, "ui.json")
	if status, _, errOut := gotcha(t, "-out="+os.DevNull, "-export-ui-data="+ui, "."); status != exitFindings {
		t.Fatalf("status = %d: %s", status, errOut)
	}
	// The UI finds each lock finding through the matrix of its struct.
	data, err := os.ReadFile(ui)
	if err != nil {
		t.Fatal(err)
	}
	var exported report.Report
	if err := json.Unmarshal(data, &exported); err != nil {
		t.Fatal(err)
	}
	for _, f := range exported.Findings {
		if f.Rule != report.RuleUnlockedFieldAccess {
			continue
		}
		if !slices.ContainsFunc(exported.LockMatrices, func(m report.LockMatrixReport) bool {
			return m.Package == f.Package && m.Struct == f.Struct && m.Outliers > 0
		}) {
			t.Errorf("no lock matrix with outliers for the finding %s in %s.%s", f.ID, f.Package, f.Struct)
		}
	}
	for name, args := range map[string][]string{
		"from a file":      {"-serve", "-port=0", "-from-json=" + ui},
		"from an analysis": {"-serve", "-port=0", "-enable=unsafe", "."},
		// The server shows the packages that compile.
		"with broken packages": {"-serve", "-port=0", "-enable=unsafe", "./..."},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stdout, w := io.Pipe()
			var errOut bytes.Buffer
			done := make(chan int, 1)
			go func() {
				done <- run(ctx, args, w, &errOut)
				w.Close()
			}()
			// The start message ends with the line that has the address.
			lines := bufio.NewReader(stdout)
			var message, addr string
			for addr == "" {
				line, err := lines.ReadString('\n')
				if err != nil {
					t.Fatalf("no address in the start message %q: %v", message, err)
				}
				message += line
				addr = regexp.MustCompile(`http://127\.0\.0\.1:\d+`).FindString(line)
			}
			go io.Copy(io.Discard, lines)
			if !strings.Contains(message, "source root "+dir) {
				t.Errorf("the start message does not name the source root %s: %q", dir, message)
			}
			res, err := http.Get(addr + "/api/report")
			if err != nil {
				t.Fatal(err)
			}
			var rep report.Report
			err = json.NewDecoder(res.Body).Decode(&rep)
			res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			want := 1 // only the unsafe module ran
			if name == "from a file" {
				want = 2
			}
			if len(rep.Findings) != want {
				t.Errorf("got %d findings, want %d", len(rep.Findings), want)
			}
			// The source of the first finding is available.
			res, err = http.Get(addr + "/api/source?line=" + "22" + "&file=demo.go")
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Errorf("source: status = %d", res.StatusCode)
			}
			cancel()
			if status := <-done; status != exitClean {
				t.Errorf("status = %d after a stop, want %d", status, exitClean)
			}
			// The warning names the broken package and its importer.
			warned := strings.Contains(errOut.String(), "example.com/demo/broken") && strings.Contains(errOut.String(), "example.com/demo/user")
			if want := name == "with broken packages"; warned != want {
				t.Errorf("warning about broken packages = %t, want %t: %q", warned, want, errOut.String())
			}
		})
	}
	if status, _, errOut := gotcha(t, "-serve", "-from-json="+filepath.Join(dir, "none.json")); status != exitError || errOut == "" {
		t.Errorf("a missing file: status = %d, stderr = %q", status, errOut)
	}
	if status, _, errOut := gotcha(t, "-serve", "-port=0", "./broken", "./user"); status != exitError || !strings.Contains(errOut, "undefined") {
		t.Errorf("only broken packages: status = %d, stderr = %q", status, errOut)
	}
	if status, _, errOut := gotcha(t, "-serve", "-port=70000", "-from-json="+ui); status != exitError || errOut == "" {
		t.Errorf("an invalid port: status = %d, stderr = %q", status, errOut)
	}
}

func TestSourceRoot(t *testing.T) {
	in := func(dir string) *packages.Package {
		return &packages.Package{Module: &packages.Module{Dir: filepath.FromSlash(dir), Main: true}}
	}
	dep := &packages.Package{Module: &packages.Module{Dir: filepath.FromSlash("/cache/dep")}}
	for want, pkgs := range map[string][]*packages.Package{
		"/w/a":   {in("/w/a"), in("/w/a")},
		"/w":     {in("/w/a"), in("/w/b/c"), {}},
		"/w/abc": {in("/w/abc/d"), in("/w/abc")},
		"/":      {in("/w/ab"), in("/x/ab")},
		// The module of a dependency does not move the root.
		"/w/m": {dep, in("/w/m")},
	} {
		if got := sourceRoot(pkgs); got != filepath.FromSlash(want) {
			t.Errorf("sourceRoot = %q, want %q", got, want)
		}
	}
}

func TestConfigFile(t *testing.T) {
	dir := module(t, map[string]string{
		"demo.go": demo,
		"sub/sub.go": `package sub

func OK() int { return 1 }
`,
		".gotcha.json": `{
  "enable": ["unsafe"],
  "format": "json"
}`,
	})

	// Auto-discovered .gotcha.json runs only unsafe and outputs JSON.
	status, out, errOut := gotcha(t, ".")
	if status != exitFindings {
		t.Fatalf("status = %d, stderr = %s", status, errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("expected JSON from config: %v\n%s", err, out)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Rule != report.RuleUintptrSafepoint {
		t.Fatalf("findings = %+v, want 1 uintptr-safepoint", rep.Findings)
	}

	// CLI flags override config values.
	status, out, errOut = gotcha(t, "-enable=locks", "-format=text", ".")
	if status != exitFindings || !strings.Contains(out, "[unlocked-field-access]") || strings.Contains(out, "uintptr-safepoint") {
		t.Errorf("CLI override failed: status=%d out=%q err=%q", status, out, errOut)
	}

	// -config="" disables auto-discovery.
	status, out, errOut = gotcha(t, "-config=", ".")
	if status != exitFindings || !strings.Contains(out, "[unlocked-field-access]") || !strings.Contains(out, "[uintptr-safepoint]") {
		t.Errorf("-config=\"\" failed: status=%d out=%q err=%q", status, out, errOut)
	}

	// Auto-discovery walks up from a subdirectory, and resolves relative baseline
	// paths against the config file's directory.
	basePath := filepath.Join(dir, "base.json")
	if status, _, errOut := gotcha(t, "-config=", "-write-baseline="+basePath, "."); status != exitClean {
		t.Fatalf("write-baseline: status=%d err=%s", status, errOut)
	}
	cfgWithBase := filepath.Join(dir, ".gotcha.json")
	if err := os.WriteFile(cfgWithBase, []byte(`{"baseline": "base.json", "min_accesses": 4, "dominance_ratio": 0.75, "include_tests": false}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(dir, "sub"))
	if status, out, errOut := gotcha(t, ".."); status != exitClean || out != "" {
		t.Errorf("subdir auto-discovery with relative baseline: status=%d out=%q err=%q", status, out, errOut)
	}

	// -include-tests=false overrides include_tests: true from config.
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, "demo_test.go"), []byte(`package demo

import "unsafe"

func badInTest(p *int) *int {
	u := uintptr(unsafe.Pointer(p))
	pause()
	return (*int)(unsafe.Pointer(u))
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gotcha.json"), []byte(`{"enable": ["unsafe"], "include_tests": true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := gotcha(t, "."); !strings.Contains(out, "demo_test.go:") {
		t.Errorf("include_tests: true in config should analyze demo_test.go:\n%s", out)
	}
	if _, out, _ := gotcha(t, "-include-tests=false", "."); strings.Contains(out, "demo_test.go:") {
		t.Errorf("-include-tests=false should override config:\n%s", out)
	}

	// Config with a baseline that does not exist yet still allows -write-baseline.
	newBase := filepath.Join(dir, "fresh-base.json")
	if err := os.WriteFile(filepath.Join(dir, ".gotcha.json"), []byte(`{"baseline": "fresh-base.json"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, _, errOut := gotcha(t, "-write-baseline="+newBase, "."); status != exitClean {
		t.Fatalf("write-baseline with missing config baseline: status=%d err=%s", status, errOut)
	}

	// Explicit -config path and error cases (errors name the config file).
	t.Chdir(dir)
	for name, content := range map[string]string{
		"unknown field": `{"nope": true}`,
		"bad json":      `{`,
		"trailing json": `{}{}`,
		"bad format":    `{"format": "xml"}`,
		"bad rule":      `{"disable": ["not-a-rule"]}`,
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if status, _, errOut := gotcha(t, "-config="+p, "."); status != exitError || !strings.Contains(errOut, p) {
			t.Errorf("%s: status=%d err=%q, want exitError naming %s", name, status, errOut, p)
		}
	}
	if status, _, errOut := gotcha(t, "-config="+filepath.Join(dir, "missing.json"), "."); status != exitError || errOut == "" {
		t.Errorf("missing config: status=%d err=%q, want exitError", status, errOut)
	}

	// serve -from-json ignores a broken .gotcha.json.
	ui := filepath.Join(dir, "ui.json")
	if status, _, errOut := gotcha(t, "-config=", "-out="+os.DevNull, "-export-ui-data="+ui, "."); status != exitFindings {
		t.Fatalf("export ui data: status=%d err=%s", status, errOut)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gotcha.json"), []byte(`{"broken": 1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stdout, w := io.Pipe()
	var serveErr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"-serve", "-port=0", "-from-json=" + ui}, w, &serveErr)
		w.Close()
	}()
	lines := bufio.NewReader(stdout)
	for {
		line, err := lines.ReadString('\n')
		if err != nil {
			t.Fatalf("serve -from-json failed with broken config: %v; stderr=%s", err, serveErr.String())
		}
		if strings.Contains(line, "http://127.0.0.1:") {
			break
		}
	}
	go io.Copy(io.Discard, lines)
	cancel()
	if status := <-done; status != exitClean {
		t.Errorf("serve -from-json status = %d, stderr = %s", status, serveErr.String())
	}
}

func TestConfigDiscoveryStopsAtGitRoot(t *testing.T) {
	outer := t.TempDir()
	outer, err := filepath.EvalSymlinks(outer)
	if err != nil {
		t.Fatal(err)
	}
	// Place an invalid config outside the git repo.
	if err := os.WriteFile(filepath.Join(outer, ".gotcha.json"), []byte(`{"unknown_field": 1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(outer, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/r\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "ok.go"), []byte("package r\n\nfunc OK() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repo)
	if status, out, errOut := gotcha(t, "."); status != exitClean || out != "" {
		t.Fatalf("config outside .git should be ignored: status=%d out=%q err=%q", status, out, errOut)
	}
}

func TestChangedFiles(t *testing.T) {
	dir := module(t, map[string]string{
		"a.go": `package demo

import "unsafe"

func pause() {}

func BadA(p *int) *int {
	u := uintptr(unsafe.Pointer(p))
	pause()
	return (*int)(unsafe.Pointer(u))
}
`,
		"b.go": `package demo

import "unsafe"

func BadB(p *int) *int {
	u := uintptr(unsafe.Pointer(p))
	pause()
	return (*int)(unsafe.Pointer(u))
}
`,
	})

	// Only report findings in b.go.
	status, out, errOut := gotcha(t, "-changed-files=b.go", ".")
	if status != exitFindings || !strings.Contains(out, "b.go:") || strings.Contains(out, "a.go:") {
		t.Errorf("-changed-files=b.go: status=%d out=%q err=%q", status, out, errOut)
	}

	// Absolute path works too.
	status, out, errOut = gotcha(t, "-changed-files="+filepath.Join(dir, "a.go"), ".")
	if status != exitFindings || !strings.Contains(out, "a.go:") || strings.Contains(out, "b.go:") {
		t.Errorf("-changed-files=<abs>: status=%d out=%q err=%q", status, out, errOut)
	}

	// Explicit empty -changed-files reports nothing.
	status, out, errOut = gotcha(t, "-changed-files=", ".")
	if status != exitClean || out != "" {
		t.Errorf("-changed-files=\"\": status=%d out=%q err=%q", status, out, errOut)
	}

	// Newline-separated list works (e.g. from git diff --name-only).
	status, out, errOut = gotcha(t, "-changed-files=b.go\n", ".")
	if status != exitFindings || !strings.Contains(out, "b.go:") || strings.Contains(out, "a.go:") {
		t.Errorf("newline-separated -changed-files: status=%d out=%q err=%q", status, out, errOut)
	}

	// Nonexistent path warns on stderr but does not fail.
	status, out, errOut = gotcha(t, "-changed-files=deleted.go,b.go", ".")
	if status != exitFindings || !strings.Contains(out, "b.go:") || !strings.Contains(errOut, "does not exist") {
		t.Errorf("nonexistent -changed-files: status=%d out=%q err=%q", status, out, errOut)
	}

	// Directory path is rejected.
	if status, _, errOut = gotcha(t, "-changed-files=.", "."); status != exitError || !strings.Contains(errOut, "directory") {
		t.Errorf("directory -changed-files: status=%d err=%q", status, errOut)
	}

	// -write-baseline still snapshots all findings even when -changed-files is set.
	basePath := filepath.Join(dir, "all-base.json")
	if status, _, errOut = gotcha(t, "-changed-files=b.go", "-write-baseline="+basePath, "."); status != exitClean {
		t.Fatalf("write-baseline with -changed-files: status=%d err=%s", status, errOut)
	}
	base, err := report.LoadBaseline(basePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(base.Entries) != 2 {
		t.Errorf("baseline entries = %d, want 2 (all findings)", len(base.Entries))
	}
}

func TestDiffBase(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := module(t, map[string]string{
		"a.go": `package demo

import "unsafe"

func pause() {}

func BadA(p *int) *int {
	u := uintptr(unsafe.Pointer(p))
	pause()
	return (*int)(unsafe.Pointer(u))
}
`,
		"b.go": `package demo

func GoodB() int { return 1 }
`,
	})
	gitRun := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	gitRun("init")
	gitRun("add", ".")
	gitRun("commit", "-m", "initial")

	// Clean relative to HEAD: even though a.go has a finding, nothing changed.
	if status, out, errOut := gotcha(t, "-diff-base=HEAD", "."); status != exitClean || out != "" {
		t.Fatalf("clean diff-base: status=%d out=%q err=%q", status, out, errOut)
	}

	// Modify b.go and add untracked c.go, each with a finding.
	badFile := `package demo

import "unsafe"

func Bad%s(p *int) *int {
	u := uintptr(unsafe.Pointer(p))
	pause()
	return (*int)(unsafe.Pointer(u))
}
`
	if err := os.WriteFile(filepath.Join(dir, "b.go"), []byte(strings.ReplaceAll(badFile, "%s", "B")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "c.go"), []byte(strings.ReplaceAll(badFile, "%s", "C")), 0o644); err != nil {
		t.Fatal(err)
	}

	status, out, errOut := gotcha(t, "-diff-base=HEAD", ".")
	if status != exitFindings {
		t.Fatalf("status=%d out=%q err=%q", status, out, errOut)
	}
	if !strings.Contains(out, "b.go:") || !strings.Contains(out, "c.go:") || strings.Contains(out, "a.go:") {
		t.Errorf("diff-base=HEAD should report b.go and c.go only:\n%s", out)
	}

	// Subdirectory + diff.relative=true must still find both tracked and untracked files.
	gitRun("config", "diff.relative", "true")
	subDir := filepath.Join(dir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "s1.go"), []byte("package sub\n\nfunc pause() {}\nfunc OK() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", "sub/s1.go")
	gitRun("commit", "-m", "add sub")
	// Modify tracked sub/s1.go and add untracked sub/s2.go.
	subBadFile := strings.Replace(badFile, "package demo", "package sub", 1)
	if err := os.WriteFile(filepath.Join(subDir, "s1.go"), []byte(strings.ReplaceAll(subBadFile, "%s", "S1")+"\nfunc pause() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "s2.go"), []byte(strings.ReplaceAll(subBadFile, "%s", "S2")), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(subDir)
	status, out, errOut = gotcha(t, "-diff-base=HEAD", ".")
	if status != exitFindings || !strings.Contains(out, "s1.go:") || !strings.Contains(out, "s2.go:") {
		t.Errorf("subdir + diff.relative=true: status=%d out=%q err=%q", status, out, errOut)
	}

	// Merge-base behavior: changes made only on the base branch after branching are not reported.
	t.Chdir(dir)
	gitRun("add", ".")
	gitRun("commit", "-m", "base commit")
	gitRun("checkout", "-b", "feature")
	// Add a clean file on feature.
	if err := os.WriteFile(filepath.Join(dir, "feat.go"), []byte("package demo\n\nfunc Feat() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", "feat.go")
	gitRun("commit", "-m", "feature commit")
	// Go back to default branch and add a bad file there.
	gitRun("checkout", "-")
	if err := os.WriteFile(filepath.Join(dir, "mainonly.go"), []byte(strings.ReplaceAll(badFile, "%s", "MainOnly")), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", "mainonly.go")
	gitRun("commit", "-m", "main-only commit")
	baseBranchOut, err := exec.Command("git", "-C", dir, "rev-parse", "--abbrev-ref", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	baseBranch := strings.TrimSpace(string(baseBranchOut))
	gitRun("checkout", "feature")
	if status, out, errOut := gotcha(t, "-diff-base="+baseBranch, "."); status != exitClean || out != "" {
		t.Errorf("merge-base should ignore main-only changes: status=%d out=%q err=%q", status, out, errOut)
	}

	// Invalid and empty diff-base return exitError.
	if status, _, errOut := gotcha(t, "-diff-base=", "."); status != exitError || errOut == "" {
		t.Errorf("empty diff-base: status=%d err=%q", status, errOut)
	}
	if status, _, errOut := gotcha(t, "-diff-base=no-such-ref", "."); status != exitError || errOut == "" {
		t.Errorf("invalid diff-base: status=%d err=%q", status, errOut)
	}
	if status, _, errOut := gotcha(t, "-diff-base=--help", "."); status != exitError || errOut == "" {
		t.Errorf("flag-like diff-base: status=%d err=%q", status, errOut)
	}
}

func TestCheckFix(t *testing.T) {
	edgeSrc := `package stats

import "sync/atomic"

type MyInt int64

type Edge struct {
	x int64
	y MyInt
}

func (e *Edge) Touch() {
	atomic.AddInt64(&e.x, 1)
	atomic.AddInt64((*int64)(&e.y), 1)
}

func (e *Edge) Shadowed() int64 {
	atomic := 42
	_ = atomic
	return e.x
}

func (e *Edge) Named() MyInt {
	return e.y
}

func (e *Edge) LostUpdate() {
	e.x = e.x + 1
}

func (e *Edge) WithComment(v int64) {
	e.x = v + /* keep */ 1
}
`
	genSrc := `// Code generated by tool. DO NOT EDIT.

package stats

import "sync/atomic"

type Gen struct{ n int64 }

func (g *Gen) Touch()     { atomic.AddInt64(&g.n, 1) }
func (g *Gen) Get() int64 { return g.n }
`
	dir := module(t, map[string]string{
		"stats.go": `package stats

import "sync/atomic"

var globalHits int64

type Stats struct {
	hits int64
}

func (s *Stats) Hit()        { atomic.AddInt64(&s.hits, 1) }
func (s *Stats) Hits() int64 { return s.hits }
func (s *Stats) Reset()      { s.hits = 0 }
func (s *Stats) Inc()        { s.hits++ }

func HitGlobal()        { atomic.AddInt64(&globalHits, 1) }
func IncGlobal()        { globalHits++ }
func GetGlobal() int64  { return globalHits }
`,
		"edge.go": edgeSrc,
		"gen.go":  genSrc,
	})

	// -fix cannot be combined with -write-baseline.
	if status, _, errOut := gotcha(t, "-fix", "-write-baseline=b.json", "."); status != exitError || !strings.Contains(errOut, "-write-baseline") {
		t.Fatalf("-fix + -write-baseline: status=%d err=%q", status, errOut)
	}

	// -fix scoped to stats.go via -changed-files fixes all 5 findings and exits 0.
	status, out, errOut := gotcha(t, "-enable=mixed-atomic-access", "-changed-files=stats.go", "-fix", ".")
	if status != exitClean || out != "" {
		t.Fatalf("scoped -fix status = %d, want %d; out=%q stderr=%q", status, exitClean, out, errOut)
	}
	if !strings.Contains(errOut, "applied 5 fixes in 1 file") {
		t.Errorf("unexpected fix summary: %q", errOut)
	}

	gotBytes, err := os.ReadFile(filepath.Join(dir, "stats.go"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotBytes)
	for _, want := range []string{
		"return atomic.LoadInt64(&s.hits)",
		"atomic.StoreInt64(&s.hits, 0)",
		"atomic.AddInt64(&s.hits, 1)",
		"atomic.AddInt64(&globalHits, 1)",
		"return atomic.LoadInt64(&globalHits)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("stats.go missing %q:\n%s", want, got)
		}
	}

	// Running -fix on edge.go and gen.go must leave both completely untouched.
	if status, _, errOut := gotcha(t, "-enable=mixed-atomic-access", "-changed-files=edge.go,gen.go", "-fix", "."); status != exitFindings || strings.Contains(errOut, "applied") {
		t.Errorf("edge/generated files should not be modified: status=%d err=%q", status, errOut)
	}
	gotEdge, _ := os.ReadFile(filepath.Join(dir, "edge.go"))
	if string(gotEdge) != edgeSrc {
		t.Errorf("edge.go was modified:\n%s", gotEdge)
	}
	gotGen, _ := os.ReadFile(filepath.Join(dir, "gen.go"))
	if string(gotGen) != genSrc {
		t.Errorf("gen.go was modified:\n%s", gotGen)
	}

	// Re-checking stats.go must be completely clean and compile.
	if status, out, errOut := gotcha(t, "-enable=mixed-atomic-access", "-changed-files=stats.go", "."); status != exitClean || out != "" {
		t.Errorf("after -fix, stats.go should be clean: status=%d out=%q err=%q", status, out, errOut)
	}
}

func TestDiskCache(t *testing.T) {
	dir := module(t, map[string]string{
		"dep/dep.go": `package dep

func Spawn(f func()) {
	go f()
}
`,
		"app/app.go": `package app

import "example.com/demo/dep"

func Run() int {
	x := 0
	dep.Spawn(func() { x = 1 })
	return x
}
`,
	})
	cacheDir := filepath.Join(t.TempDir(), "cache")

	// 1. Cold run with -cache-dir populates cache and matches default (uncached) output.
	status1, out1, err1 := gotcha(t, "-format=json", "-cache-dir="+cacheDir, "./...")
	if status1 != exitFindings {
		t.Fatalf("cold run: status=%d err=%s", status1, err1)
	}
	statusNoCache, outNoCache, errNoCache := gotcha(t, "-format=json", "-cache=false", "./...")
	if statusNoCache != exitFindings || out1 != outNoCache {
		t.Fatalf("cold vs default (uncached) mismatch: status=%d err=%s\ncold:\n%s\nuncached:\n%s", statusNoCache, errNoCache, out1, outNoCache)
	}

	// Verify cache files were written.
	var cacheFiles []string
	filepath.WalkDir(cacheDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".json") {
			cacheFiles = append(cacheFiles, p)
		}
		return nil
	})
	if len(cacheFiles) < 2 {
		t.Fatalf("expected at least 2 cache entries, got %d", len(cacheFiles))
	}

	// 2. Warm run returns identical output.
	status2, out2, err2 := gotcha(t, "-format=json", "-cache-dir="+cacheDir, "./...")
	if status2 != exitFindings || out2 != out1 {
		t.Fatalf("warm run mismatch: status=%d err=%s\nwarm:\n%s\ncold:\n%s", status2, err2, out2, out1)
	}

	// 3. Corrupting a cache file recovers transparently.
	if err := os.WriteFile(cacheFiles[0], []byte("{corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	statusCorrupt, outCorrupt, errCorrupt := gotcha(t, "-format=json", "-cache-dir="+cacheDir, "./...")
	if statusCorrupt != exitFindings || outCorrupt != out1 {
		t.Fatalf("corrupt cache recovery failed: status=%d err=%s", statusCorrupt, errCorrupt)
	}

	// 4. Editing a dependency invalidates the importer's cache entry.
	if err := os.WriteFile(filepath.Join(dir, "dep/dep.go"), []byte(`package dep

func Spawn(f func()) {
	f()
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, out, errOut := gotcha(t, "-cache-dir="+cacheDir, "./..."); status != exitClean || out != "" {
		t.Errorf("editing dependency should invalidate cache: status=%d out=%q err=%q", status, out, errOut)
	}

	// 5. Cache is disabled by default; -cache=false and -cache-dir=off override GOTCHA_CACHE.
	envCacheDir := filepath.Join(t.TempDir(), "env-cache")
	t.Setenv("GOTCHA_CACHE", envCacheDir)
	if status, _, errOut := gotcha(t, "-cache=false", "./..."); status != exitClean {
		t.Fatalf("-cache=false: status=%d err=%s", status, errOut)
	}
	if _, err := os.Stat(envCacheDir); !os.IsNotExist(err) {
		t.Errorf("-cache=false should not create cache dir: %v", err)
	}
	if status, _, errOut := gotcha(t, "-cache-dir=off", "./..."); status != exitClean {
		t.Fatalf("-cache-dir=off: status=%d err=%s", status, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "off")); !os.IsNotExist(err) {
		t.Errorf("-cache-dir=off must not create an 'off' directory")
	}
	if _, err := os.Stat(envCacheDir); !os.IsNotExist(err) {
		t.Errorf("-cache-dir=off should not create envCacheDir: %v", err)
	}
	// Enabling via GOTCHA_CACHE=<dir> writes entries into that directory.
	if status, _, errOut := gotcha(t, "./..."); status != exitClean {
		t.Fatalf("GOTCHA_CACHE=<dir>: status=%d err=%s", status, errOut)
	}
	if _, err := os.Stat(envCacheDir); err != nil {
		t.Errorf("GOTCHA_CACHE=<dir> should populate cache dir: %v", err)
	}
}

func TestDiskCacheEdgeCases(t *testing.T) {
	// 1. File-list pattern (command-line-arguments) reports findings on cold and warm runs.
	dir := module(t, map[string]string{
		"a.go": `package demo

func Race() int {
	x := 0
	go func() { x = 1 }()
	return x
}
`,
	})
	cacheDir := filepath.Join(t.TempDir(), "cache")
	for _, label := range []string{"cold", "warm"} {
		status, out, errOut := gotcha(t, "-cache-dir="+cacheDir, "a.go")
		if status != exitFindings || !strings.Contains(out, "[goroutine-race]") {
			t.Fatalf("file-list %s: status=%d out=%q err=%q", label, status, out, errOut)
		}
	}

	// 2. Changing go version in go.mod (1.22 -> 1.21) invalidates cache.
	loopDir := module(t, map[string]string{
		"loop.go": `package demo

func Loop() {
	for i := 0; i < 3; i++ {
		go func() { _ = i }()
	}
}
`,
	})
	if err := os.WriteFile(filepath.Join(loopDir, "go.mod"), []byte("module example.com/loop\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	loopCache := filepath.Join(t.TempDir(), "loop-cache")
	if status, out, errOut := gotcha(t, "-cache-dir="+loopCache, "."); status != exitClean || out != "" {
		t.Fatalf("go 1.22 should be clean: status=%d out=%q err=%q", status, out, errOut)
	}
	if err := os.WriteFile(filepath.Join(loopDir, "go.mod"), []byte("module example.com/loop\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, out, errOut := gotcha(t, "-cache-dir="+loopCache, "."); status != exitFindings || !strings.Contains(out, "[goroutine-race]") {
		t.Errorf("go 1.21 should invalidate cache and report loop-var race: status=%d out=%q err=%q", status, out, errOut)
	}

	// 3. Changing GOARCH via GOENV invalidates cache.
	archDir := module(t, map[string]string{
		"arch.go": `package demo

import "sync/atomic"

type S struct {
	pad int32
	v   int64
}

func (s *S) Inc() { atomic.AddInt64(&s.v, 1) }
`,
	})
	_ = archDir
	archCache := filepath.Join(t.TempDir(), "arch-cache")
	envFile := filepath.Join(t.TempDir(), "go.env")
	if err := os.WriteFile(envFile, []byte("GOARCH=amd64\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOENV", envFile)
	// Warm cache with amd64 (atomic-align-32 still runs on amd64; verify GOARCH=386 vs amd64 with unsafe-align).
	alignDir := module(t, map[string]string{
		"align.go": `package demo

import "unsafe"

func Cast() int64 {
	var x int
	return *(*int64)(unsafe.Pointer(&x))
}
`,
	})
	_ = alignDir
	if status, out, errOut := gotcha(t, "-enable=unsafe-align", "-cache-dir="+archCache, "."); status != exitClean || out != "" {
		t.Fatalf("amd64 unsafe-align should be clean: status=%d out=%q err=%q", status, out, errOut)
	}
	if err := os.WriteFile(envFile, []byte("GOARCH=386\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, out, errOut := gotcha(t, "-enable=unsafe-align", "-cache-dir="+archCache, "."); status != exitFindings || !strings.Contains(out, "[unsafe-align]") {
		t.Errorf("GOENV GOARCH=386 should invalidate cache and report unsafe-align: status=%d out=%q err=%q", status, out, errOut)
	}
	// Restore amd64 for remaining checks in this test.
	if err := os.WriteFile(envFile, []byte("GOARCH=amd64\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 4. -fix works from a warm cache.
	fixDir := module(t, map[string]string{
		"fix.go": `package demo

import "sync/atomic"

type C struct{ n int64 }

func (c *C) Add()       { atomic.AddInt64(&c.n, 1) }
func (c *C) Get() int64 { return c.n }
`,
	})
	fixCache := filepath.Join(t.TempDir(), "fix-cache")
	if status, _, errOut := gotcha(t, "-enable=mixed-atomic-access", "-cache-dir="+fixCache, "."); status != exitFindings {
		t.Fatalf("warm-up before -fix: status=%d err=%s", status, errOut)
	}
	if status, out, errOut := gotcha(t, "-enable=mixed-atomic-access", "-cache-dir="+fixCache, "-fix", "."); status != exitClean || out != "" || !strings.Contains(errOut, "applied 1 fix ") {
		t.Fatalf("-fix from warm cache: status=%d out=%q err=%q", status, out, errOut)
	}
	gotFix, _ := os.ReadFile(filepath.Join(fixDir, "fix.go"))
	if !strings.Contains(string(gotFix), "atomic.LoadInt64(&c.n)") {
		t.Errorf("fix.go not updated from warm cache:\n%s", gotFix)
	}
	_ = dir
}

func TestDiskCacheFactRuleInvalidation(t *testing.T) {
	module(t, map[string]string{
		"c/c.go": `package c

import "sync/atomic"

type S struct {
	N int64
}

func (s *S) Inc() { atomic.AddInt64(&s.N, 1) }
`,
		"a/a.go": `package a

import "example.com/demo/c"

func Set(s *c.S) { s.N = 3 }
`,
	})
	cacheDir := filepath.Join(t.TempDir(), "fact-rule-cache")

	// 1. Default rules do not enable mixed-atomic-access, so c's cached
	// facts do not contain AtomicFields.
	if status, out, errOut := gotcha(t, "-cache-dir="+cacheDir, "./a"); status != exitClean || out != "" {
		t.Fatalf("default rules: status=%d out=%q err=%q", status, out, errOut)
	}

	// 2. Enabling mixed-atomic-access must use a distinct fact cache key
	// so c is re-analyzed with AtomicFields exported and ./a reports it.
	if status, out, errOut := gotcha(t, "-cache-dir="+cacheDir, "-enable=locks,unsafe,races,mixed-atomic-access", "./a"); status != exitFindings || !strings.Contains(out, "[mixed-atomic-access]") {
		t.Fatalf("with mixed-atomic-access: status=%d out=%q err=%q", status, out, errOut)
	}
}

func TestDiskCacheCorruptFactsRecovery(t *testing.T) {
	module(t, map[string]string{
		"b/b.go": `package b

import "sync/atomic"

type S struct {
	N int64
}

func (s *S) Inc() { atomic.AddInt64(&s.N, 1) }
`,
		"a/a.go": `package a

import "example.com/demo/b"

func Set(s *b.S) { s.N = 3 }
`,
	})
	cacheDir := filepath.Join(t.TempDir(), "corrupt-cache")

	// Warm the cache.
	if status, out, errOut := gotcha(t, "-cache-dir="+cacheDir, "-enable=mixed-atomic-access", "./a"); status != exitFindings || !strings.Contains(out, "[mixed-atomic-access]") {
		t.Fatalf("warm-up: status=%d out=%q err=%q", status, out, errOut)
	}

	// Find all .facts files and overwrite them with garbage, then with empty files.
	var factFiles []string
	if err := filepath.WalkDir(cacheDir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".facts") {
			factFiles = append(factFiles, path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(factFiles) == 0 {
		t.Fatal("expected at least one .facts file in cache")
	}

	// Delete .json root entries so ./a must re-read dependency .facts files.
	clearJSON := func() {
		_ = filepath.WalkDir(cacheDir, func(path string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(path, ".json") {
				_ = os.Remove(path)
			}
			return nil
		})
	}

	for _, payload := range [][]byte{[]byte("corrupt-garbage-data"), {}} {
		clearJSON()
		for _, f := range factFiles {
			if err := os.WriteFile(f, payload, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		status, out, errOut := gotcha(t, "-cache-dir="+cacheDir, "-enable=mixed-atomic-access", "./a")
		if status != exitFindings || !strings.Contains(out, "[mixed-atomic-access]") {
			t.Fatalf("recovery (payload len=%d): status=%d out=%q err=%q", len(payload), status, out, errOut)
		}
	}
}

func TestProvenanceDepGate(t *testing.T) {
	module(t, map[string]string{
		"buf/buf.go": `package buf

type Buf []byte

func (b Buf) Zero() { b[0] = 0 }
`,
		"ref/ref.go": `package ref

import "reflect"

type V = reflect.Value

func Get(p *int) V { return reflect.ValueOf(p) }

type W struct{ reflect.Value }

func Wrap(p *int) W { return W{reflect.ValueOf(p)} }
`,
		"aliasdep/aliasdep.go": `package aliasdep

import "example.com/demo/ref"

func Addr(p *int) uintptr { return ref.Get(p).Pointer() }
`,
		"embeddep/embeddep.go": `package embeddep

import "example.com/demo/ref"

func Addr(p *int) uintptr { return ref.Wrap(p).Pointer() }
`,
		"main.go": `package demo

import (
	"unsafe"

	"example.com/demo/aliasdep"
	"example.com/demo/buf"
	"example.com/demo/embeddep"
)

func MutateString(s string) {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	buf.Buf(b).Zero()
}

func UseAlias(p *int) *int {
	u := aliasdep.Addr(p)
	return (*int)(unsafe.Pointer(u))
}

func UseEmbed(p *int) *int {
	u := embeddep.Addr(p)
	return (*int)(unsafe.Pointer(u))
}
`,
	})

	cacheDir := filepath.Join(t.TempDir(), "prov-gate-cache")
	runs := []struct {
		name string
		args []string
	}{
		{"uncached-unsafe", []string{"-enable=unsafe", "-cache=false", "."}},
		{"cold-cache-unsafe", []string{"-enable=unsafe", "-cache-dir=" + cacheDir, "."}},
		{"warm-cache-unsafe", []string{"-enable=unsafe", "-cache-dir=" + cacheDir, "."}},
		{"uncached-default", []string{"-cache=false", "."}},
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			status, out, errOut := gotcha(t, r.args...)
			if status != exitFindings {
				t.Fatalf("status=%d out=%q err=%q", status, out, errOut)
			}
			if !strings.Contains(out, "[readonly-mutation]") {
				t.Errorf("missing readonly-mutation for []byte receiver dep:\n%s", out)
			}
			if strings.Count(out, "[uintptr-safepoint]") < 2 {
				t.Errorf("expected at least 2 uintptr-safepoint findings (alias + embedded reflect.Value), got:\n%s", out)
			}
		})
	}
}

func TestJobsFlagAndConfig(t *testing.T) {
	dir := module(t, map[string]string{
		"a/a.go": `package a

func RaceA() int {
	x := 0
	go func() { x = 1 }()
	return x
}
`,
		"b/b.go": `package b

func RaceB() int {
	y := 0
	go func() { y = 1 }()
	return y
}
`,
	})

	// Valid -jobs values produce identical findings across multiple packages.
	status1, out1, errOut1 := gotcha(t, "-cache=false", "-jobs=1", "./...")
	if status1 != exitFindings || !strings.Contains(out1, "[goroutine-race]") {
		t.Fatalf("-jobs=1: status=%d out=%q err=%q", status1, out1, errOut1)
	}
	status2, out2, errOut2 := gotcha(t, "-cache=false", "-jobs=2", "./...")
	if status2 != exitFindings || out2 != out1 {
		t.Fatalf("-jobs=2 differed from -jobs=1: status=%d err=%q\nwant:\n%s\ngot:\n%s", status2, errOut2, out1, out2)
	}

	// Invalid -jobs values fail with exitError on both check and serve.
	for _, jobs := range []string{"0", "-2"} {
		status, _, errOut := gotcha(t, "-cache=false", "-jobs="+jobs, "./...")
		if status != exitError || !strings.Contains(errOut, "jobs must be 1 or more") {
			t.Fatalf("check -jobs=%s: expected exitError, got status=%d err=%q", jobs, status, errOut)
		}
	}
	if status, _, errOut := gotcha(t, "-cache=false", "-serve", "-jobs=0", "./..."); status != exitError || !strings.Contains(errOut, "jobs must be 1 or more") {
		t.Fatalf("serve -jobs=0: expected exitError, got status=%d err=%q", status, errOut)
	}

	// Valid "jobs" in .gotcha.json works, and CLI -jobs overrides it.
	cfgPath := filepath.Join(dir, ".gotcha.json")
	if err := os.WriteFile(cfgPath, []byte(`{"jobs": 2}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, out, errOut := gotcha(t, "-cache=false", "./..."); status != exitFindings || out != out1 {
		t.Fatalf("config jobs=2: status=%d out=%q err=%q", status, out, errOut)
	}
	if status, _, errOut := gotcha(t, "-cache=false", "-jobs=0", "./..."); status != exitError || !strings.Contains(errOut, "jobs must be 1 or more") {
		t.Fatalf("CLI -jobs=0 should override config jobs=2: status=%d err=%q", status, errOut)
	}

	// Invalid "jobs" in .gotcha.json fails cleanly.
	if err := os.WriteFile(cfgPath, []byte(`{"jobs": 0}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, _, errOut := gotcha(t, "-cache=false", "./..."); status != exitError || !strings.Contains(errOut, "jobs must be 1 or more") {
		t.Fatalf("config jobs=0: expected exitError, got status=%d err=%q", status, errOut)
	}
}

func TestCachePartialRebuildTypeIdentity(t *testing.T) {
	dir := module(t, map[string]string{
		"c/c.go": `package c

type T struct{ V int }
`,
		"b/b.go": `package b

import (
	"time"
	"example.com/demo/c"
)

func F() *c.T { return &c.T{V: 1} }
func G(d time.Duration) time.Duration { return d }
`,
		"a/a.go": `package a

import (
	"time"
	"example.com/demo/b"
	"example.com/demo/c"
)

func Use() (*c.T, time.Duration) {
	var t *c.T = b.F()
	return t, b.G(time.Second)
}
`,
	})
	cacheDir := t.TempDir()

	// Cold cache with -enable=unsafe-align (no dep analyzers, so the dependencies give only their types).
	if status, out, errOut := gotcha(t, "-enable=unsafe-align", "-cache-dir="+cacheDir, "./..."); status != exitClean {
		t.Fatalf("cold unsafe-align cache: status=%d out=%q err=%q", status, out, errOut)
	}

	// Cold cache with default rules.
	statusUncached, outUncached, errUncached := gotcha(t, "-cache=false", "./...")
	if statusUncached != exitClean {
		t.Fatalf("uncached: status=%d out=%q err=%q", statusUncached, outUncached, errUncached)
	}
	if status, out, errOut := gotcha(t, "-cache-dir="+cacheDir, "./..."); status != statusUncached || out != outUncached {
		t.Fatalf("cold default cache: status=%d out=%q err=%q", status, out, errOut)
	}

	// Edit middle package b so c is a cache hit while b and a rebuild.
	bPath := filepath.Join(dir, "b", "b.go")
	src, err := os.ReadFile(bPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bPath, append(src, []byte("\n// edited\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, out, errOut := gotcha(t, "-cache-dir="+cacheDir, "./..."); status != statusUncached || out != outUncached {
		t.Fatalf("partial cache rebuild: status=%d out=%q err=%q", status, out, errOut)
	}
}

func TestCountLocalConsumers(t *testing.T) {
	base := &analysis.Analyzer{Name: "base"}
	mid := &analysis.Analyzer{Name: "mid", Requires: []*analysis.Analyzer{base}}
	// dup lists base twice to ensure duplicate Requires entries balance.
	dup := &analysis.Analyzer{Name: "dup", Requires: []*analysis.Analyzer{base, base}}
	top := &analysis.Analyzer{Name: "top", Requires: []*analysis.Analyzer{mid, dup}}

	counts := countLocalConsumers([]*analysis.Analyzer{top, mid}, true)
	want := map[*analysis.Analyzer]int{
		top:  1, // kept as top-level root
		mid:  2, // 1 as top-level root + 1 required by top
		dup:  1, // required by top
		base: 3, // 1 by mid + 2 by dup
	}
	for a, w := range want {
		if got := counts[a]; got != w {
			t.Errorf("countLocalConsumers(%s) = %d, want %d", a.Name, got, w)
		}
	}

	depCounts := countLocalConsumers([]*analysis.Analyzer{top, mid}, false)
	if depCounts[top] != 0 || depCounts[mid] != 1 {
		t.Errorf("dep counts: top=%d mid=%d, want 0, 1", depCounts[top], depCounts[mid])
	}
}

func TestReadyQueueOrderAndClose(t *testing.T) {
	q := newReadyQueue(4, 16)
	n1 := &pkgNode{height: 1, pkg: &packages.Package{CompiledGoFiles: []string{"a.go"}}}
	n2 := &pkgNode{height: 3, pkg: &packages.Package{CompiledGoFiles: []string{"a.go"}}}
	n3 := &pkgNode{height: 3, pkg: &packages.Package{CompiledGoFiles: []string{"a.go", "b.go", "c.go"}}}
	n4 := &pkgNode{height: 2, pkg: &packages.Package{CompiledGoFiles: []string{"a.go", "b.go"}}}

	for _, n := range []*pkgNode{n1, n2, n3, n4} {
		q.push(n)
	}
	wantOrder := []*pkgNode{n3, n2, n4, n1}
	for i, want := range wantOrder {
		got, w, ok := q.pop()
		if !ok || got != want {
			t.Fatalf("pop %d: got (%v, %v), want (%v, true)", i, got, ok, want)
		}
		q.release(w)
	}

	// Verify weighted concurrency blocks until enough budget is released.
	bigFiles := make([]string, 50) // weight 4
	big1 := &pkgNode{height: 5, pkg: &packages.Package{CompiledGoFiles: bigFiles}}
	big2 := &pkgNode{height: 4, pkg: &packages.Package{CompiledGoFiles: bigFiles}}
	q2 := newReadyQueue(2, 6)
	q2.push(big1)
	q2.push(big2)
	got1, w1, ok1 := q2.pop()
	if !ok1 || got1 != big1 || w1 != 4 {
		t.Fatalf("first big pop: got (%v, %d, %v), want (big1, 4, true)", got1, w1, ok1)
	}
	secondPopped := make(chan *pkgNode, 1)
	go func() {
		n, w, ok := q2.pop()
		if ok {
			q2.release(w)
			secondPopped <- n
		}
	}()
	select {
	case <-secondPopped:
		t.Fatalf("second big package popped before budget was released")
	case <-time.After(15 * time.Millisecond):
	}
	q2.release(w1)
	if got2 := <-secondPopped; got2 != big2 {
		t.Fatalf("second big pop: got %v, want big2", got2)
	}

	// Verify close wakes a goroutine blocked in pop.
	done := make(chan bool, 1)
	go func() {
		_, _, ok := q.pop()
		done <- ok
	}()
	time.Sleep(10 * time.Millisecond)
	q.close()
	if ok := <-done; ok {
		t.Fatalf("expected pop after close to return ok=false")
	}
}

func TestCrossPackageLocksetFactsOnly(t *testing.T) {
	// 1. Cross-package mixed-atomic-access where the dependency has only plain
	// accesses to an exported word field (no sync/atomic calls in dep).
	t.Run("plain-dep-atomic-root", func(t *testing.T) {
		module(t, map[string]string{
			"dep/dep.go": `package dep

type S struct {
	N int64
}

func (s *S) Inc() {
	s.N++
}
`,
			"root/root.go": `package root

import (
	"example.com/demo/dep"
	"sync/atomic"
)

func Use(s *dep.S) int64 {
	atomic.AddInt64(&s.N, 1)
	return atomic.LoadInt64(&s.N)
}
`,
		})
		status, out, errOut := gotcha(t, "-cache=false", "-enable=mixed-atomic-access", "./root")
		if status != exitFindings || !strings.Contains(out, "mixed-atomic-access") {
			t.Fatalf("expected mixed-atomic-access finding, got status=%d out=%q err=%q", status, out, errOut)
		}
	})

	// 2. Cross-package goroutine-race where the dependency initializes a
	// pointer field inside a private constructor helper.
	t.Run("constructor-helper-goroutine-race", func(t *testing.T) {
		module(t, map[string]string{
			"dep/dep.go": `package dep

type Counter struct {
	n int
}

type S struct {
	p *Counter
}

func New() *S {
	s := &S{}
	s.setup()
	return s
}

func (s *S) setup() {
	s.p = &Counter{}
}

func (s *S) Bump() {
	s.p.n++
}
`,
			"root/root.go": `package root

import "example.com/demo/dep"

func Race() {
	s := dep.New()
	go s.Bump()
	s.Bump()
}
`,
		})
		status, out, errOut := gotcha(t, "-cache=false", "-enable=goroutine-race", "./root")
		if status != exitFindings || !strings.Contains(out, "goroutine-race") {
			t.Fatalf("expected goroutine-race finding, got status=%d out=%q err=%q", status, out, errOut)
		}
	})

	// 3. Dependency type error must still be reported when DepAnalyzers is
	// empty (e.g. -enable=unsafe-align) and disk cache is off.
	t.Run("dep-type-error-no-dep-analyzers", func(t *testing.T) {
		module(t, map[string]string{
			"dep/dep.go": `package dep

func F() int {
	var x int = "not-an-int"
	return x
}
`,
			"root/root.go": `package root

import "example.com/demo/dep"

func Use() int { return dep.F() }
`,
		})
		status, _, errOut := gotcha(t, "-cache=false", "-enable=unsafe-align", "./root")
		if status != exitError {
			t.Fatalf("expected exitError for dep type error, got status=%d err=%q", status, errOut)
		}
	})

	// 4. Generic struct with type-parameter callback field exported across
	// packages must still produce goroutine-race findings.
	t.Run("generic-callback-field-goroutine-race", func(t *testing.T) {
		module(t, map[string]string{
			"lib/lib.go": `package lib

type S[T ~func()] struct {
	F T
}

func Start[T ~func()](s *S[T]) {
	go func() { s.F() }()
}
`,
			"root/root.go": `package root

import "example.com/demo/lib"

func Race() int {
	x := 0
	s := &lib.S[func()]{F: func() { x = 1 }}
	lib.Start(s)
	return x
}
`,
		})
		status, out, errOut := gotcha(t, "-cache=false", "-enable=goroutine-race", "./root")
		if status != exitFindings || !strings.Contains(out, "goroutine-race") {
			t.Fatalf("expected goroutine-race finding, got status=%d out=%q err=%q", status, out, errOut)
		}
	})

	// 5. Leaf function converting []byte to string must still export its slice
	// read access (must not be treated as a pure leaf).
	t.Run("slice-to-string-convert-goroutine-race", func(t *testing.T) {
		module(t, map[string]string{
			"lib/lib.go": `package lib

func ToString(b []byte) string {
	return string(b)
}
`,
			"root/root.go": `package root

import "example.com/demo/lib"

func Race() string {
	b := []byte("hello")
	go func() { b[0] = 'H' }()
	return lib.ToString(b)
}
`,
		})
		status, out, errOut := gotcha(t, "-cache=false", "-enable=goroutine-race", "./root")
		if status != exitFindings || !strings.Contains(out, "goroutine-race") {
			t.Fatalf("expected goroutine-race finding, got status=%d out=%q err=%q", status, out, errOut)
		}
	})

	// 6. Field access through a pointer type parameter must not panic in lockset.
	t.Run("generic-pointer-type-param-field", func(t *testing.T) {
		module(t, map[string]string{
			"p.go": `package p

type T struct{ x int }

func F[P *T](p P) int {
	(*p).x = 1
	return (*p).x
}
`,
		})
		status, out, errOut := gotcha(t, "-cache=false", ".")
		if status != exitClean {
			t.Fatalf("expected exitClean, got status=%d out=%q err=%q", status, out, errOut)
		}
	})

	// 7. Defined local type over a foreign struct must still export atomic
	// field facts across packages in FactsOnly mode.
	t.Run("defined-foreign-struct-mixed-atomic", func(t *testing.T) {
		module(t, map[string]string{
			"base/base.go": `package base

type Stats struct{ N int64 }
`,
			"lib/lib.go": `package lib

import (
	"sync/atomic"

	"example.com/demo/base"
)

type Counters base.Stats

func (c *Counters) Inc() { atomic.AddInt64(&c.N, 1) }
`,
			"use/use.go": `package use

import "example.com/demo/lib"

func Read(c *lib.Counters) int64 { return c.N }
`,
		})
		status, out, errOut := gotcha(t, "-cache=false", "-enable=races,mixed-atomic-access", "./use")
		if status != exitFindings || !strings.Contains(out, "mixed-atomic-access") {
			t.Fatalf("expected mixed-atomic-access finding, got status=%d out=%q err=%q", status, out, errOut)
		}
	})
}

func TestJoinList(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"a"}, "a"},
		{[]string{"a", "b"}, "a and b"},
		{[]string{"a", "b", "c"}, "a, b, and c"},
	} {
		if got := joinList(tc.in); got != tc.want {
			t.Errorf("joinList(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestStatusFormatLine(t *testing.T) {
	st := &status{c: newConsole(io.Discard, "never")}
	st.setProgress(10, false)
	st.incDone(false)
	st.incDone(true)
	if got := st.formatLine('⠋', "analyzing", "1.2s", 80); got != "⠋ analyzing 2/10 packages (1 cached) · 1.2s" {
		t.Errorf("formatLine = %q", got)
	}
	st.setProgress(72, true)
	for range 36 {
		st.incDone(true)
	}
	if got := st.formatLine('⠋', "analyzing", "2.4s", 80); got != "⠋ analyzing 36/72 packages & deps (36 cached) · 2.4s" {
		t.Errorf("formatLine(deps) = %q", got)
	}
	// Narrow terminal must keep visible length below maxWidth so eraseLine stays on one row.
	narrow := st.formatLine('⠋', "analyzing", "2.4s", 35)
	if n := len([]rune(narrow)); n >= 35 {
		t.Errorf("narrow status line has %d runes, want < 35: %q", n, narrow)
	}
}

func TestFlagGroupsCoverAllFlags(t *testing.T) {
	// Ensure no flag falls into the "Other:" section.
	status, out, errOut := gotcha(t, "-h")
	if status != exitClean || errOut != "" {
		t.Fatalf("-h: status=%d stderr=%q", status, errOut)
	}
	if strings.Contains(out, "\nOther:\n") {
		t.Errorf("-h has uncategorized flags under Other:\n%s", out)
	}
}

func TestExplainRace(t *testing.T) {
	module(t, map[string]string{"demo.go": `package demo
func Read() int {
 var n int
 go func(){ n++ }()
 return n
}
func Joined() int {
 var n int
 done := make(chan struct{})
 go func(){ n++; close(done) }()
 <-done
 return n
}
`})
	for _, tc := range []struct{ at, want string }{
		{"demo.go:4", "potential race"},
		{"demo.go:5", "other access at"},
		{"demo.go:10", "analysis assumes an order"},
		{"demo.go:1", "no goroutine race decision recorded"},
	} {
		status, out, errOut := gotcha(t, "-format=json", "-explain-race", tc.at, ".")
		if status != exitFindings || !json.Valid([]byte(out)) || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: status %d, stderr %q", tc.at, status, errOut)
		}
	}
	if status, _, _ := gotcha(t, "-explain-race", "demo.go:0"); status != exitError {
		t.Errorf("invalid line: status %d", status)
	}
}

func TestExplainRacePaths(t *testing.T) {
	const src = "package demo\nfunc Read() int {var n int;go func(){n++}();return n}\n"
	for _, kind := range []string{"directory", "file", "cgo"} {
		t.Run(kind, func(t *testing.T) {
			dir := module(t, map[string]string{"demo.go": src})
			at := "demo.go:2"
			switch kind {
			case "directory":
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(dir, link); err != nil {
					t.Skip(err)
				}
				t.Chdir(link)
			case "file":
				if err := os.Rename("demo.go", "source"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("source", "demo.go"); err != nil {
					t.Skip(err)
				}
			case "cgo":
				if out, err := exec.Command("go", "env", "CGO_ENABLED").Output(); err != nil || strings.TrimSpace(string(out)) != "1" {
					t.Skip("needs cgo")
				}
				if err := os.WriteFile("demo.go", []byte(strings.Replace(src, "package demo", "package demo\nimport \"C\"", 1)), 0644); err != nil {
					t.Fatal(err)
				}
				at = "demo.go:3"
			}
			status, _, trace := gotcha(t, "-explain-race", at, ".")
			if status != exitFindings || !strings.Contains(trace, "potential race") {
				t.Fatalf("%d %s", status, trace)
			}
		})
	}
}

func TestExplainRaceSelection(t *testing.T) {
	module(t, map[string]string{"demo.go": demo, "other/other.go": "package other\n"})
	for _, args := range [][]string{{"-explain-race="}, {"-explain-race=missing.go:1"}, {"-explain-race=demo.go:1", "-disable=races"}, {"-explain-race=demo.go:1", "-serve"}} {
		if status, _, msg := gotcha(t, args...); status != exitError {
			t.Errorf("%v: %d %s", args, status, msg)
		}
	}
	if _, _, msg := gotcha(t, "-explain-race=other/other.go:1", "."); !strings.Contains(msg, "file not analyzed") {
		t.Error(msg)
	}
	line := strings.Count(strings.Split(demo, "return n + s.n")[0], "\n") + 1
	if _, _, msg := gotcha(t, "-explain-race=demo.go:"+strconv.Itoa(line), "."); !strings.Contains(msg, "Store.n: inferred") {
		t.Error(msg)
	}
}

func TestExplainTimerStore(t *testing.T) {
	module(t, map[string]string{"demo.go": `package demo
import "time"
type S struct { timer *time.Timer }
func (s *S) Start() {
 s.timer = time.AfterFunc(time.Millisecond, func(){ s.timer.Stop() })
}
`})
	status, _, msg := gotcha(t, "-explain-race=demo.go:5", ".")
	if status != exitFindings || !strings.Contains(msg, "goroutine-race candidate") {
		t.Fatalf("%d %s", status, msg)
	}
}

// The CLI releases type information before analyzing dependencies for facts.
// A private launcher's single caller must still decide the exported access.
func TestLaunchGuardDependency(t *testing.T) {
	module(t, map[string]string{
		"dep/dep.go": `package dep
func Start(n *int) { start(n, true) }
func start(n *int, enabled bool) {
	go func() { if enabled { *n = 1 } }()
}
func Skip(n *int) { skip(n, false) }
func skip(n *int, enabled bool) {
	go func() { if enabled { *n = 1 } }()
}
`,
		"root/root.go": `package root
import "example.com/demo/dep"
func Race() int { var n int; dep.Start(&n); return n }
func Safe() int { var n int; dep.Skip(&n); return n }
`,
	})
	for _, pattern := range []string{"./root", "./..."} {
		status, out, errOut := gotcha(t, "-cache=false", "-enable=goroutine-race", pattern)
		if status != exitFindings || !strings.Contains(out, "root.go:3:") || strings.Contains(out, "root.go:4:") {
			t.Fatalf("%s: status=%d out=%q err=%q", pattern, status, out, errOut)
		}
	}
}

func TestAppendDependency(t *testing.T) {
	module(t, map[string]string{
		"dep/dep.go": `package dep
func Add(s []int) []int { return append(s, 1, 2) }
func At(s []int) { _ = append(s[1:2], 9) }
func Array(p *[4]int) { _ = append(p[:2], 3) }
func New() *[4]int {
 p:=new([4]int)
 go Array(p)
 return p
}
`,
		"root/root.go": `package root
import "example.com/demo/dep"
func Race() int {
 s:=make([]int, 4)
 go dep.Add(s[:1])
 return s[2]
}
func Safe() int {
 s:=make([]int, 4)
 go dep.Add(s[:1:2])
 return s[2]
}
func Reslice() int {
 s:=make([]int,4)
 go dep.At(s)
 return s[2]
}
func Array() int {
 p:=new([4]int)
 go dep.Array(p)
 return p[2]
}
func Returned() int {
 p:=dep.New()
 return p[2]
}
`,
	})
	cache := t.TempDir()
	for _, pattern := range []string{"./root", "./...", "./root"} {
		status, out, errOut := gotcha(t, "-enable=goroutine-race", "-cache-dir="+cache, pattern)
		if status != exitFindings || strings.Contains(out, "root.go:11:") {
			t.Fatalf("%s: status=%d out=%q err=%q", pattern, status, out, errOut)
		}
		for _, line := range []string{"6", "16", "21", "25"} {
			if !strings.Contains(out, "root.go:"+line+":") {
				t.Errorf("%s: missing race on line %s in %q", pattern, line, out)
			}
		}
	}
}

func TestPoolPutDependency(t *testing.T) {
	module(t, map[string]string{
		"dep/dep.go": `package dep

import (
	"bytes"
	"sync"
)

var (
	bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}
	msgPool = sync.Pool{New: func() any { return new(Msg) }}
)

type Msg struct{ ID int }

func GetBuf() *bytes.Buffer { return bufPool.Get().(*bytes.Buffer) }
func PutBuf(b *bytes.Buffer) {
	if b == nil {
		return
	}
	b.Reset()
	bufPool.Put(b)
}
func GetMsg() *Msg { return msgPool.Get().(*Msg) }
func (m *Msg) Release() {
	if m == nil {
		return
	}
	msgPool.Put(m)
}
`,
		"root/root.go": `package root

import "example.com/demo/dep"

func UseAfterRelease() int {
	m := dep.GetMsg()
	m.Release()
	return m.ID
}

func DeferReturnBuf() []byte {
	b := dep.GetBuf()
	defer dep.PutBuf(b)
	b.WriteString("ok")
	return b.Bytes()
}

func SafeCopyBuf() []byte {
	b := dep.GetBuf()
	defer dep.PutBuf(b)
	b.WriteString("ok")
	return append([]byte(nil), b.Bytes()...)
}
`,
	})
	cache := t.TempDir()
	for _, pattern := range []string{"./root", "./...", "./root"} {
		status, out, errOut := gotcha(t, "-enable=pool-use-after-put", "-cache-dir="+cache, pattern)
		if status != exitFindings || strings.Contains(out, "root.go:22:") {
			t.Fatalf("%s: status=%d out=%q err=%q", pattern, status, out, errOut)
		}
		for _, line := range []string{"8", "15"} {
			if !strings.Contains(out, "root.go:"+line+":") {
				t.Errorf("%s: missing pool-use-after-put on line %s in %q", pattern, line, out)
			}
		}
	}
}

func TestTruncatedFactExplain(t *testing.T) {
	var fields strings.Builder
	var writes strings.Builder
	for i := range 50 {
		fmt.Fprintf(&fields, "\tF%d int\n", i)
		fmt.Fprintf(&writes, "\tb.F%d = %d\n", i, i)
	}
	module(t, map[string]string{
		"dep/dep.go": fmt.Sprintf("package dep\ntype Big struct {\n%s}\nfunc Touch(b *Big) {\n%s}\n", fields.String(), writes.String()),
		"root/root.go": `package root

import "example.com/demo/dep"

func Run() int {
	var b dep.Big
	go dep.Touch(&b)
	return b.F49
}
`,
	})
	status, _, errOut := gotcha(t, "-enable=goroutine-race", "-explain-race=root/root.go:7", "./root")
	if status != exitClean {
		t.Fatalf("status=%d, want %d; err=%q", status, exitClean, errOut)
	}
	if !strings.Contains(errOut, "imported package fact was truncated") {
		t.Errorf("expected truncated fact explanation on stderr, got %q", errOut)
	}
}

func TestExplainRaceExtendedChecks(t *testing.T) {
	module(t, map[string]string{
		"demo.go": `package demo

import (
	"sync"
	"sync/atomic"
)

var (
	flag int64
	done = make(chan struct{})
)

func AtomicWriter() {
	atomic.StoreInt64(&flag, 1)
	close(done)
}

func PlainReadAfterSignal() int64 {
	<-done
	return flag
}

func PlainReadRacy() int64 {
	return flag
}

var slicePool = sync.Pool{New: func() any { b := make([]byte, 8); return &b }}

func PoolDetached() []byte {
	bp := slicePool.Get().(*[]byte)
	b := *bp
	*bp = nil
	defer slicePool.Put(bp)
	return b
}

func PoolRacy() []byte {
	bp := slicePool.Get().(*[]byte)
	b := *bp
	defer slicePool.Put(bp)
	return b
}

type item struct{ v int }
type store struct {
	mu    sync.Mutex
	items map[string]*item
}

func (s *store) Set(k string, v int) {
	s.mu.Lock()
	s.items[k].v = v
	s.mu.Unlock()
}

func (s *store) Take(k string) int {
	s.mu.Lock()
	it := s.items[k]
	delete(s.items, k)
	s.mu.Unlock()
	return it.v
}
`,
	})
	cases := []struct {
		name      string
		flags     []string
		at        string
		want      string
		forbid    string
		wantFound bool
	}{
		{"atomic-signal", []string{"-enable=all"}, "demo.go:20", "mixed-atomic-access: flag silent (preceding signal)", "reported", false},
		{"atomic-report", []string{"-enable=all"}, "demo.go:24", "mixed-atomic-access: flag reported", "silent", true},
		{"pool-detached", []string{"-enable=all"}, "demo.go:34", "pool-use-after-put: silent (detached or caller-owned slice)", "reported", false},
		{"pool-report", []string{"-enable=all"}, "demo.go:41", "pool-use-after-put: pooled object reported", "silent", true},
		{"protected-take", []string{"-enable=all"}, "demo.go:61", "protected-data: demo.item.v silent (reference removed from container)", "reported", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string{}, tc.flags...), "-format=json", "-explain-race="+tc.at, ".")
			status, _, errOut := gotcha(t, args...)
			if !strings.Contains(errOut, tc.want) {
				t.Errorf("stderr = %q, want substring %q", errOut, tc.want)
			}
			if tc.forbid != "" && strings.Contains(errOut, tc.forbid) {
				t.Errorf("stderr = %q, must not contain %q", errOut, tc.forbid)
			}
			if tc.wantFound && status == exitClean {
				t.Errorf("expected finding for %s, got clean exit", tc.name)
			}
		})
	}
}

func TestExplainRaceRefinedTruncation(t *testing.T) {
	makeSrc := func(n int) string {
		var fields, writes strings.Builder
		for i := range n {
			fmt.Fprintf(&fields, "\tF%d int\n", i)
			fmt.Fprintf(&writes, "\tb.F%d = %d\n", i, i)
		}
		return fmt.Sprintf("package demo\ntype Big struct {\n%s}\nfunc touch(b *Big) {\n%s}\nfunc Start(b *Big) int {\n\tgo touch(b)\n\treturn b.F%d\n}\n",
			fields.String(), writes.String(), n-1)
	}
	t.Run("recovered", func(t *testing.T) {
		module(t, map[string]string{"demo.go": makeSrc(250)})
		// Line of the 201st write inside touch (250 fields + header lines):
		// locate "b.F200 = 200" line number.
		data, err := os.ReadFile("demo.go")
		if err != nil {
			t.Fatal(err)
		}
		line := 0
		for i, l := range strings.Split(string(data), "\n") {
			if strings.Contains(l, "go touch(b)") {
				line = i + 1
				break
			}
		}
		if line == 0 {
			t.Fatal("could not find go touch(b) line")
		}
		_, _, errOut := gotcha(t, "-enable=goroutine-race", fmt.Sprintf("-explain-race=demo.go:%d", line), ".")
		if !strings.Contains(errOut, "summary refined after access limit reached") {
			t.Errorf("expected refined message, got %q", errOut)
		}
	})
	t.Run("still-truncated", func(t *testing.T) {
		module(t, map[string]string{"demo.go": makeSrc(900)})
		data, err := os.ReadFile("demo.go")
		if err != nil {
			t.Fatal(err)
		}
		line := 0
		for i, l := range strings.Split(string(data), "\n") {
			if strings.Contains(l, "go touch(b)") {
				line = i + 1
				break
			}
		}
		if line == 0 {
			t.Fatal("could not find go touch(b) line")
		}
		_, _, errOut := gotcha(t, "-enable=goroutine-race", fmt.Sprintf("-explain-race=demo.go:%d", line), ".")
		if !strings.Contains(errOut, "summary truncated: access limit reached") {
			t.Errorf("expected still-truncated message, got %q", errOut)
		}
	})
}

func TestGenericStructTypeParamNoPanic(t *testing.T) {
	t.Run("locks-all", func(t *testing.T) {
		module(t, map[string]string{
			"demo.go": `package demo

import (
	"net/http"
	"unsafe"
)

type box struct {
	x int
	y int
}

func makeGeneric[T ~struct {
	x int
	y int
}](m map[T]bool, a, b int) bool {
	v := T{x: a, y: b}
	_ = unsafe.Pointer(&v)
	return m[v]
}

func Serve(w http.ResponseWriter, r *http.Request) {
	m := map[box]bool{}
	if makeGeneric(m, 1, 2) {
		w.WriteHeader(http.StatusOK)
	}
}
`,
		})
		status, _, errOut := gotcha(t, "-enable=all", "-format=json", ".")
		if status == exitError {
			t.Fatalf("gotcha errored on generic struct constraint: %s", errOut)
		}
	})
	t.Run("reach-guard", func(t *testing.T) {
		module(t, map[string]string{
			"demo.go": `package demo

import "net/http"

var ready bool

type box struct{ x int }

func Make[T ~struct{ x int }](p *T) {
	if !ready {
		*p = T{x: 1}
		ready = true
	}
}

var g box

func Serve(w http.ResponseWriter, r *http.Request) { Make(&g) }
`,
		})
		for _, args := range [][]string{{"-format=json", "."}, {"-enable=all", "-format=json", "."}} {
			status, _, errOut := gotcha(t, args...)
			if status == exitError {
				t.Fatalf("gotcha %v errored on generic struct constraint: %s", args, errOut)
			}
		}
	})
}
