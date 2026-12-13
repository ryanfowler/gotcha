package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/report"
)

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
	status, out, errOut := gotcha(t, "check", "./...")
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
	if _, out, _ := gotcha(t, "check"); strings.Contains(out, "mixed-atomic-access") {
		t.Errorf("an opt-in rule runs by default:\n%s", out)
	}
	status, out, errOut := gotcha(t, "check", "-enable=races,mixed-atomic-access")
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
	if status, out, errOut := gotcha(t, "check"); status != exitClean || out != "" {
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
	if status, out, errOut := gotcha(t, "check", "."); status != exitClean || out != "" {
		t.Fatalf("status = %d, output = %q, stderr = %q; want clean run with inline ignore", status, out, errOut)
	}
	basePath := filepath.Join(dir, "base.json")
	if status, _, errOut := gotcha(t, "check", "-write-baseline="+basePath, "."); status != exitClean {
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

	status, out, _ := gotcha(t, "check", "-format=json", ".")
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
	status, out, _ = gotcha(t, "check", "-format=sarif", "-out="+sarif, "-export-ui-data="+ui, ".")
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

func TestCheckModulesAndTuning(t *testing.T) {
	module(t, map[string]string{"demo.go": demo})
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
		status, out, errOut := gotcha(t, append(append([]string{"check"}, tc.args...), ".")...)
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
	if _, out, _ := gotcha(t, "check", "-enable=unsafe", "."); strings.Contains(out, "demo_test.go") {
		t.Errorf("test files must not be analyzed by default:\n%s", out)
	}
	_, out, _ := gotcha(t, "check", "-enable=unsafe", "-include-tests", ".")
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
	status, out, errOut := gotcha(t, "check", "-enable=locks", "-include-tests", ".")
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
		status, out, errOut := gotcha(t, "check", "-format=json", "-export-ui-data="+ui, ".")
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
	status, out, errOut := gotcha(t, "check", "-format=json", "./b", "./a")
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || status != exitFindings {
		t.Fatalf("status %d, error %v: %s%s", status, err, out, errOut)
	}
	if rep.Root != dir || len(rep.Findings) != 4 {
		t.Errorf("root = %q with %d findings; want %q with 4", rep.Root, len(rep.Findings), dir)
	}
	// The text output names the files from the working directory.
	t.Chdir(filepath.Join(dir, "b"))
	if _, out, _ := gotcha(t, "check", "."); !strings.HasPrefix(out, "demo.go:22:81: ") {
		t.Errorf("want paths relative to the working directory:\n%s", out)
	}
	t.Chdir(dir)
	data := filepath.Join(t.TempDir(), "ws.json")
	if status, _, errOut := gotcha(t, "check", "-write-baseline="+data, "./a", "./b"); status != exitClean {
		t.Fatalf("write-baseline: status = %d: %s", status, errOut)
	}
	if text, _ := os.ReadFile(data); strings.Contains(string(text), dir) || !strings.Contains(string(text), `"b/demo.go"`) {
		t.Errorf("the baseline must name files relative to the workspace:\n%s", text)
	}

	checkout()
	for _, patterns := range [][]string{{"./a", "./b"}, {"./b", "./a"}, {"./b"}} {
		if status, out, errOut := gotcha(t, append([]string{"check", "-baseline=" + data}, patterns...)...); status != exitClean {
			t.Errorf("%v in a second checkout: status = %d\n%s%s", patterns, status, out, errOut)
		}
	}
}

// TestBaseline checks that a baseline hides the old findings after an
// edit moves them, and that it does not hide new findings.
func TestBaseline(t *testing.T) {
	dir := module(t, map[string]string{"demo.go": demo})
	baseline := filepath.Join(dir, "baseline.json")

	status, out, errOut := gotcha(t, "check", "-write-baseline="+baseline, ".")
	if status != exitClean || out != "" {
		t.Fatalf("write-baseline: status = %d, output = %q, stderr = %q", status, out, errOut)
	}
	if status, out, _ := gotcha(t, "check", "-baseline="+baseline, "."); status != exitClean || out != "" {
		t.Fatalf("with the baseline: status = %d, output:\n%s", status, out)
	}

	// A new baseline that is made with the old one holds all the
	// findings, not only the new ones.
	status, _, errOut = gotcha(t, "check", "-baseline="+baseline, "-write-baseline="+baseline, ".")
	if status != exitClean || !strings.Contains(errOut, "wrote 2 findings") {
		t.Fatalf("baseline and write-baseline: status = %d, stderr = %q", status, errOut)
	}
	if status, out, _ := gotcha(t, "check", "-baseline="+baseline, "."); status != exitClean {
		t.Fatalf("the new baseline lost findings:\n%s", out)
	}
	// The UI data keeps the findings that the new baseline accepts.
	ui := filepath.Join(dir, "ui.json")
	if status, _, errOut := gotcha(t, "check", "-write-baseline="+filepath.Join(dir, "b2.json"), "-export-ui-data="+ui, "."); status != exitClean {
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
	if status, out, _ := gotcha(t, "check", "."); status != exitFindings || !strings.Contains(out, "demo.go:32:81") {
		t.Fatalf("without the baseline, the finding must be at line 32; status %d:\n%s", status, out)
	}
	if status, out, _ := gotcha(t, "check", "-baseline="+baseline, "."); status != exitClean || out != "" {
		t.Errorf("findings that moved by 10 lines must stay hidden; status %d:\n%s", status, out)
	}

	// A new finding in another function is reported, alone.
	added := moved + "\nfunc Bad2(p *int) *int {\n\tu := uintptr(unsafe.Pointer(p))\n\tpause()\n\treturn (*int)(unsafe.Pointer(u))\n}\n"
	if err := os.WriteFile(source, []byte(added), 0o644); err != nil {
		t.Fatal(err)
	}
	status, out, _ = gotcha(t, "check", "-baseline="+baseline, ".")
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
		"no command":            {},
		"unknown command":       {"frobnicate"},
		"unknown flag":          {"check", "-nope"},
		"unknown format":        {"check", "-format=xml", "."},
		"unknown module":        {"check", "-enable=lock", "."},
		"nothing enabled":       {"check", "-disable=locks,unsafe,races", "."},
		"bad ratio":             {"check", "-dominance-ratio=0.3", "."},
		"bad min-accesses":      {"check", "-min-accesses=0", "."},
		"ratio is not a number": {"check", "-dominance-ratio=NaN", "."},
		"flag after package":    {"check", ".", "-format=json"},
		"type error":            {"check", "./broken"},
		"no such package":       {"check", "./missing"},
		"missing baseline":      {"check", "-baseline=" + filepath.Join(dir, "none.json"), "."},
		"broken baseline":       {"check", "-baseline=" + filepath.Join(dir, "bad.json"), "."},
		"unwritable output":     {"check", "-out=" + filepath.Join(dir, "no", "such", "dir", "out.txt"), "."},
	} {
		if status, _, errOut := gotcha(t, args...); status != exitError || errOut == "" {
			t.Errorf("%s: status = %d, stderr = %q; want status %d and a message", name, status, errOut, exitError)
		}
	}
}

// A wrong flag value is reported before the packages load.
func TestFlagErrorsFirst(t *testing.T) {
	module(t, map[string]string{"demo.go": demo})
	_, _, errOut := gotcha(t, "check", "-enable=nope", "./missing")
	if !strings.Contains(errOut, `"nope"`) || strings.Contains(errOut, "missing") {
		t.Errorf("want only the error about the flag, got %q", errOut)
	}
	if _, _, errOut := gotcha(t, "check", ".", "-format=json"); !strings.Contains(errOut, "before the packages") || strings.Contains(errOut, "-: ") {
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
	if status, out, _ := gotcha(t, "help"); status != exitClean || !strings.Contains(out, "gotcha check") {
		t.Errorf("help: status = %d, output = %q", status, out)
	}
	if status, _, errOut := gotcha(t, "check", "-h"); status != exitClean || !strings.Contains(errOut, "-baseline") {
		t.Errorf("check -h: status = %d, stderr = %q", status, errOut)
	}
}

// TestSelfCheck runs gotcha on its own source. The repository must
// have no findings.
func TestSelfCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("loads and analyzes the whole module")
	}
	t.Chdir(filepath.Join("..", ".."))
	if status, out, errOut := gotcha(t, "check", "./..."); status != exitClean {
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
	if status, _, errOut := gotcha(t, "check", "-out="+os.DevNull, "-export-ui-data="+ui, "."); status != exitFindings {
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
		"from a file":      {"serve", "-port=0", "-from-json=" + ui},
		"from an analysis": {"serve", "-port=0", "-enable=unsafe", "."},
		// The server shows the packages that compile.
		"with broken packages": {"serve", "-port=0", "-enable=unsafe", "./..."},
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
	if status, _, errOut := gotcha(t, "serve", "-from-json="+filepath.Join(dir, "none.json")); status != exitError || errOut == "" {
		t.Errorf("a missing file: status = %d, stderr = %q", status, errOut)
	}
	if status, _, errOut := gotcha(t, "serve", "-port=0", "./broken", "./user"); status != exitError || !strings.Contains(errOut, "undefined") {
		t.Errorf("only broken packages: status = %d, stderr = %q", status, errOut)
	}
	if status, _, errOut := gotcha(t, "serve", "-port=70000", "-from-json="+ui); status != exitError || errOut == "" {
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
