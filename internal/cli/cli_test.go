package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestMain(m *testing.M) {
	os.Exit(clitest.Main(m))
}

const cleanCode = "package demo\n\nfunc OK() int { return 1 }\n"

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

func Bad() byte {
	b := unsafe.Slice(unsafe.StringData("text"), 4)
	pause()
	b[0] = 'x'
	return b[0]
}
`

// write writes content to path with mode 0644, failing the test on error.

func TestCheckText(t *testing.T) {
	clitest.Module(t, map[string]string{"demo.go": demo})
	status, out, errOut := clitest.Run(t, "./...")
	if status != cli.ExitFindings {
		t.Fatalf("status = %d, want %d; stderr: %s", status, cli.ExitFindings, errOut)
	}
	for _, want := range []string{
		"demo.go:22:81: warning: field Store.n is read without holding Store.mu",
		"[unlocked-field-access]",
		"demo.go:29:3: error: write to a byte slice that shares the memory of a string",
		"\tdemo.go:27:19: byte slice made from a string",
		"\timpact: proven | crash | library\n",
		"\tsymbol: Bad\n",
		"\twhy: ",
		"\tif: ",
		"\tfix: Copy the string to a new byte slice before you change it.",
		"summary: 2 findings (1 error, 1 warning) in 1 file | 1 proven\n",
		"rules: 1 readonly-mutation, 1 unlocked-field-access\n",
		`hints: "gotcha explain <rule>" for details | "//gotcha:ignore <rule> <reason>" to suppress a false positive`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not contain %q:\n%s", want, out)
		}
	}
	// Errors come before warnings so critical issues appear early when truncated.
	if strings.Index(out, "demo.go:29:3: error:") > strings.Index(out, "demo.go:22:81: warning:") {
		t.Errorf("want error before warning in text output:\n%s", out)
	}
}

// The pretty format shows the source lines and a summary. Output that
// is not to a terminal has the text format and no colors.
func TestCheckPretty(t *testing.T) {
	clitest.Module(t, map[string]string{"demo.go": demo})
	status, out, errOut := clitest.Run(t, "--format=pretty", "./...")
	if status != cli.ExitFindings {
		t.Fatalf("status = %d, want %d; stderr: %s", status, cli.ExitFindings, errOut)
	}
	for _, want := range []string{
		"error: write to a byte slice that shares the memory of a string; copy the string",
		"  demo.go:29:3 in Bad\n  proven · crash in library code\n",
		"warning: Store.n is read after Store.mu was released [unlocked-field-access]\n",
		"  28 │ pause()\n",
		"     │      ~~~~~~~~~~~~ byte slice made from a string\n",
		"4 read without Store.mu\n",
		"  fix  Copy the string to a new byte slice before you change it.",
		"✖ 2 findings (1 error, 1 warning) in 1 file · 1 proven · 1 package",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not contain %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") || errOut != "" {
		t.Errorf("colors or a status line without a terminal: stdout %q, stderr %q", out, errOut)
	}
	if _, out, _ := clitest.Run(t, "--format=pretty", "--color=always", "./..."); !strings.Contains(out, "\x1b[1;31merror:\x1b[0m") {
		t.Errorf("--color=always gives no colors:\n%q", out)
	}

	// A baseline accepts the findings; the summary counts them.
	if status, _, errOut := clitest.Run(t, "--write-baseline=base.json", "./..."); status != cli.ExitClean {
		t.Fatalf("write-baseline: status = %d; stderr: %s", status, errOut)
	}
	status, out, _ = clitest.Run(t, "--format=pretty", "--baseline=base.json", "./...")
	if status != cli.ExitClean || !strings.Contains(out, "✔ no findings · 1 package") || !strings.Contains(out, "not shown: 2 findings accepted by the baseline") {
		t.Errorf("with a baseline: status = %d, output:\n%s", status, out)
	}
}

// TestCheckRaces checks a package that has data races and no mutex.
func TestCheckRaces(t *testing.T) {
	clitest.Module(t, map[string]string{"race.go": `package race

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
	if _, out, _ := clitest.Run(t); strings.Contains(out, "mixed-atomic-access") {
		t.Errorf("an opt-in rule runs by default:\n%s", out)
	}
	status, out, errOut := clitest.Run(t, "--enable=races,mixed-atomic-access")
	if status != cli.ExitFindings {
		t.Fatalf("status = %d, want %d; stderr: %s", status, cli.ExitFindings, errOut)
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
	clitest.Module(t, map[string]string{"ok.go": "package ok\n\nfunc F() int { return 1 }\n"})
	if status, out, errOut := clitest.Run(t); status != cli.ExitClean || out != "" {
		t.Errorf("status = %d, output = %q, stderr = %q; want a clean run", status, out, errOut)
	}
}

func TestCheckInlineIgnore(t *testing.T) {
	dir := clitest.Module(t, map[string]string{"race.go": `package race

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
	if status, out, errOut := clitest.Run(t, "."); status != cli.ExitClean || out != "" {
		t.Fatalf("status = %d, output = %q, stderr = %q; want clean run with inline ignore", status, out, errOut)
	}
	basePath := filepath.Join(dir, "base.json")
	if status, _, errOut := clitest.Run(t, "--write-baseline="+basePath, "."); status != cli.ExitClean {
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
	dir := clitest.Module(t, map[string]string{"demo.go": demo})

	status, out, _ := clitest.Run(t, "--format=json", ".")
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("the JSON output does not parse: %v\n%s", err, out)
	}
	if status != cli.ExitFindings || rep.Summary.Total != 2 || len(rep.Findings) != 2 || len(rep.LockMatrices) != 0 {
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
	status, out, _ = clitest.Run(t, "--format=sarif", "--out="+sarif, "--export-ui-data="+ui, ".")
	if status != cli.ExitFindings || out != "" {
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
// goroutine uses the same object. The deadlock of one goroutine does not.
func TestConfidence(t *testing.T) {
	code, _, _ := strings.Cut(strings.Replace(demo, `"unsafe"`, "", 1), "func pause()")
	clitest.Module(t, map[string]string{"demo.go": code + `
type Box struct{ mu sync.Mutex }

func (b *Box) Twice() {
	b.mu.Lock()
	b.mu.Lock()
	b.mu.Unlock()
}
`})

	_, out, _ := clitest.Run(t, "--format=json", ".")
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{report.RuleUnlockedFieldAccess: report.ConfidenceLikely, report.RuleSelfDeadlock: report.ConfidenceProven}
	for _, f := range rep.Findings {
		if f.Confidence != want[f.Rule] || (f.Confidence == report.ConfidenceLikely) != (len(f.Assumptions) > 0) {
			t.Errorf("%s: confidence %q with the assumptions %q", f.Rule, f.Confidence, f.Assumptions)
		}
		if f.Consequence == "" || f.Exposure == "" || f.Trigger == "" {
			t.Errorf("%s: incomplete impact: %+v", f.Rule, f.Impact)
		}
	}
	if rep.Summary.ByConfidence[report.ConfidenceLikely] != 1 || rep.Summary.ByConsequence[report.ConsequenceDeadlock] != 1 {
		t.Errorf("summary: %+v", rep.Summary)
	}

	_, out, _ = clitest.Run(t, "--format=sarif", ".")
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

	_, out, _ = clitest.Run(t, "--format=pretty", "--confidence=proven", ".")
	for _, text := range []string{"  proven · deadlock in library code\n", "  why  ", "not shown: 1 finding without proof"} {
		if !strings.Contains(out, text) {
			t.Errorf("the output does not contain %q:\n%s", text, out)
		}
	}
	if strings.Contains(out, report.RuleUnlockedFieldAccess) {
		t.Errorf("--confidence=proven shows a likely finding:\n%s", out)
	}

	_, out, _ = clitest.Run(t, "--format=text", "--confidence=proven", ".")
	for _, text := range []string{
		"\timpact: proven | deadlock | library\n",
		"\twhy: ",
		"not shown: 1 finding without proof\n",
	} {
		if !strings.Contains(out, text) {
			t.Errorf("text output does not contain %q:\n%s", text, out)
		}
	}
	if strings.Contains(out, report.RuleUnlockedFieldAccess) {
		t.Errorf("--confidence=proven in text format shows a likely finding:\n%s", out)
	}

	// The file sets the default, and the flag replaces it.
	clitest.Write(t, ".gotcha.json", `{"confidence": "proven"}`)
	for _, tt := range []struct {
		args   []string
		likely bool
	}{{[]string{"."}, false}, {[]string{"--confidence=likely", "."}, true}} {
		if _, out, _ := clitest.Run(t, tt.args...); strings.Contains(out, report.RuleUnlockedFieldAccess) != tt.likely {
			t.Errorf("gotcha %v with a configuration file:\n%s", tt.args, out)
		}
	}
	if status, _, errOut := clitest.Run(t, "--confidence=sure", "."); status != cli.ExitError || !strings.Contains(errOut, `unknown confidence "sure"`) {
		t.Errorf("--confidence=sure: status %d, %q", status, errOut)
	}
}

func TestCheckModulesAndTuning(t *testing.T) {
	// Peek writes the field after it releases the lock. Not every write holds the
	// lock, so only the statistics show the guard, and the tuning has an effect.
	clitest.Module(t, map[string]string{"demo.go": strings.Replace(demo, "s.mu.Lock(); n := s.n; s.mu.Unlock(); return n + s.n",
		"s.mu.Lock(); n := s.n; s.mu.Unlock(); s.n = n + 1; return n", 1)})
	for _, tc := range []struct {
		args       []string
		want       int
		in, absent string
	}{
		{[]string{"--disable=unsafe"}, cli.ExitFindings, "unlocked-field-access", "readonly-mutation"},
		{[]string{"--enable=unsafe"}, cli.ExitFindings, "readonly-mutation", "unlocked-field-access"},
		{[]string{"--enable=locks", "--disable=unlocked-field-access"}, cli.ExitClean, "", "unlocked-field-access"},
		{[]string{"--enable=races"}, cli.ExitClean, "", "unlocked-field-access"},
		{[]string{"--disable=readonly-mutation"}, cli.ExitFindings, "unlocked-field-access", "readonly-mutation"},
		// Six accesses are not enough for a guard that needs seven.
		{[]string{"--enable=locks", "--min-accesses=7"}, cli.ExitClean, "", "unlocked-field-access"},
		// Five of six accesses hold the lock: 83%.
		{[]string{"--enable=locks", "--dominance-ratio=0.9"}, cli.ExitClean, "", "unlocked-field-access"},
	} {
		status, out, errOut := clitest.Run(t, append(tc.args, ".")...)
		if status != tc.want {
			t.Errorf("%v: status = %d, want %d; stderr: %s", tc.args, status, tc.want, errOut)
		}
		if !strings.Contains(out, tc.in) || (tc.absent != "" && strings.Contains(out, tc.absent)) {
			t.Errorf("%v: want %q and not %q in:\n%s", tc.args, tc.in, tc.absent, out)
		}
	}
}

func TestCheckIncludeTests(t *testing.T) {
	clitest.Module(t, map[string]string{
		"demo.go":      demo,
		"demo_test.go": "package demo\n\nimport \"unsafe\"\n\nfunc bad2(s string) {\n\tb := unsafe.Slice(unsafe.StringData(s), len(s))\n\tb[0] = 'x'\n}\n\nfunc misaligned() *int {\n\tvar buf [16]byte\n\treturn *(**int)(unsafe.Add(unsafe.Pointer(&buf[0]), 1))\n}\n",
	})
	if _, out, _ := clitest.Run(t, "--enable=unsafe", "."); strings.Contains(out, "demo_test.go") {
		t.Errorf("test files must not be analyzed by default:\n%s", out)
	}
	_, out, _ := clitest.Run(t, "--enable=unsafe", "--include-tests", ".")
	for _, want := range []string{"demo_test.go:7:", "demo_test.go:12:"} {
		if !strings.Contains(out, want) {
			t.Errorf("want a finding at %s\n%s", want, out)
		}
	}
	// The package is analyzed alone and with its tests. Each finding
	// must appear once.
	if n := strings.Count(out, "demo.go:29:3: error"); n != 1 {
		t.Errorf("the finding in demo.go appears %d times:\n%s", n, out)
	}
}

// With tests, the accesses in the test files change the counts in the
// message of a lock finding. The finding must still appear once.
func TestCheckIncludeTestsLocks(t *testing.T) {
	clitest.Module(t, map[string]string{
		"demo.go": demo,
		"demo_test.go": "package demo\n\nfunc (s *Store) double() { s.mu.Lock(); s.n *= 2; s.mu.Unlock() }\n" +
			"func (s *Store) half() { s.mu.Lock(); s.n /= 2; s.mu.Unlock() }\n",
		"ext_test.go": "package demo_test\n\nimport \"example.com/demo\"\n\nvar _ = demo.Bad\n",
	})
	status, out, errOut := clitest.Run(t, "--enable=locks", "--include-tests", ".")
	if status != cli.ExitFindings || strings.Count(out, "demo.go:22:81: warning") != 1 || strings.Count(out, "[unlocked-field-access]") != 1 {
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
	dir := clitest.Module(t, files)
	ui := filepath.Join(dir, "ui.json")
	var first string
	runs := 6
	if testing.Short() {
		runs = 2
	}
	for i := range runs {
		status, out, errOut := clitest.Run(t, "--cache=false", "--format=json", "--export-ui-data="+ui, ".")
		if status != cli.ExitFindings {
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
		dir := clitest.Module(t, map[string]string{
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
	status, out, errOut := clitest.Run(t, "--format=json", "./b", "./a")
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || status != cli.ExitFindings {
		t.Fatalf("status %d, error %v: %s%s", status, err, out, errOut)
	}
	if rep.Root != dir || len(rep.Findings) != 4 {
		t.Errorf("root = %q with %d findings; want %q with 4", rep.Root, len(rep.Findings), dir)
	}
	// The text output names the files from the working directory.
	t.Chdir(filepath.Join(dir, "b"))
	if _, out, _ := clitest.Run(t, "."); !strings.HasPrefix(out, "demo.go:29:3: ") {
		t.Errorf("want paths relative to the working directory:\n%s", out)
	}
	t.Chdir(dir)
	data := filepath.Join(t.TempDir(), "ws.json")
	if status, _, errOut := clitest.Run(t, "--write-baseline="+data, "./a", "./b"); status != cli.ExitClean {
		t.Fatalf("write-baseline: status = %d: %s", status, errOut)
	}
	if text, _ := os.ReadFile(data); strings.Contains(string(text), dir) || !strings.Contains(string(text), `"b/demo.go"`) {
		t.Errorf("the baseline must name files relative to the workspace:\n%s", text)
	}

	checkout()
	for _, patterns := range [][]string{{"./a", "./b"}, {"./b", "./a"}, {"./b"}} {
		if status, out, errOut := clitest.Run(t, append([]string{"--baseline=" + data}, patterns...)...); status != cli.ExitClean {
			t.Errorf("%v in a second checkout: status = %d\n%s%s", patterns, status, out, errOut)
		}
	}
}

// TestBaseline checks that a baseline hides the old findings after an
// edit moves them, and that it does not hide new findings.
func TestBaseline(t *testing.T) {
	dir := clitest.Module(t, map[string]string{"demo.go": demo})
	baseline := filepath.Join(dir, "baseline.json")

	status, out, errOut := clitest.Run(t, "--write-baseline="+baseline, ".")
	if status != cli.ExitClean || out != "" {
		t.Fatalf("write-baseline: status = %d, output = %q, stderr = %q", status, out, errOut)
	}
	if status, out, _ := clitest.Run(t, "--baseline="+baseline, "."); status != cli.ExitClean || out != "" {
		t.Fatalf("with the baseline: status = %d, output:\n%s", status, out)
	}

	// A new baseline that is made with the old one holds all the
	// findings, not only the new ones.
	status, _, errOut = clitest.Run(t, "--baseline="+baseline, "--write-baseline="+baseline, ".")
	if status != cli.ExitClean || !strings.Contains(errOut, "wrote 2 findings") {
		t.Fatalf("baseline and write-baseline: status = %d, stderr = %q", status, errOut)
	}
	if status, out, _ := clitest.Run(t, "--baseline="+baseline, "."); status != cli.ExitClean {
		t.Fatalf("the new baseline lost findings:\n%s", out)
	}
	// The UI data keeps the findings that the new baseline accepts.
	ui := filepath.Join(dir, "ui.json")
	if status, _, errOut := clitest.Run(t, "--write-baseline="+filepath.Join(dir, "b2.json"), "--export-ui-data="+ui, "."); status != cli.ExitClean {
		t.Fatalf("status = %d: %s", status, errOut)
	}
	var exported report.Report
	if data, err := os.ReadFile(ui); err != nil || json.Unmarshal(data, &exported) != nil || len(exported.Findings) != 2 || exported.LockMatrices[0].Outliers != 1 {
		t.Errorf("UI data with write-baseline: error %v, report %+v", err, exported.Summary)
	}

	// Ten blank lines above the findings.
	moved := strings.Replace(demo, "type Store struct", strings.Repeat("\n", 10)+"type Store struct", 1)
	source := filepath.Join(dir, "demo.go")
	clitest.Write(t, source, moved)
	if status, out, _ := clitest.Run(t, "."); status != cli.ExitFindings || !strings.Contains(out, "demo.go:32:81") {
		t.Fatalf("without the baseline, the finding must be at line 32; status %d:\n%s", status, out)
	}
	if status, out, _ := clitest.Run(t, "--baseline="+baseline, "."); status != cli.ExitClean || out != "" {
		t.Errorf("findings that moved by 10 lines must stay hidden; status %d:\n%s", status, out)
	}

	// A new finding in another function is reported, alone.
	added := moved + "\nfunc Bad2(s string) byte {\n\tb := unsafe.Slice(unsafe.StringData(s), len(s))\n\tpause()\n\tb[0] = 'x'\n\treturn b[0]\n}\n"
	clitest.Write(t, source, added)
	status, out, _ = clitest.Run(t, "--baseline="+baseline, ".")
	if status != cli.ExitFindings || !strings.Contains(out, "demo.go:46:3: error") || strings.Count(out, "[readonly-mutation]") != 1 || strings.Contains(out, "unlocked-field-access") {
		t.Errorf("want only the new finding at line 46; status %d:\n%s", status, out)
	}
}

func TestErrors(t *testing.T) {
	dir := clitest.Module(t, map[string]string{
		"demo.go":       demo,
		"broken/bad.go": "package broken\n\nfunc F() int { return undefined }\n",
		"bad.json":      "{",
	})
	for name, args := range map[string][]string{
		"unknown flag":            {"--nope"},
		"unknown format":          {"--format=xml", "."},
		"unknown color mode":      {"--color=blue", "."},
		"unknown module":          {"--enable=lock", "."},
		"nothing enabled":         {"--disable=locks,unsafe,races,leaks,security", "."},
		"bad ratio":               {"--dominance-ratio=0.3", "."},
		"bad min-accesses":        {"--min-accesses=0", "."},
		"ratio is not a number":   {"--dominance-ratio=NaN", "."},
		"old flag syntax":         {"-format=json", "."},
		"type error":              {"./broken"},
		"baseline with an error":  {"--write-baseline=" + filepath.Join(dir, "new.json"), "./..."},
		"fix with an error":       {"--fix", "./..."},
		"no such package":         {"./missing"},
		"missing baseline":        {"--baseline=" + filepath.Join(dir, "none.json"), "."},
		"broken baseline":         {"--baseline=" + filepath.Join(dir, "bad.json"), "."},
		"unwritable output":       {"--out=" + filepath.Join(dir, "no", "such", "dir", "out.txt"), "."},
		"port without serve":      {"--port=8080", "."},
		"from-json without serve": {"--from-json=" + filepath.Join(dir, "bad.json")},
		"serve with format":       {"--serve", "--format=json", "."},
		"serve with fix":          {"--serve", "--fix", "."},
		"baseline to stdout":      {"--write-baseline=-", "."},
		"UI data to stdout":       {"--export-ui-data=-", "."},
	} {
		if status, _, errOut := clitest.Run(t, args...); status != cli.ExitError || errOut == "" {
			t.Errorf("%s: status = %d, stderr = %q; want status %d and a message", name, status, errOut, cli.ExitError)
		}
	}
}

// A package that does not compile must not hide the findings of the others.
func TestBrokenPackage(t *testing.T) {
	clitest.Module(t, map[string]string{
		"demo.go":       demo,
		"broken/bad.go": "package broken\n\nfunc F() int { return undefined }\n",
		"user/user.go":  "package user\n\nimport \"example.com/demo/broken\"\n\nvar X = broken.F()\n",
		"load/load.go":  "package load\n\nimport _ \"example.com/demo/none\"\n",
		"top/top.go":    "package top\n\nimport _ \"example.com/demo/load\"\n",
	})
	status, out, errOut := clitest.Run(t, "--cache=false", "--format=text", "./...")
	if status != cli.ExitError || !strings.Contains(out, "unlocked-field-access") {
		t.Errorf("status = %d, want %d and the findings of demo.go:\n%s", status, cli.ExitError, out)
	}
	if !strings.Contains(errOut, "not complete") || !strings.Contains(errOut, "example.com/demo/broken") {
		t.Errorf("want an error that names the package, got %q", errOut)
	}
	// The JSON output names each package that is missing, also an importer, with the cause.
	_, out, _ = clitest.Run(t, "--format=json", "./...")
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range rep.Missing {
		got = append(got, m.Package)
		want := "undefined: undefined"
		if m.Package == "example.com/demo/load" || m.Package == "example.com/demo/top" {
			want = "example.com/demo/none"
		}
		if !strings.Contains(m.Error, want) || !strings.Contains(errOut, m.Error) {
			t.Errorf("the error of %s is %q, want %q and a text of stderr", m.Package, m.Error, want)
		}
	}
	if want := []string{"example.com/demo/load", "example.com/demo/top", "example.com/demo/broken", "example.com/demo/user"}; !slices.Equal(got, want) {
		t.Errorf("missing packages %q, want %q", got, want)
	}
	if _, again, _ := clitest.Run(t, "--format=json", "./..."); again != out {
		t.Errorf("the run with the cache gives\n%s\nwant\n%s", again, out)
	}
	if _, out, _ = clitest.Run(t, "--format=json", "."); strings.Contains(out, "missingPackages") {
		t.Errorf("no package is missing, got:\n%s", out)
	}
}

// The errors contain text from the source code. It must not control the terminal.
func TestErrorsArePrintable(t *testing.T) {
	clitest.Module(t, map[string]string{"bad.go": "package bad\n\n//line \x1b[2J.go:1\nvar x int = \"\x1b]0;title\x07\"\n"})
	_, _, errOut := clitest.Run(t, ".")
	if !strings.Contains(errOut, "title") || !strings.Contains(errOut, "\n") || strings.ContainsAny(errOut, "\x1b\x07") {
		t.Errorf("want the error without control characters, got %q", errOut)
	}
}

func TestOutToStdout(t *testing.T) {
	dir := clitest.Module(t, map[string]string{"demo.go": demo})
	_, want, _ := clitest.Run(t, "--format=json", ".")
	if _, got, errOut := clitest.Run(t, "--format=json", "-o", "-", "."); got != want || got == "" {
		t.Errorf("-o -: output %q, want %q; stderr = %q", got, want, errOut)
	}
	if _, err := os.Lstat(filepath.Join(dir, "-")); err == nil {
		t.Error(`gotcha made a file with the name "-"`)
	}
}

// Only the findings about locks are outliers of a lock matrix.
func TestOutliersOfOtherModule(t *testing.T) {
	clitest.Module(t, map[string]string{"a.go": `package demo

import "sync"

type Store struct {
	mu   sync.Mutex
	n    int
	Name string ` + "`json:\"name,omitemty\"`" + `
}

func (s *Store) A() { s.mu.Lock(); s.n++; s.mu.Unlock() }
func (s *Store) B() { s.mu.Lock(); s.n++; s.mu.Unlock() }
func (s *Store) C() { s.mu.Lock(); s.n++; s.mu.Unlock() }
`})
	clitest.Run(t, "--export-ui-data=ui.json", ".")
	data, err := os.ReadFile("ui.json")
	if err != nil {
		t.Fatal(err)
	}
	var rep report.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || len(rep.LockMatrices) != 1 || rep.LockMatrices[0].Outliers != 0 {
		t.Errorf("findings %+v, matrices %+v; want one finding, and a matrix without outliers", rep.Findings, rep.LockMatrices)
	}
}

func TestModuleHint(t *testing.T) {
	clitest.Module(t, map[string]string{
		"a/go.mod":          "module example.com/a\n",
		"b/c/go.mod":        "module example.com/b/c\n",
		"testdata/x/go.mod": "module example.com/x\n",
	})
	_, _, errOut := clitest.Run(t, "./...")
	if want := "each module: a, " + filepath.Join("b", "c"); !strings.Contains(errOut, want) || strings.Contains(errOut, "testdata") {
		t.Errorf("want a hint with %q, got %q", want, errOut)
	}
}

// A wrong flag value is reported before the packages load.
func TestFlagErrorsFirst(t *testing.T) {
	clitest.Module(t, map[string]string{"demo.go": demo})
	_, _, errOut := clitest.Run(t, "--enable=nope", "./missing")
	if !strings.Contains(errOut, `"nope"`) || strings.Contains(errOut, "missing") {
		t.Errorf("want only the error about the flag, got %q", errOut)
	}
}

func TestVersionAndHelp(t *testing.T) {
	if status, out, _ := clitest.Run(t, "version"); status != cli.ExitClean || !strings.HasPrefix(out, "gotcha ") {
		t.Errorf("version: status = %d, output = %q", status, out)
	}
	for _, args := range [][]string{{"help"}, {"-h"}} {
		status, out, errOut := clitest.Run(t, args...)
		if status != cli.ExitClean || !strings.Contains(out, "gotcha [flags] [packages]") || !strings.Contains(out, "--baseline") || !strings.Contains(out, "--serve") || !strings.Contains(out, "Rule selection:") || errOut != "" {
			t.Errorf("%v: status = %d, stdout = %q, stderr = %q", args, status, out, errOut)
		}
	}
	// A wrong flag gives the error and a hint, not the whole help text.
	if _, _, errOut := clitest.Run(t, "--nope"); !strings.Contains(errOut, "--nope") || strings.Count(errOut, "\n") != 1 {
		t.Errorf("--nope: stderr = %q", errOut)
	}
}

// The JSON output has the short title and the kinds of the evidence
// steps, for other tools that show findings.
func TestTitleAndKinds(t *testing.T) {
	clitest.Module(t, map[string]string{"sum.go": `package demo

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
	_, out, errOut := clitest.Run(t, "--format=json", ".")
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
// analysis on a program with many packages. It also runs in short mode, because CI runs this package only in that mode.
func TestSelfCheck(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	if status, out, errOut := clitest.Run(t, "--cache=false", "./..."); status != cli.ExitClean {
		t.Errorf("status = %d\n%s%s", status, out, errOut)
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
	dir := clitest.Module(t, map[string]string{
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

	// --fix cannot be combined with --write-baseline.
	if status, _, errOut := clitest.Run(t, "--fix", "--write-baseline=b.json", "."); status != cli.ExitError || !strings.Contains(errOut, "--write-baseline") {
		t.Fatalf("--fix + --write-baseline: status=%d err=%q", status, errOut)
	}

	// --fix scoped to stats.go via --changed-files fixes all 5 findings and exits 0.
	status, out, errOut := clitest.Run(t, "--enable=mixed-atomic-access", "--changed-files=stats.go", "--fix", ".")
	if status != cli.ExitClean || out != "" {
		t.Fatalf("scoped --fix status = %d, want %d; out=%q stderr=%q", status, cli.ExitClean, out, errOut)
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

	// Running --fix on edge.go and gen.go must leave both completely untouched.
	if status, _, errOut := clitest.Run(t, "--enable=mixed-atomic-access", "--changed-files=edge.go,gen.go", "--fix", "."); status != cli.ExitFindings || strings.Contains(errOut, "applied") {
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
	if status, out, errOut := clitest.Run(t, "--enable=mixed-atomic-access", "--changed-files=stats.go", "."); status != cli.ExitClean || out != "" {
		t.Errorf("after --fix, stats.go should be clean: status=%d out=%q err=%q", status, out, errOut)
	}

	// After --fix modifies a file, remaining findings in JSON and UI data must
	// not keep fixes with stale byte offsets.
	overlapDir := clitest.Module(t, map[string]string{
		"overlap.go": `package overlap

import "sync/atomic"

type C struct{ n, k int64 }

func (c *C) Add() {
	atomic.AddInt64(&c.n, 1)
	atomic.AddInt64(&c.k, 1)
}

func (c *C) Set()       { c.n = c.k }
func (c *C) Get() int64 { return c.n }
`,
	})
	uiPath := filepath.Join(overlapDir, "ui.json")
	status, out, errOut = clitest.Run(t, "--enable=mixed-atomic-access", "--fix", "--format=json", "--export-ui-data="+uiPath, ".")
	if status != cli.ExitFindings {
		t.Fatalf("overlap --fix status = %d, want %d; out=%q stderr=%q", status, cli.ExitFindings, out, errOut)
	}
	if !strings.Contains(errOut, "applied 2 fixes in 1 file") {
		t.Errorf("unexpected overlap fix summary: %q", errOut)
	}
	uiBytes, err := os.ReadFile(uiPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"json": []byte(out), "ui": uiBytes} {
		var rep report.Report
		if err := json.Unmarshal(data, &rep); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		if len(rep.Findings) == 0 {
			t.Fatalf("%s: expected remaining finding", name)
		}
		for _, f := range rep.Findings {
			if len(f.Fixes) > 0 {
				t.Errorf("%s: remaining finding %q kept %d stale fixes", name, f.Rule, len(f.Fixes))
			}
		}
	}

	// After --fix modifies a file in text mode, remaining findings must not
	// show stale auto-fix hints or diff lines.
	clitest.Module(t, map[string]string{
		"overlap.go": `package overlap

import "sync/atomic"

type C struct{ n, k int64 }

func (c *C) Add() {
	atomic.AddInt64(&c.n, 1)
	atomic.AddInt64(&c.k, 1)
}

func (c *C) Set()       { c.n = c.k }
func (c *C) Get() int64 { return c.n }
`,
	})
	status, out, errOut = clitest.Run(t, "--enable=mixed-atomic-access", "--fix", "--format=text", ".")
	if status != cli.ExitFindings {
		t.Fatalf("overlap --fix --format=text status = %d, want %d; out=%q stderr=%q", status, cli.ExitFindings, out, errOut)
	}
	if strings.Contains(out, "auto-fixable") || strings.Contains(out, " - ") || strings.Contains(out, " + ") {
		t.Errorf("remaining findings after --fix in text mode should not show stale fixes:\n%s", out)
	}
}

func TestJobsFlagAndConfig(t *testing.T) {
	dir := clitest.Module(t, map[string]string{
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

	// Valid --jobs values produce identical findings across multiple packages.
	status1, out1, errOut1 := clitest.Run(t, "--cache=false", "--jobs=1", "./...")
	if status1 != cli.ExitFindings || !strings.Contains(out1, "[goroutine-race]") {
		t.Fatalf("--jobs=1: status=%d out=%q err=%q", status1, out1, errOut1)
	}
	status2, out2, errOut2 := clitest.Run(t, "--cache=false", "--jobs=2", "./...")
	if status2 != cli.ExitFindings || out2 != out1 {
		t.Fatalf("--jobs=2 differed from --jobs=1: status=%d err=%q\nwant:\n%s\ngot:\n%s", status2, errOut2, out1, out2)
	}

	// Invalid --jobs values fail with cli.ExitError on both check and serve.
	for _, jobs := range []string{"0", "-2"} {
		status, _, errOut := clitest.Run(t, "--cache=false", "--jobs="+jobs, "./...")
		if status != cli.ExitError || !strings.Contains(errOut, "jobs must be 1 or more") {
			t.Fatalf("check --jobs=%s: expected cli.ExitError, got status=%d err=%q", jobs, status, errOut)
		}
	}
	if status, _, errOut := clitest.Run(t, "--cache=false", "--serve", "--jobs=0", "./..."); status != cli.ExitError || !strings.Contains(errOut, "jobs must be 1 or more") {
		t.Fatalf("serve --jobs=0: expected cli.ExitError, got status=%d err=%q", status, errOut)
	}

	// Valid "jobs" in .gotcha.json works, and CLI --jobs overrides it.
	cfgPath := filepath.Join(dir, ".gotcha.json")
	clitest.Write(t, cfgPath, `{"jobs": 2}`)
	if status, out, errOut := clitest.Run(t, "--cache=false", "./..."); status != cli.ExitFindings || out != out1 {
		t.Fatalf("config jobs=2: status=%d out=%q err=%q", status, out, errOut)
	}
	if status, _, errOut := clitest.Run(t, "--cache=false", "--jobs=0", "./..."); status != cli.ExitError || !strings.Contains(errOut, "jobs must be 1 or more") {
		t.Fatalf("CLI --jobs=0 should override config jobs=2: status=%d err=%q", status, errOut)
	}

	// Invalid "jobs" in .gotcha.json fails cleanly.
	clitest.Write(t, cfgPath, `{"jobs": 0}`)
	if status, _, errOut := clitest.Run(t, "--cache=false", "./..."); status != cli.ExitError || !strings.Contains(errOut, "jobs must be 1 or more") {
		t.Fatalf("config jobs=0: expected cli.ExitError, got status=%d err=%q", status, errOut)
	}
}
