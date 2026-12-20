package main

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// precisionLedger is the file that holds the reviewed findings of the
// default rules in real code.
const precisionLedger = "testdata/precision.json"

// ledger maps the name of a module to its reviewed findings.
type ledger map[string]*ledgerModule

type ledgerModule struct {
	// URL is the Git repository of the module. The script
	// testdata/corpus.sh gets the module from it.
	URL string `json:"url,omitempty"`
	// Commit is the revision of the module at the time of the review. For
	// the standard library, it is the version of Go.
	Commit string `json:"commit,omitempty"`
	// Setup is the shell command that writes the generated code that the
	// repository does not contain. The script corpus.sh runs it.
	Setup string `json:"setup,omitempty"`
	// Skip tells why the test cannot analyze the module. The test fails for
	// any other module that the analysis does not complete.
	Skip     string          `json:"skip,omitempty"`
	Findings []ledgerFinding `json:"findings,omitempty"`
}

// ledgerFinding is one reviewed finding. Rule, File, Symbol, and Code
// identify it. They do not contain line numbers, so that a reviewed finding
// stays valid when its file changes in other places.
type ledgerFinding struct {
	Rule   string `json:"rule"`
	File   string `json:"file"` // relative to the root of the module
	Symbol string `json:"symbol"`
	// Code is the source line of the finding, without the space around it.
	Code string `json:"code"`
	// Wrong is set if the code is correct, and the analysis cannot see why.
	Wrong bool `json:"wrong,omitempty"`
	// Why tells how the defect occurs. If Wrong is set, it tells why the
	// defect cannot occur.
	Why string `json:"why"`
}

func (f ledgerFinding) key() string {
	return f.Rule + " " + f.File + " " + f.Symbol + " `" + f.Code + "`"
}

// TestPrecision measures how often the default rules report correct code. It
// runs them on real code and fails for each finding that the ledger does not
// contain. The ledger holds only findings that a person reviewed.
//
// If the test fails, read the code at the finding. If the code has the
// defect, add the finding to the ledger and say why. If the code is correct,
// the analysis has a bug: correct it, and add the code to the tests of the
// module. If you cannot correct it, set "wrong" in the ledger. The test logs
// the number of these findings.
//
// The corpus is a directory of Go modules, one in each subdirectory, and
// the standard library. The script testdata/corpus.sh gets the modules of the
// ledger. Name the directory to run the test:
//
//	GOTCHA_CORPUS=/path/to/modules go test -run 'TestPrecision$' -v -timeout 2h ./cmd/gotcha
//
// A module that is not at the revision of the ledger can have other
// findings. The test checks them in the same way, but it does not fail for
// a finding of the ledger that is not there.
//
// The test also fails if the analysis of a module does not complete. If a
// module cannot load, give the cause in the field "skip" of its entry.
func TestPrecision(t *testing.T) {
	corpus := os.Getenv("GOTCHA_CORPUS")
	if corpus == "" {
		t.Skip("GOTCHA_CORPUS is not set")
	}
	// The subtests change the working directory.
	corpus, err := filepath.Abs(corpus)
	if err != nil {
		t.Fatal(err)
	}
	reviewed := readLedger(t)

	type module struct{ name, dir, pattern, commit string }
	modules := []module{{"std", filepath.Join(goEnv(t, "GOROOT"), "src"), "std", goEnv(t, "GOVERSION")}}
	entries, err := os.ReadDir(corpus)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		dir := filepath.Join(corpus, e.Name())
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
			continue
		}
		modules = append(modules, module{e.Name(), dir, "./...", revision(dir)})
	}

	// The analysis also counts where it stays silent; see logSilence.
	stats := filepath.Join(t.TempDir(), "stats.jsonl")
	t.Setenv("GOTCHA_RACES_STATS", stats)
	defer logSilence(t, stats)

	start := time.Now()
	var total, wrong int
	byRule := make(map[string]int)
	byRuleWrong := make(map[string]int)
	defer func() {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		t.Logf("%d findings, %d of them in correct code (elapsed %s, total alloc %d MiB, sys %d MiB)",
			total, wrong, time.Since(start).Round(time.Millisecond), ms.TotalAlloc>>20, ms.Sys>>20)
		for _, rule := range slices.Sorted(maps.Keys(byRule)) {
			t.Logf("  rule %-24s %4d (%d wrong)", rule, byRule[rule], byRuleWrong[rule])
		}
	}()

	for _, m := range modules {
		t.Run(m.name, func(t *testing.T) {
			want := reviewed[m.name]
			if want == nil {
				want = &ledgerModule{}
			}
			if want.Skip != "" {
				t.Skip(want.Skip)
			}
			if want.Commit != "" && want.Commit != m.commit {
				t.Logf("the module is at revision %s; the review was at %s", m.commit, want.Commit)
			}
			seen := make(map[string]bool)
			for _, f := range defaultFindings(t, m.dir, m.pattern) {
				total++
				byRule[f.Rule]++
				rel, err := filepath.Rel(m.dir, f.File)
				if err != nil {
					t.Fatal(err)
				}
				key := ledgerFinding{Rule: f.Rule, File: filepath.ToSlash(rel), Symbol: f.Symbol, Code: sourceLine(t, f.File, f.Line)}.key()
				seen[key] = true
				i := slices.IndexFunc(want.Findings, func(w ledgerFinding) bool { return w.key() == key })
				switch {
				case i >= 0 && want.Findings[i].Wrong:
					wrong++
					byRuleWrong[f.Rule]++
				case i < 0:
					t.Errorf("finding without a review: %s:%d: %s\n\tkey: %s", rel, f.Line, f.Message, key)
				}
			}
			for _, w := range want.Findings {
				if seen[w.key()] {
					continue
				}
				if want.Commit == m.commit {
					t.Errorf("reviewed finding is not reported: %s", w.key())
				} else {
					t.Logf("reviewed finding is not reported at revision %s (reviewed at %s): %s", m.commit, want.Commit, w.key())
				}
			}
		})
	}
}

// TestLedger checks the ledger itself.
func TestLedger(t *testing.T) {
	for name, m := range readLedger(t) {
		if m.Skip == "" && m.Commit == "" {
			t.Errorf("%s: no commit", name)
		}
		if name != "std" && m.Skip == "" && (m.URL == "" || len(m.Commit) != 40) {
			t.Errorf("%s: corpus.sh needs a URL and a full commit", name)
		}
		seen := make(map[string]bool)
		for _, f := range m.Findings {
			if f.Why == "" {
				t.Errorf("%s: no reason: %s", name, f.key())
			}
			if seen[f.key()] {
				t.Errorf("%s: two entries: %s", name, f.key())
			}
			seen[f.key()] = true
		}
	}
}

func readLedger(t *testing.T) ledger {
	t.Helper()
	data, err := os.ReadFile(precisionLedger)
	if err != nil {
		t.Fatal(err)
	}
	var l ledger
	if err := json.Unmarshal(data, &l); err != nil {
		t.Fatalf("%s: %v", precisionLedger, err)
	}
	return l
}

// logSilence logs the sum of the numbers that the races module wrote to
// the file: the pairs of accesses to the same memory by the result of the
// check, and the code that the analysis could not follow. Run the test
// with -v to see the numbers. They tell which rule keeps the most pairs
// silent; see races.Stats for each number.
func logSilence(t *testing.T, file string) {
	data, err := os.ReadFile(file)
	if err != nil {
		t.Logf("no measurement: %v", err)
		return
	}
	total := races.Stats{Pairs: make(map[string]int)}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var one races.Stats
		if err := json.Unmarshal([]byte(line), &one); err != nil {
			t.Errorf("%s: %v", file, err)
			return
		}
		for why, n := range one.Pairs {
			total.Pairs[why] += n
		}
		total.Conditional += one.Conditional
		total.UnknownGo += one.UnknownGo
		total.InterfaceCalls += one.InterfaceCalls
		total.FuncValueCalls += one.FuncValueCalls
		total.TruncatedAccesses += one.TruncatedAccesses
		total.TruncatedSpawns += one.TruncatedSpawns
		total.TruncatedFacts += one.TruncatedFacts
		total.RefinedSummaries += one.RefinedSummaries
	}
	reasons := slices.Sorted(maps.Keys(total.Pairs))
	slices.SortStableFunc(reasons, func(a, b string) int { return total.Pairs[b] - total.Pairs[a] })
	t.Log("pairs of accesses to the same memory, by the result of the check:")
	for _, why := range reasons {
		t.Logf("  %-10s %6d", why, total.Pairs[why])
	}
	t.Log("code that the analysis did not follow:")
	t.Logf("  %-34s %6d", "accesses under a condition", total.Conditional)
	t.Logf("  %-34s %6d", "go statements, function not known", total.UnknownGo)
	t.Logf("  %-34s %6d", "calls through an interface", total.InterfaceCalls)
	t.Logf("  %-34s %6d", "calls of a function value", total.FuncValueCalls)
	t.Logf("  %-34s %6d", "truncated access summaries", total.TruncatedAccesses)
	t.Logf("  %-34s %6d", "truncated spawn summaries", total.TruncatedSpawns)
	t.Logf("  %-34s %6d", "truncated imported facts", total.TruncatedFacts)
	t.Logf("  %-34s %6d", "refined starter summaries", total.RefinedSummaries)
}

// defaultFindings runs the default rules on the packages of pattern in dir.
// The configuration file and the baseline of the module do not apply. The
// test fails if the analysis does not complete.
func defaultFindings(t *testing.T, dir, pattern string) []report.Finding {
	t.Helper()
	out := filepath.Join(t.TempDir(), "findings.json")
	t.Chdir(dir)
	status, _, errOut := gotcha(t, "-config=", "-format=json", "-out="+out, pattern)
	if status != exitClean && status != exitFindings {
		t.Fatalf("the analysis did not complete (status %d): %s", status, firstLine(errOut))
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Findings []report.Finding `json:"findings"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Findings
}

// sourceLine returns line number line of a file, without the space around
// it.
func sourceLine(t *testing.T, file string, line int) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	if line < 1 || line > len(lines) {
		t.Fatalf("%s has no line %d", file, line)
	}
	return strings.TrimSpace(lines[line-1])
}

// goEnv returns the value of a variable of the go command.
func goEnv(t *testing.T, name string) string {
	t.Helper()
	out, err := exec.Command("go", "env", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// revision returns the commit of the Git repository in dir, or "".
func revision(dir string) string {
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	if len(line) > 200 {
		line = line[:200] + "..."
	}
	return line
}
