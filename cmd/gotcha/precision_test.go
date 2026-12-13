package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// precisionLedger is the file that holds the reviewed findings of the
// races module in real code.
const precisionLedger = "testdata/precision.json"

// ledger maps the name of a module to its reviewed findings.
type ledger map[string]*ledgerModule

type ledgerModule struct {
	// Commit is the revision of the module at the time of the review. For
	// the standard library, it is the version of Go.
	Commit string `json:"commit,omitempty"`
	// Skip tells why the test cannot analyze the module. The test fails for
	// any other module that the analysis does not complete.
	Skip     string          `json:"skip,omitempty"`
	Findings []ledgerFinding `json:"findings,omitempty"`
}

// ledgerFinding is one finding that a person confirmed as a real defect.
// All fields but Why identify the finding. They do not contain line
// numbers, so that a reviewed finding stays valid when its file changes in
// other places.
type ledgerFinding struct {
	Rule   string `json:"rule"`
	File   string `json:"file"` // relative to the root of the module
	Symbol string `json:"symbol"`
	// Code is the source line of the finding, without the space around it.
	Code string `json:"code"`
	// Why tells how the two accesses can run at the same time.
	Why string `json:"why"`
}

func (f ledgerFinding) key() string {
	return f.Rule + " " + f.File + " " + f.Symbol + " `" + f.Code + "`"
}

// TestRacesPrecision is the gate for the rule that the races module reports
// no correct code. It runs the module on real code and fails for each
// finding that the ledger does not contain. The ledger holds only findings
// that a person confirmed.
//
// If the test fails, read the code at the finding. If the code has the
// defect, add the finding to the ledger and say why. If the code is
// correct, the analysis has a bug: correct it, and add the code to the
// traps in testdata/src/races/traps.
//
// The corpus is a directory of Go modules, one in each subdirectory, and
// the standard library. Name the directory to run the test:
//
//	GOTCHA_CORPUS=/path/to/modules go test -run TestRacesPrecision -v -timeout 60m ./cmd/gotcha
//
// A module that is not at the revision of the ledger can have other
// findings. The test checks them in the same way, but it does not fail for
// a finding of the ledger that is not there.
//
// The test also fails if the analysis of a module does not complete. If a
// module cannot load, give the cause in the field "skip" of its entry.
func TestRacesPrecision(t *testing.T) {
	corpus := os.Getenv("GOTCHA_CORPUS")
	if corpus == "" {
		t.Skip("GOTCHA_CORPUS is not set")
	}
	// The subtests change the working directory.
	corpus, err := filepath.Abs(corpus)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(precisionLedger)
	if err != nil {
		t.Fatal(err)
	}
	var reviewed ledger
	if err := json.Unmarshal(data, &reviewed); err != nil {
		t.Fatalf("%s: %v", precisionLedger, err)
	}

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
			for _, f := range racesFindings(t, m.dir, m.pattern) {
				rel, err := filepath.Rel(m.dir, f.File)
				if err != nil {
					t.Fatal(err)
				}
				key := ledgerFinding{Rule: f.Rule, File: filepath.ToSlash(rel), Symbol: f.Symbol, Code: sourceLine(t, f.File, f.Line)}.key()
				seen[key] = true
				if !slices.ContainsFunc(want.Findings, func(w ledgerFinding) bool { return w.key() == key }) {
					t.Errorf("finding without a review: %s:%d: %s\n\tkey: %s", rel, f.Line, f.Message, key)
				}
			}
			for _, w := range want.Findings {
				if seen[w.key()] {
					continue
				}
				if want.Commit == m.commit {
					t.Errorf("confirmed finding is not reported: %s", w.key())
				} else {
					t.Logf("confirmed finding is not reported at revision %s (reviewed at %s): %s", m.commit, want.Commit, w.key())
				}
			}
		})
	}
}

// racesFindings runs the races module on the packages of pattern in dir.
// The configuration file and the baseline of the module do not apply. The
// test fails if the analysis does not complete.
func racesFindings(t *testing.T, dir, pattern string) []report.Finding {
	t.Helper()
	out := filepath.Join(t.TempDir(), "findings.json")
	t.Chdir(dir)
	status, _, errOut := gotcha(t, "-config=", "-enable=races", "-format=json", "-out="+out, pattern)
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
	cmd := exec.Command("git", "rev-parse", "--short=12", "HEAD")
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
