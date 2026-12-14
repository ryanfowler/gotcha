package races_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/races"
)

// wantRecall is the number of racing GoBench kernels in which the module
// finds a race. Raise it when a change finds more. The module finds a race
// in 25 kernels. The race detector does not see the race of each kernel in
// each run, so the limit is one less.
const wantRecall = 24

// TestRecall measures how many known races the module finds. It uses the
// non-blocking kernels of GoBench, which are small copies of real bugs.
// The race detector tells which lines race.
//
// GoBench has no license, so this repository does not hold a copy. Clone
// github.com/timmyyuan/gobench and name the directory to run the test:
//
//	GOTCHA_GOBENCH=/path/to/gobench go test -run TestRecall -v -timeout 60m ./internal/races
//
// The test runs the kernels.
func TestRecall(t *testing.T) {
	root := os.Getenv("GOTCHA_GOBENCH")
	if root == "" {
		t.Skip("GOTCHA_GOBENCH is not set")
	}
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join(root, "gobench", "goker", "nonblocking"))); err != nil {
		t.Fatal(err)
	}
	// Before Go 1.22, the iterations of a loop share the loop variable.
	// Some of the kernels race on it.
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module kernels\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, err := analyze(dir, nil, "./...")
	if err != nil {
		t.Fatal(err)
	}
	kernels, err := filepath.Glob(filepath.Join(dir, "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	racing, hits := 0, 0
	for _, kernel := range kernels {
		name, _ := filepath.Rel(dir, kernel)
		real := detect(dir, name)
		if len(real) > 0 {
			racing++
		}
		hit := false
		for _, lines := range findings {
			if filepath.Dir(lines[0]) != kernel {
				continue
			}
			if slices.ContainsFunc(lines, func(l string) bool { return slices.Contains(real, l) }) {
				hit = true
			} else {
				t.Logf("%s: the race detector does not confirm the finding at %s", name, lines[0])
			}
		}
		if hit {
			hits++
		}
		t.Logf("%-20s races: %-5t found: %t", name, len(real) > 0, hit)
	}
	t.Logf("found %d of %d", hits, racing)
	if hits < wantRecall {
		t.Errorf("found a race in %d kernels, want at least %d", hits, wantRecall)
	}
}

// analyze returns the findings in the packages that the patterns select in
// dir, with their tests. A finding is the list of its lines, as
// "/path/file.go:12", with the reported one first. overlay holds the
// contents of changed files.
func analyze(dir string, overlay map[string][]byte, patterns ...string) ([][]string, error) {
	cfg := &packages.Config{Mode: packages.LoadAllSyntax, Dir: dir, Tests: true, Overlay: overlay}
	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		return nil, err
	}
	for _, pkg := range pkgs {
		if len(pkg.Errors) > 0 {
			return nil, pkg.Errors[0]
		}
	}
	a := races.NewAnalyzer(races.Config{IncludeTests: true})
	graph, err := checker.Analyze([]*analysis.Analyzer{a}, pkgs, nil)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool) // a package and its test variant share files
	var out [][]string
	for _, act := range graph.Roots {
		if act.Err != nil {
			return nil, act.Err
		}
		for _, f := range act.Result.(*races.Result).Findings {
			lines := []string{fmt.Sprintf("%s:%d", f.File, f.Line)}
			for _, e := range f.Evidence {
				lines = append(lines, fmt.Sprintf("%s:%d", e.File, e.Line))
			}
			if key := strings.Join(lines, " "); !seen[key] {
				seen[key] = true
				out = append(out, lines)
			}
		}
	}
	return out, nil
}

// detect runs a kernel with the race detector and returns the lines of
// the accesses that race. The command can fail: the kernels have bugs.
func detect(dir, kernel string) []string {
	cmd := exec.Command("go", "test", "-race", "-count=40", "-timeout=45s", "./"+kernel)
	cmd.Dir = dir
	log, _ := cmd.CombinedOutput()
	return racingLines(string(log), filepath.Join(dir, kernel))
}

var isAccess = regexp.MustCompile(`(?i)(read|write) at 0x`)

// racingLines returns the lines in the directory dir that a log of the
// race detector names as the place of an access: the innermost line of
// each stack.
func racingLines(log, dir string) []string {
	frame := regexp.MustCompile(regexp.QuoteMeta(dir) + `/[^/\s]+\.go:\d+`)
	var out []string
	for _, race := range strings.Split(log, "WARNING: DATA RACE")[1:] {
		race, _, _ = strings.Cut(race, "==================")
		for _, stack := range strings.Split(race, "\n\n") {
			if line := frame.FindString(stack); line != "" && isAccess.MatchString(stack) && !slices.Contains(out, line) {
				out = append(out, line)
			}
		}
	}
	return out
}
