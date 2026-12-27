// Package clitest provides shared helpers for end-to-end tests that invoke
// the gotcha CLI on temporary Go modules.
package clitest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Main runs the tests of a package with one analysis cache that all of them
// share, so that they analyze the standard library only once for each set of
// rules. The cache is new for each process, or is the directory
// GOTCHA_TEST_CACHE. A test never sees the user's cache.
//
// If a test analyzes the same package again with the same rules, the second
// run takes the findings from the cache. A test that compares such runs, or
// that tests the analysis without a cache, must use --cache=false. Corpus and
// holdout runs never use the cache because they measure the analysis.
func Main(m *testing.M) int {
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

// Write writes content to path with mode 0644, failing the test on error.
func Write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// WriteModule writes a Go module with the given files to a new directory and
// returns its path without changing the process working directory, so tests can
// run in parallel. It adds a default go.mod only if files has none.
func WriteModule(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	// The go command gives the real path of the module directory.
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["go.mod"]; !ok {
		Write(t, filepath.Join(dir, "go.mod"), "module example.com/demo\n\ngo 1.24\n")
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		Write(t, path, content)
	}
	return dir
}

// Module writes a Go module with the given files to a new directory and makes
// it the working directory. It adds a default go.mod only if files has none.
func Module(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := WriteModule(t, files)
	t.Chdir(dir)
	return dir
}

// Run executes one gotcha CLI invocation and returns the exit status and output.
func Run(t *testing.T, args ...string) (status int, stdout, stderr string) {
	t.Helper()
	return RunIn(t, "", args...)
}

// RunIn executes one gotcha CLI invocation in dir and returns the exit status and output.
func RunIn(t *testing.T, dir string, args ...string) (status int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	status = cli.RunInDir(t.Context(), dir, args, &out, &errOut)
	return status, out.String(), errOut.String()
}

// JSONReport runs gotcha with --format=json and decodes the report.
func JSONReport(t *testing.T, args ...string) report.Report {
	t.Helper()
	return JSONReportIn(t, "", args...)
}

// JSONReportIn runs gotcha in dir with --format=json and decodes the report.
func JSONReportIn(t *testing.T, dir string, args ...string) report.Report {
	t.Helper()
	_, out, errOut := RunIn(t, dir, append([]string{"--format=json"}, args...)...)
	var rep report.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v\n%s%s", err, out, errOut)
	}
	CheckDecided(t, rep.Findings)
	return rep
}

// CheckDecided checks that each assumption of the findings is a reason to doubt them, and not a question that no code examined.
func CheckDecided(t *testing.T, findings []report.Finding) {
	t.Helper()
	for _, f := range findings {
		if f.Confidence != report.ConfidenceUnsupported && slices.ContainsFunc(f.Assumptions, reach.IsOpen) {
			t.Errorf("%s:%d: no code decided an assumption of the finding: %q", f.File, f.Line, f.Assumptions)
		}
	}
}

// Git runs a git command in dir and returns its combined output, failing the
// test if the command fails.
func Git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}
