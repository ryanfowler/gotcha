package cli_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/cli"
	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestChangedFiles(t *testing.T) {
	dir := clitest.Module(t, map[string]string{
		"a.go": `package demo

import "unsafe"

func pause() {}

func BadA(s string) byte {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	pause()
	b[0] = 'x'
	return b[0]
}
`,
		"b.go": `package demo

import "unsafe"

func BadB(s string) byte {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	pause()
	b[0] = 'x'
	return b[0]
}
`,
	})

	// Only report findings in b.go.
	status, out, errOut := clitest.Run(t, "--changed-files=b.go", ".")
	if status != cli.ExitFindings || !strings.Contains(out, "b.go:") || strings.Contains(out, "a.go:") {
		t.Errorf("--changed-files=b.go: status=%d out=%q err=%q", status, out, errOut)
	}

	// Absolute path works too.
	status, out, errOut = clitest.Run(t, "--changed-files="+filepath.Join(dir, "a.go"), ".")
	if status != cli.ExitFindings || !strings.Contains(out, "a.go:") || strings.Contains(out, "b.go:") {
		t.Errorf("--changed-files=<abs>: status=%d out=%q err=%q", status, out, errOut)
	}

	// Explicit empty --changed-files reports nothing.
	status, out, errOut = clitest.Run(t, "--changed-files=", ".")
	if status != cli.ExitClean || out != "" {
		t.Errorf("--changed-files=\"\": status=%d out=%q err=%q", status, out, errOut)
	}

	// Newline-separated list works (e.g. from git diff --name-only).
	status, out, errOut = clitest.Run(t, "--changed-files=b.go\n", ".")
	if status != cli.ExitFindings || !strings.Contains(out, "b.go:") || strings.Contains(out, "a.go:") {
		t.Errorf("newline-separated --changed-files: status=%d out=%q err=%q", status, out, errOut)
	}

	// Nonexistent path warns on stderr but does not fail.
	status, out, errOut = clitest.Run(t, "--changed-files=deleted.go,b.go", ".")
	if status != cli.ExitFindings || !strings.Contains(out, "b.go:") || !strings.Contains(errOut, "does not exist") {
		t.Errorf("nonexistent --changed-files: status=%d out=%q err=%q", status, out, errOut)
	}

	// Directory path is rejected.
	if status, _, errOut = clitest.Run(t, "--changed-files=.", "."); status != cli.ExitError || !strings.Contains(errOut, "directory") {
		t.Errorf("directory --changed-files: status=%d err=%q", status, errOut)
	}

	// --write-baseline still snapshots all findings even when --changed-files is set.
	basePath := filepath.Join(dir, "all-base.json")
	if status, _, errOut = clitest.Run(t, "--changed-files=b.go", "--write-baseline="+basePath, "."); status != cli.ExitClean {
		t.Fatalf("write-baseline with --changed-files: status=%d err=%s", status, errOut)
	}
	base, err := report.LoadBaseline(basePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(base.Entries) != 2 {
		t.Errorf("baseline entries = %d, want 2 (all findings)", len(base.Entries))
	}
}

// A change in one file can cause a finding in another file. The evidence then
// names the changed file.
func TestChangedFilesEvidence(t *testing.T) {
	dir := clitest.Module(t, map[string]string{
		"counter.go": `package demo

import "sync/atomic"

type Counter struct{ n int64 }

func (c *Counter) Add() { atomic.AddInt64(&c.n, 1) }
`,
		"read.go": `package demo

import "sync/atomic"

func (c *Counter) Get() int64 { return c.n }

func Load(p *int64) int64 { return atomic.LoadInt64(p) }
`,
		"other.go": `package demo

func Other() int { return 1 }
`,
	})
	const enable = "--enable=mixed-atomic-access"
	for _, tc := range []struct {
		changed string
		want    int
	}{
		{"read.go", cli.ExitFindings},
		{"counter.go", cli.ExitFindings}, // only the evidence is in this file
		{"other.go", cli.ExitClean},
	} {
		status, out, errOut := clitest.Run(t, enable, "--changed-files="+tc.changed, ".")
		if status != tc.want || strings.HasPrefix(out, "read.go:5:") != (tc.want == cli.ExitFindings) {
			t.Errorf("changed %s: status = %d, stdout = %q, stderr = %q", tc.changed, status, out, errOut)
		}
	}

	// The flag --fix does not edit a file that is not selected.
	source := func() string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "read.go"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	before := source()
	if status, _, errOut := clitest.Run(t, enable, "--changed-files=counter.go", "--fix", "."); status != cli.ExitFindings || strings.Contains(errOut, "applied") || source() != before {
		t.Errorf("--fix with counter.go: status = %d, stderr = %q, read.go:\n%s", status, errOut, source())
	}
	if status, out, errOut := clitest.Run(t, enable, "--changed-files=read.go", "--fix", "."); status != cli.ExitClean || !strings.Contains(errOut, "applied 1 fix ") {
		t.Errorf("--fix with read.go: status = %d, stdout = %q, stderr = %q", status, out, errOut)
	}
}

func TestDiffBase(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := clitest.Module(t, map[string]string{
		"a.go": `package demo

import "unsafe"

func pause() {}

func BadA(s string) byte {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	pause()
	b[0] = 'x'
	return b[0]
}
`,
		"b.go": `package demo

func GoodB() int { return 1 }
`,
	})
	gitRun := func(args ...string) string {
		t.Helper()
		return clitest.Git(t, dir, append([]string{"-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	}
	gitRun("init")
	gitRun("add", ".")
	gitRun("commit", "-m", "initial")

	// Clean relative to HEAD: even though a.go has a finding, nothing changed.
	if status, out, errOut := clitest.Run(t, "--diff-base=HEAD", "."); status != cli.ExitClean || out != "" {
		t.Fatalf("clean diff-base: status=%d out=%q err=%q", status, out, errOut)
	}

	// Modify b.go and add untracked c.go, each with a finding.
	badFile := `package demo

import "unsafe"

func Bad%s(s string) byte {
	b := unsafe.Slice(unsafe.StringData(s), len(s))
	pause()
	b[0] = 'x'
	return b[0]
}
`
	clitest.Write(t, filepath.Join(dir, "b.go"), strings.ReplaceAll(badFile, "%s", "B"))
	clitest.Write(t, filepath.Join(dir, "c.go"), strings.ReplaceAll(badFile, "%s", "C"))

	status, out, errOut := clitest.Run(t, "--diff-base=HEAD", ".")
	if status != cli.ExitFindings {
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
	clitest.Write(t, filepath.Join(subDir, "s1.go"), "package sub\n\nfunc pause() {}\nfunc OK() int { return 1 }\n")
	gitRun("add", "sub/s1.go")
	gitRun("commit", "-m", "add sub")
	// Modify tracked sub/s1.go and add untracked sub/s2.go.
	subBadFile := strings.Replace(badFile, "package demo", "package sub", 1)
	clitest.Write(t, filepath.Join(subDir, "s1.go"), strings.ReplaceAll(subBadFile, "%s", "S1")+"\nfunc pause() {}\n")
	clitest.Write(t, filepath.Join(subDir, "s2.go"), strings.ReplaceAll(subBadFile, "%s", "S2"))
	t.Chdir(subDir)
	status, out, errOut = clitest.Run(t, "--diff-base=HEAD", ".")
	if status != cli.ExitFindings || !strings.Contains(out, "s1.go:") || !strings.Contains(out, "s2.go:") {
		t.Errorf("subdir + diff.relative=true: status=%d out=%q err=%q", status, out, errOut)
	}

	// Merge-base behavior: changes made only on the base branch after branching are not reported.
	t.Chdir(dir)
	gitRun("add", ".")
	gitRun("commit", "-m", "base commit")
	gitRun("checkout", "-b", "feature")
	// Add a clean file on feature.
	clitest.Write(t, filepath.Join(dir, "feat.go"), "package demo\n\nfunc Feat() int { return 1 }\n")
	gitRun("add", "feat.go")
	gitRun("commit", "-m", "feature commit")
	// Go back to default branch and add a bad file there.
	gitRun("checkout", "-")
	clitest.Write(t, filepath.Join(dir, "mainonly.go"), strings.ReplaceAll(badFile, "%s", "MainOnly"))
	gitRun("add", "mainonly.go")
	gitRun("commit", "-m", "main-only commit")
	baseBranch := strings.TrimSpace(gitRun("rev-parse", "--abbrev-ref", "HEAD"))
	gitRun("checkout", "feature")
	if status, out, errOut := clitest.Run(t, "--diff-base="+baseBranch, "."); status != cli.ExitClean || out != "" {
		t.Errorf("merge-base should ignore main-only changes: status=%d out=%q err=%q", status, out, errOut)
	}

	// Invalid and empty diff-base return cli.ExitError.
	if status, _, errOut := clitest.Run(t, "--diff-base=", "."); status != cli.ExitError || errOut == "" {
		t.Errorf("empty diff-base: status=%d err=%q", status, errOut)
	}
	if status, _, errOut := clitest.Run(t, "--diff-base=no-such-ref", "."); status != cli.ExitError || errOut == "" {
		t.Errorf("invalid diff-base: status=%d err=%q", status, errOut)
	}
	if status, _, errOut := clitest.Run(t, "--diff-base=--help", "."); status != cli.ExitError || errOut == "" {
		t.Errorf("flag-like diff-base: status=%d err=%q", status, errOut)
	}
}
