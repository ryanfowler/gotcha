package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ryanfowler/gotcha/internal/report"
)

// loadChangedFiles builds the normalized set of file paths selected by
// -changed-files and/or -diff-base. If neither flag is set, it returns
// (nil, nil). An explicit -changed-files="" returns an empty non-nil
// map so callers (such as CI scripts with no changed files) report zero
// findings. An explicit -diff-base="" is rejected as an error. The
// function warn reports a path that does not exist.
func loadChangedFiles(changedFlag string, explicitChanged bool, diffBase string, explicitDiffBase bool, warn func(format string, args ...any)) (map[string]bool, error) {
	if explicitDiffBase && diffBase == "" {
		return nil, fmt.Errorf("-diff-base must not be empty")
	}
	if !explicitChanged && diffBase == "" {
		return nil, nil
	}
	files := make(map[string]bool)
	if changedFlag != "" {
		for _, raw := range strings.FieldsFunc(changedFlag, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r'
		}) {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			info, err := os.Stat(raw)
			if err == nil && info.IsDir() {
				return nil, fmt.Errorf("-changed-files: %q is a directory, want a file path", raw)
			}
			if os.IsNotExist(err) {
				warn("-changed-files path %q does not exist", raw)
			}
			files[normalizePath(raw)] = true
		}
	}
	if diffBase != "" {
		gitFiles, err := gitChangedFiles(diffBase)
		if err != nil {
			return nil, err
		}
		for _, f := range gitFiles {
			files[normalizePath(f)] = true
		}
	}
	return files, nil
}

// gitChangedFiles returns the absolute paths of files modified relative
// to diffBase (committed since the merge base with HEAD, staged,
// unstaged, and untracked).
func gitChangedFiles(diffBase string) ([]string, error) {
	if strings.HasPrefix(diffBase, "-") {
		return nil, fmt.Errorf("invalid -diff-base %q: must not start with '-'", diffBase)
	}
	topOut, err := runGit("rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("diff-base: %w", err)
	}
	top := strings.TrimSpace(string(topOut))

	// Prefer the merge base with HEAD so files changed only on the
	// target branch after the branch point are not reported.
	compareRef := diffBase
	if mbOut, err := runGit("-C", top, "merge-base", diffBase, "HEAD"); err == nil {
		if mb := strings.TrimSpace(string(mbOut)); mb != "" {
			compareRef = mb
		}
	}

	diffOut, err := runGit("-C", top, "diff", "--no-relative", "--name-only", "-z", compareRef, "--")
	if err != nil {
		return nil, fmt.Errorf("diff-base %q: %w", diffBase, err)
	}
	untrackedOut, err := runGit("-C", top, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, fmt.Errorf("diff-base: %w", err)
	}

	var out []string
	for _, buf := range [][]byte{diffOut, untrackedOut} {
		for part := range bytes.SplitSeq(buf, []byte{0}) {
			if len(part) == 0 {
				continue
			}
			out = append(out, filepath.Join(top, filepath.FromSlash(string(part))))
		}
	}
	return out, nil
}

func runGit(args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("git %s: %s", args[0], msg)
		}
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return stdout.Bytes(), nil
}

// normalizePath resolves a file path to a canonical absolute path so
// paths from git, CLI flags, and Go's token.FileSet match reliably.
func normalizePath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	return filepath.Clean(abs)
}

// filterChangedFiles returns only findings whose File is in changed.
func filterChangedFiles(findings []report.Finding, changed map[string]bool) []report.Finding {
	if changed == nil {
		return findings
	}
	var out []report.Finding
	for _, f := range findings {
		if changed[normalizePath(f.File)] {
			out = append(out, f)
		}
	}
	return out
}
