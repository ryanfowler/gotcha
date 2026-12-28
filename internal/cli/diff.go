package cli

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/report"
)

// loadChangedFiles builds the normalized set of file paths selected by
// --changed-files and/or --diff-base. If neither flag is set, it returns
// (nil, nil). An explicit --changed-files="" returns an empty non-nil
// map so callers (such as CI scripts with no changed files) report zero
// findings. An explicit --diff-base="" is rejected as an error. The
// function warn reports a path that does not exist, and a revision
// without a merge base.
func loadChangedFiles(workDir, changedFlag string, explicitChanged bool, diffBase string, explicitDiffBase bool, warn func(format string, args ...any)) (map[string]bool, error) {
	if explicitDiffBase && diffBase == "" {
		return nil, fmt.Errorf("--diff-base must not be empty")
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
			resolved := resolvePath(workDir, raw)
			info, err := os.Stat(resolved)
			if err == nil && info.IsDir() {
				return nil, fmt.Errorf("--changed-files: %q is a directory, want a file path", raw)
			}
			if os.IsNotExist(err) {
				warn("--changed-files path %q does not exist", raw)
			}
			files[normalizePath(resolved)] = true
		}
	}
	if diffBase != "" {
		gitFiles, err := gitChangedFiles(workDir, diffBase, warn)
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
// unstaged, and untracked). If git finds no merge base, it warns and uses
// diffBase itself.
func gitChangedFiles(workDir, diffBase string, warn func(format string, args ...any)) ([]string, error) {
	if strings.HasPrefix(diffBase, "-") {
		return nil, fmt.Errorf("invalid --diff-base %q: must not start with '-'", diffBase)
	}
	topOut, err := runGit(workDir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("diff-base: %w", err)
	}
	top := strings.TrimSpace(string(topOut))

	// Prefer the merge base with HEAD so files changed only on the
	// target branch after the branch point are not reported.
	compareRef := diffBase
	mbOut, mbErr := runGit(top, "merge-base", diffBase, "HEAD")
	if mb := strings.TrimSpace(string(mbOut)); mbErr == nil && mb != "" {
		compareRef = mb
	}

	out, err := changedSince(top, compareRef)
	if err != nil {
		return nil, fmt.Errorf("diff-base %q: %w", diffBase, err)
	}
	// For a revision that does not exist, the error of git diff is sufficient.
	if mbErr != nil {
		warn("--diff-base: found no merge base of %q and HEAD (%v); the report can include files that changed only on %q. In a shallow clone, fetch more of the history", diffBase, mbErr, diffBase)
	}
	return out, nil
}

// changedSince returns the absolute paths of the files in the repository top, and in the
// repositories below it, that are different from the revision rev or untracked. If rev is
// empty, it returns all files.
func changedSince(top, rev string) ([]string, error) {
	// Git gives only the directory of a repository in this one, such as a submodule.
	args := []string{"--others", "--exclude-standard", "-z"}
	var changed []byte
	if rev == "" {
		args = append(args, "--cached")
	} else {
		var err error
		if changed, err = runGit(top, "diff", "--no-relative", "--name-only", "--ignore-submodules=none", "-z", rev, "--"); err != nil {
			return nil, err
		}
	}
	listed, err := runGit(top, "ls-files", args...)
	if err != nil {
		return nil, err
	}
	var out []string
	for name := range strings.SplitSeq(string(changed)+string(listed), "\x00") {
		if name == "" {
			continue
		}
		path := filepath.Join(top, filepath.FromSlash(name))
		if info, err := os.Lstat(path); err != nil || !info.IsDir() {
			out = append(out, path)
			continue
		}
		if _, err := os.Lstat(filepath.Join(path, ".git")); err != nil {
			continue // a submodule without files
		}
		commit := "" // for a new repository
		if rev != "" {
			if data, err := runGit(top, "rev-parse", "--verify", "--quiet", rev+":"+strings.TrimSuffix(name, "/")); err == nil {
				commit = strings.TrimSpace(string(data))
			}
		}
		files, err := changedSince(path, commit)
		if err != nil && commit != "" { // the repository does not have the old commit
			files, err = changedSince(path, "")
		}
		if err != nil {
			return nil, err
		}
		out = append(out, files...)
	}
	return out, nil
}

// runGit runs a git command in the directory dir, or in the working directory
// if dir is empty. An error names the command.
func runGit(dir, command string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{command}, args...)...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("git %s: %s", command, msg)
		}
		return nil, fmt.Errorf("git %s: %w", command, err)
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

// filterChangedFiles returns the findings that are in a changed file, or that have
// an evidence step there. A change in one file can cause a finding in another one,
// such as a data race with code that did not change.
func filterChangedFiles(findings []report.Finding, changed map[string]bool) []report.Finding {
	if changed == nil {
		return findings
	}
	var out []report.Finding
	for _, f := range findings {
		if changed[normalizePath(f.File)] || slices.ContainsFunc(f.Evidence, func(step report.EvidenceStep) bool {
			return changed[normalizePath(step.File)]
		}) {
			out = append(out, f)
		}
	}
	return out
}

// dropOtherFixes returns the findings without the fixes that edit a file that is not
// in changed. The user selected the files that --fix can edit.
func dropOtherFixes(findings []report.Finding, changed map[string]bool) []report.Finding {
	if changed == nil {
		return findings
	}
	out := slices.Clone(findings)
	for i, f := range out {
		out[i].Fixes = slices.DeleteFunc(slices.Clone(f.Fixes), func(fix report.SuggestedFix) bool {
			return slices.ContainsFunc(fix.Edits, func(e report.TextEdit) bool { return !changed[normalizePath(e.File)] })
		})
	}
	return out
}
