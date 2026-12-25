package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestRaceFixRecall estimates how many real data races the races module
// finds. It does not fail for a race that the module does not find.
//
// The history of a repository tells where its races were. The test
// selects the small commits whose message contains "data race", and it
// analyzes the code before each one. The race counts as found if the
// module has a finding in a file that the commit changes.
//
// The result is a heuristic. A selected commit can do other work than
// the repair of a race, and a finding can be another race in the same
// file. Read the log to judge each commit.
//
// The corpus is a directory of Git repositories. Name the directory and
// the number of commits for each repository to run the test:
//
//	GOTCHA_CORPUS=/path/to/modules GOTCHA_RACEFIX=5 go test -run TestRaceFixRecall -v -timeout 3h ./cmd/gotcha
//
// The test makes a Git worktree for each commit and removes it again. The
// go command can download the modules that an old commit needs.
func TestRaceFixRecall(t *testing.T) {
	corpus := os.Getenv("GOTCHA_CORPUS")
	limit, _ := strconv.Atoi(os.Getenv("GOTCHA_RACEFIX"))
	if corpus == "" || limit <= 0 {
		t.Skip("GOTCHA_CORPUS and GOTCHA_RACEFIX are not set")
	}
	corpus, err := filepath.Abs(corpus)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(corpus)
	if err != nil {
		t.Fatal(err)
	}
	found, silent, failed := 0, 0, 0
	for _, e := range entries {
		repo := filepath.Join(corpus, e.Name())
		if _, err := os.Stat(filepath.Join(repo, ".git")); err != nil {
			continue
		}
		t.Run(e.Name(), func(t *testing.T) {
			for _, fix := range raceFixes(t, repo, limit) {
				// Each commit has its own subtest: the subtest leaves
				// the worktree before it removes the worktree.
				t.Run(fix.hash[:10], func(t *testing.T) {
					switch analyzeBefore(t, repo, fix) {
					case "found":
						found++
					case "silent":
						silent++
					default:
						failed++
					}
				})
			}
		})
	}
	t.Logf("found %d of %d races; the analysis did not complete for %d more commits", found, found+silent, failed)
}

// raceFix is a commit that repairs a data race.
type raceFix struct {
	hash    string
	subject string
	files   []string // the Go files that the commit changes, by their names before it
}

// raceFixes returns the newest commits of repo that repair a data race
// in Go code, at most limit.
func raceFixes(t *testing.T, repo string, limit int) []raceFix {
	t.Helper()
	log := git(t, repo, "log", "-i", "--grep=data race", "--no-merges", "--format=%H %s", "-n", strconv.Itoa(4*limit), "--", "*.go")
	var fixes []raceFix
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		hash, subject, ok := strings.Cut(line, " ")
		if !ok || len(fixes) == limit {
			continue
		}
		fix := raceFix{hash: hash, subject: subject}
		// The output has a status and one path for each file, or two
		// paths for a file with a new name. NUL ends each item.
		items := strings.Split(git(t, repo, "diff-tree", "--no-commit-id", "--name-status", "-M", "-r", "-z", hash), "\x00")
		changed := 0
		for i := 0; i+1 < len(items); i += 2 {
			status, name := items[i], items[i+1]
			changed++
			if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
				i++ // the name before the commit is the first of two
			}
			if status == "A" || strings.HasPrefix(status, "C") {
				continue // the file does not exist before the commit
			}
			if strings.HasSuffix(name, ".go") && !strings.HasPrefix(name, "vendor/") && !strings.Contains(name, "/vendor/") {
				fix.files = append(fix.files, name)
			}
		}
		// A commit that changes many files does more than repair one
		// race.
		if len(fix.files) > 0 && changed <= 8 {
			fixes = append(fixes, fix)
		}
	}
	return fixes
}

// analyzeBefore runs the races module on the code before a commit, for
// the packages of the files that the commit changes. It returns "found",
// "silent", or "failed" if the analysis does not complete.
func analyzeBefore(t *testing.T, repo string, fix raceFix) string {
	t.Helper()
	findings, err := findingsBefore(t, repo, fix, "races")
	if err != nil {
		t.Logf("%.10s failed   %s (%v)", fix.hash, fix.subject, err)
		return "failed"
	}
	result := "silent"
	var where []string
	for _, f := range findings {
		if slices.Contains(fix.files, f.File) {
			result = "found"
			where = append(where, f.File+":"+strconv.Itoa(f.Line)+" "+f.Symbol)
		}
	}
	t.Logf("%.10s %-8s %s", fix.hash, result, fix.subject)
	for _, w := range where {
		t.Logf("           %s", w)
	}
	return result
}

// findingsBefore runs the rules on the code before a commit, for the
// packages of the files that the commit changes. The file names in the
// findings are relative to the root of the repository. The working
// directory of the test is a temporary worktree after the call.
func findingsBefore(t *testing.T, repo string, fix raceFix, rules string) ([]report.Finding, error) {
	t.Helper()
	return findingsAt(t, repo, fix.hash+"^", fix.files, rules, true)
}

func findingsAt(t *testing.T, repo, revision string, files []string, rules string, includeTests bool) ([]report.Finding, error) {
	t.Helper()
	// The analysis reports the real path of a file.
	temp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tree := filepath.Join(temp, "tree")
	git(t, repo, "worktree", "add", "--detach", "--force", tree, revision)
	// Cleanup functions run last-in, first-out. t.Chdir below thus
	// leaves the worktree before this function removes it.
	t.Cleanup(func() {
		cmd := exec.Command("git", "worktree", "remove", "--force", tree)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("git worktree remove: %v\n%s", err, out)
		}
	})

	// Old commits of moby have the files vendor.mod and vendor.sum instead of
	// go.mod and go.sum.
	for old, name := range map[string]string{"vendor.mod": "go.mod", "vendor.sum": "go.sum"} {
		data, err := os.ReadFile(filepath.Join(tree, old))
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(tree, name)); err == nil {
			continue
		}
		if err := os.WriteFile(filepath.Join(tree, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// A repository can hold several modules. Analyze each package in the
	// module that contains it.
	dirs := make(map[string][]string) // module directory -> package patterns
	for _, file := range files {
		dir := filepath.Dir(filepath.Join(tree, file))
		root := dir
		for root != tree {
			if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
				break
			}
			root = filepath.Dir(root)
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			t.Fatal(err)
		}
		if pattern := "./" + filepath.ToSlash(rel); !slices.Contains(dirs[root], pattern) {
			dirs[root] = append(dirs[root], pattern)
		}
	}
	relative := func(file string) string {
		if rel, err := filepath.Rel(tree, file); err == nil {
			return filepath.ToSlash(rel)
		}
		return file
	}
	var findings []report.Finding
	for root, patterns := range dirs {
		t.Chdir(root)
		// The accesses of tests count in the statistics of the locks module, so
		// a run with the tests can miss a finding of a run without them. The
		// test files of an old commit can also have type errors with the
		// installed version of Go: one complete run is enough.
		complete := false
		var problem error
		modes := []string{"-include-tests=false"}
		if includeTests {
			modes = append(modes, "-include-tests")
		}
		for _, tests := range modes {
			out := filepath.Join(t.TempDir(), "findings.json")
			args := append([]string{tests, "-config=", "-enable=" + rules, "-format=json", "-out=" + out}, patterns...)
			status, _, errOut := gotcha(t, args...)
			if status != exitClean && status != exitFindings {
				problem = errors.New(firstLine(errOut))
				continue
			}
			complete = true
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
			findings = append(findings, doc.Findings...)
		}
		if !complete {
			return nil, problem
		}
	}
	for i := range findings {
		f := &findings[i]
		f.File = relative(f.File)
		for j := range f.Evidence {
			f.Evidence[j].File = relative(f.Evidence[j].File)
		}
	}
	return findings, nil
}

// repairedModule creates a git repository with files at HEAD^ and file updated
// to after at HEAD, returning its directory.
func repairedModule(t *testing.T, files map[string]string, file, after string) string {
	t.Helper()
	repo := module(t, files)
	git(t, repo, "init", "-q")
	commit := func(msg string) {
		git(t, repo, "add", ".")
		git(t, repo, "-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "--no-gpg-sign", "-qm", msg)
	}
	commit("before")
	write(t, filepath.Join(repo, file), after)
	commit("after")
	return repo
}

// git runs a Git command in dir and returns its output. The test fails
// if the command fails.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}
