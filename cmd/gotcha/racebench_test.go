package main

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/report"
)

// raceBenchFile lists real data races that a person read and classified.
const raceBenchFile = "testdata/racefixes.json"

// defaultBenchRules runs only the default rule selection (empty -enable).
const defaultBenchRules = ""

// benchRules are the rules that can find a data race. The benchmark also
// runs the opt-in rules.
const benchRules = "races,locks,protected-data,mixed-atomic-access,unlocked-access-outlier,pool-put-after-failed-request,write-through-shallow-copy,append-to-package-slice"

// benchAccessSite records a conflicting access location before and after a fix.
type benchAccessSite struct {
	File   string `json:"file"`
	Before int    `json:"before"`
	After  int    `json:"after"`
}

// benchRace is one commit that repairs a data race.
type benchRace struct {
	Repo   string `json:"repo"` // the name of the directory in the corpus
	Commit string `json:"commit"`
	// Class tells what the code does wrong:
	//
	//   - guard: it uses a variable without the lock that protects it
	//     in other places;
	//   - escape: it gets shared data in a correct way, and then uses or
	//     changes the data without protection;
	//   - order: a goroutine starts too early or ends too late;
	//   - atomic: it mixes atomic and plain accesses;
	//   - append: append writes into a buffer that other code shares;
	//   - none: nothing protects the data at any place.
	Class string `json:"class"`
	Why   string `json:"why"`
	// At lists more lines of the race, as "file:line" from before the
	// commit, for a commit that does not change each side of the race.
	At []string `json:"at,omitempty"`
	// Sites records conflicting access lines before and after the fix for
	// holdout paired-revision verification (TestRaceHoldout).
	Sites []benchAccessSite `json:"sites,omitempty"`
	// Found is the rule that finds the race, or "" if no rule does.
	Found string `json:"found,omitempty"`
	// FoundDefault is the default-enabled rule that finds the race, if any.
	FoundDefault string `json:"found_default,omitempty"`
	// Other is a rule that finds a different defect on the same lines.
	Other string `json:"other,omitempty"`
}

// TestRaceBench tells how many real data races gotcha finds. It runs
// gotcha on the code before each commit of the list. A race counts as
// found only if a finding has the defect on a line that the commit
// changes, on a line next to it, or on a line that the list names.
//
// The test fails if gotcha does not find a race that the list marks as
// found. It also fails for a race that gotcha finds and the list does not
// mark: read the finding, and add the field "found" if the finding is
// about the race.
//
// The corpus is a directory of Git repositories with their history. Name
// the directory to run the test:
//
//	GOTCHA_CORPUS=/path/to/modules go test -run TestRaceBench -v -timeout 110m ./cmd/gotcha
//
// The test makes a Git worktree for each commit and removes it again. The
// go command can download the modules that an old commit needs.
//
// The list is a sample: the newest small commits of each repository that
// mention a data race and change code outside of tests. The development of the
// rules used the first 31 races. Thus the share of the other races that the
// rules find is the better estimate for code that gotcha did not see before.
func TestRaceBench(t *testing.T) {
	corpus := os.Getenv("GOTCHA_CORPUS")
	if corpus == "" {
		t.Skip("GOTCHA_CORPUS is not set")
	}
	corpus, err := filepath.Abs(corpus)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(raceBenchFile)
	if err != nil {
		t.Fatal(err)
	}
	var list []benchRace
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatalf("%s: %v", raceBenchFile, err)
	}

	modes := []struct {
		name  string
		rules string
		check bool
	}{
		{name: "default", rules: defaultBenchRules, check: false},
		{name: "extended", rules: benchRules, check: true},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			stats := filepath.Join(t.TempDir(), "stats.jsonl")
			t.Setenv("GOTCHA_RACES_STATS", stats)
			defer logSummaryTruncations(t, stats)

			logEvalEnv(t, currentEvalEnv(mode.rules, "both"))
			start := time.Now()
			found, total := make(map[string]int), make(map[string]int) // by class
			var skipped, failed, unreviewedNearby int
			for _, race := range list {
				t.Run(race.Repo+"/"+race.Commit[:10], func(t *testing.T) {
					repo := filepath.Join(corpus, race.Repo)
					if _, err := os.Stat(filepath.Join(repo, ".git")); err != nil {
						skipped++
						t.Skip("the corpus does not contain the repository")
					}
					lines := changedLines(t, repo, race.Commit)
					for _, at := range race.At {
						file, line, _ := strings.Cut(at, ":")
						n, err := strconv.Atoi(line)
						if err != nil {
							t.Fatalf("%s: wrong line %q", raceBenchFile, at)
						}
						if lines[file] == nil {
							lines[file] = make(map[int]bool)
						}
						lines[file][n] = true
					}
					fix := raceFix{hash: race.Commit, files: slices.Sorted(maps.Keys(lines))}
					findings, err := findingsBefore(t, repo, fix, mode.rules)
					if err != nil {
						failed++
						t.Fatalf("the analysis did not complete: %v", err)
					}
					total[race.Class]++
					rules := raceCandidatesExcluding(findings, lines, race.Other)
					for _, f := range findings {
						if !isRaceOrGuardRule(f.Rule) || f.Rule == race.Other {
							continue
						}
						if onChangedLine(f, lines) {
							t.Logf("%s:%d: %s [%s]", f.File, f.Line, f.Message, f.Rule)
						} else if race.Found == "" && nearChangedLine(f, lines) {
							unreviewedNearby++
							// The fix can add the lock some lines before the access.
							t.Logf("candidate near the change (unreviewed), add the line to \"at\" if it is the race: %s:%d: %s [%s]", f.File, f.Line, f.Message, f.Rule)
						}
					}
					if len(rules) > 0 {
						found[race.Class]++
					}
					if mode.check {
						switch {
						case race.Found != "" && !slices.Contains(rules, race.Found):
							t.Errorf("%s does not find this race any more: %s", race.Found, race.Why)
						case race.Found == "" && len(rules) > 0:
							t.Errorf("new finding: if it is about this race, set \"found\" in %s: %s", raceBenchFile, race.Why)
						}
					} else if race.FoundDefault != "" && !slices.Contains(rules, race.FoundDefault) {
						t.Errorf("default rule %s does not find this race any more: %s", race.FoundDefault, race.Why)
					}
				})
			}
			foundAll, all := 0, 0
			for _, class := range slices.Sorted(maps.Keys(total)) {
				t.Logf("%-8s found %d of %d", class, found[class], total[class])
				foundAll += found[class]
				all += total[class]
			}
			t.Logf("%-8s found %d of %d (skipped=%d failed=%d unreviewed_nearby=%d elapsed=%s proc_peak_rss=%dMiB)",
				"all", foundAll, all, skipped, failed, unreviewedNearby, time.Since(start).Round(time.Millisecond), peakRSSMiB())
		})
	}
}

// nearChangedLine reports whether the finding is close to a line of the commit.
func nearChangedLine(f report.Finding, lines map[string]map[int]bool) bool {
	const distance = 15
	for n := range lines[f.File] {
		if f.Line-n <= distance && n-f.Line <= distance {
			return true
		}
	}
	return false
}

// onChangedLine reports whether the defect of a finding is on one of the
// lines. Other evidence steps, such as the start of a goroutine, do not
// count.
func onChangedLine(f report.Finding, lines map[string]map[int]bool) bool {
	if lines[f.File][f.Line] {
		return true
	}
	return slices.ContainsFunc(f.Evidence, func(e report.EvidenceStep) bool {
		return e.Kind == report.StepConflict && lines[e.File][e.Line]
	})
}

var hunk = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? `)

// changedLines returns the lines that a commit changes in each Go file,
// and the lines next to them, with the numbers from before the commit.
// Test files and new files do not count.
func changedLines(t *testing.T, repo, commit string) map[string]map[int]bool {
	t.Helper()
	out := make(map[string]map[int]bool)
	file := ""
	for _, line := range strings.Split(git(t, repo, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/", commit+"^", commit, "--", "*.go"), "\n") {
		if strings.HasPrefix(line, "diff --git ") {
			file = ""
		} else if name, ok := strings.CutPrefix(line, "--- a/"); ok && file == "" {
			file = name
		}
		m := hunk.FindStringSubmatch(line)
		if m == nil || file == "" || strings.HasSuffix(file, "_test.go") || strings.Contains("/"+file, "/vendor/") {
			continue
		}
		first, _ := strconv.Atoi(m[1])
		count := 1
		if m[2] != "" {
			count, _ = strconv.Atoi(m[2])
		}
		if out[file] == nil {
			out[file] = make(map[int]bool)
		}
		// A count of 0 means that the commit adds lines after first.
		for n := first - 1; n <= first+max(count, 1); n++ {
			out[file][n] = true
		}
	}
	return out
}
