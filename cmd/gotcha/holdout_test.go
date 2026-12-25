package main

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/report"
)

// holdoutFile lists race fixes in projects that no ledger uses. A person
// recorded the class and both accesses of each race before gotcha ran on it.
// Do not use the misses to develop rules: that makes the measurement useless.
const holdoutFile = "testdata/holdout.json"

type holdoutList struct {
	Repos map[string]string `json:"repos"` // name -> URL
	Races []benchRace       `json:"races"`
}

func readHoldout(t *testing.T) holdoutList {
	t.Helper()
	var list holdoutList
	readJSON(t, holdoutFile, &list)
	return list
}

// TestHoldoutList checks that each race has the necessary data, and that its
// project is in no other ledger.
func TestHoldoutList(t *testing.T) {
	used := make(map[string]bool) // names and URLs, in lower case
	for _, file := range []string{"testdata/precision.json", "testdata/precision_optin.json"} {
		var ledger map[string]struct {
			URL string `json:"url"`
		}
		readJSON(t, file, &ledger)
		for name, project := range ledger {
			used[strings.ToLower(name)] = true
			used[strings.ToLower(project.URL)] = true
		}
	}
	var bench []benchRace
	readJSON(t, raceBenchFile, &bench)
	for _, race := range bench {
		used[strings.ToLower(race.Repo)] = true
	}

	list := readHoldout(t)
	seen := make(map[string]bool)
	for _, race := range list.Races {
		id := race.Repo + "/" + race.Commit
		url := list.Repos[race.Repo]
		if url == "" {
			t.Errorf("%s: the project has no URL", id)
		}
		if used[strings.ToLower(race.Repo)] || used[strings.ToLower(url)] {
			t.Errorf("%s: another ledger uses the project", id)
		}
		if seen[id] {
			t.Errorf("%s: two entries", id)
		}
		seen[id] = true
		if len(race.Commit) != 40 || race.Why == "" || len(race.Sites) < 2 ||
			!slices.Contains([]string{"guard", "escape", "order", "atomic", "append", "none"}, race.Class) {
			t.Errorf("%s: the entry is not complete", id)
		}
		for _, site := range race.Sites {
			if site.File == "" || site.Before <= 0 || site.After <= 0 {
				t.Errorf("%s: a site has no file or line", id)
			}
		}
		if race.Found != "" || race.FoundDefault != "" {
			t.Errorf("%s: the holdout does not record results", id)
		}
	}
}

func readJSON(t *testing.T, file string, v any) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
}

func isRaceOrGuardRule(rule string) bool {
	switch rule {
	case report.RuleGoroutineRace, report.RuleRequestRace, report.RuleLazyInitRace, report.RuleMixedAtomic, report.RulePoolUseAfterPut, report.RulePoolAfterFailure, report.RuleWriteAfterCopy, report.RulePackageAppend, report.RuleUnlockedFieldAccess, report.RuleUnlockedOutlier, report.RuleWriteUnderRLock, report.RuleProtectedData, report.RuleMapAfterUnlock:
		return true
	}
	return false
}

func raceCandidates(findings []report.Finding, lines map[string]map[int]bool) []string {
	return raceCandidatesExcluding(findings, lines, "")
}

func raceCandidatesExcluding(findings []report.Finding, lines map[string]map[int]bool, exclude string) []string {
	var rules []string
	for _, f := range findings {
		if !isRaceOrGuardRule(f.Rule) || f.Rule == exclude {
			continue
		}
		if onChangedLine(f, lines) && !slices.Contains(rules, f.Rule) {
			rules = append(rules, f.Rule)
		}
	}
	slices.Sort(rules)
	return rules
}

func TestRaceHoldout(t *testing.T) {
	dir := os.Getenv("GOTCHA_HOLDOUT")
	if dir == "" {
		t.Skip("GOTCHA_HOLDOUT is not set")
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []struct{ name, rules string }{{"default", ""}, {"extended", benchRules}} {
		t.Run(mode.name, func(t *testing.T) {
			stats := filepath.Join(t.TempDir(), "stats.jsonl")
			t.Setenv("GOTCHA_RACES_STATS", stats)
			defer logSummaryTruncations(t, stats)

			logEvalEnv(t, currentEvalEnv(mode.rules, "false"))
			start := time.Now()
			var complete, before, after, cleared, found, clearedCases int
			byClassTotal := make(map[string]int)
			byClassFound := make(map[string]int)
			byClassCleared := make(map[string]int)
			for _, r := range readHoldout(t).Races {
				t.Run(r.Repo+"/"+r.Commit[:10], func(t *testing.T) {
					repo := filepath.Join(root, r.Repo)
					match := func(rev string) []string {
						lines := make(map[string]map[int]bool)
						var files []string
						for _, site := range r.Sites {
							if lines[site.File] == nil {
								lines[site.File] = make(map[int]bool)
								files = append(files, site.File)
							}
							n := site.Before
							if rev == r.Commit {
								n = site.After
							}
							lines[site.File][n] = true
						}
						findings, err := findingsAt(t, repo, rev, files, mode.rules, false)
						if err != nil {
							t.Fatal(err)
						}
						rules := raceCandidates(findings, lines)
						t.Logf("%s %s %v", r.Class, rev, rules)
						return rules
					}
					a, b := match(r.Commit+"^"), match(r.Commit)
					complete++
					byClassTotal[r.Class]++
					if len(a) > 0 {
						byClassFound[r.Class]++
					}
					before += len(a)
					after += len(b)
					caseCleared := false
					for _, rule := range a {
						if !slices.Contains(b, rule) {
							cleared++
							caseCleared = true
							t.Logf("%s only before", rule)
						}
					}
					if caseCleared {
						byClassCleared[r.Class]++
					}
				})
			}
			for _, class := range slices.Sorted(maps.Keys(byClassTotal)) {
				t.Logf("  class %-8s %d of %d found, %d cleared by the fix", class, byClassFound[class], byClassTotal[class], byClassCleared[class])
				found += byClassFound[class]
				clearedCases += byClassCleared[class]
			}
			t.Logf("%d of %d races found, %d cleared by the fix", found, complete, clearedCases)
			t.Logf("%d complete, %d case/rule pairs before, %d after, %d only before (elapsed=%s proc_peak_rss=%dMiB)",
				complete, before, after, cleared, time.Since(start).Round(time.Millisecond), peakRSSMiB())
		})
	}
}

// A pilot with no hits cannot show that the harness recognizes a repair.
func TestHoldoutRepair(t *testing.T) {
	repo := module(t, map[string]string{"demo.go": "package demo\nfunc Read() int { var n int; go func(){n++}(); return n }\n"})
	git(t, repo, "init", "-q")
	commit := func() {
		git(t, repo, "add", "go.mod", "demo.go")
		git(t, repo, "-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "--no-gpg-sign", "-qm", "fixture")
	}
	commit()
	if err := os.WriteFile("demo.go", []byte("package demo\nfunc Read() int { var n int; n++; return n }\n"), 0644); err != nil {
		t.Fatal(err)
	}
	commit()
	for _, rules := range []string{defaultBenchRules, benchRules} {
		for _, rev := range []string{"HEAD^", "HEAD"} {
			findings, err := findingsAt(t, repo, rev, []string{"demo.go"}, rules, false)
			if err != nil {
				t.Fatal(err)
			}
			hit := len(raceCandidates(findings, map[string]map[int]bool{"demo.go": {2: true}})) > 0
			if hit != (rev == "HEAD^") {
				t.Fatalf("rules=%q %s: unexpected findings %v", rules, rev, findings)
			}
		}
	}
}

func TestRaceCandidates(t *testing.T) {
	findings := []report.Finding{
		{Rule: report.RuleResourceLeak, File: "demo.go", Line: 2},
		{Rule: report.RuleGoroutineRace, File: "other.go", Line: 3, Evidence: []report.EvidenceStep{{File: "demo.go", Line: 2, Kind: report.StepConflict}}},
		{Rule: report.RuleGoroutineRace, File: "demo.go", Line: 2},
	}
	got := raceCandidates(findings, map[string]map[int]bool{"demo.go": {2: true}})
	if !slices.Equal(got, []string{report.RuleGoroutineRace}) {
		t.Fatal(got)
	}
}
