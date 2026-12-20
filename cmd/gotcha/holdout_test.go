package main

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/report"
)

// Freeze the classification and both access locations before running Gotcha.
// Keep these projects out of rule development. Count candidates, not confirmed
// bugs: another defect can still occur at the same location.
type accessSite struct {
	file          string
	before, after int
}

var holdout = []struct {
	repo, commit, class string
	sites               []accessSite
}{
	// Subscription.StatusChanged reads status outside the lock.
	{"nats.go", "ea6006302a4888f6049cfa764e62631f3e998d63", "guard", []accessSite{{"nats.go", 4606, 4608}, {"nats.go", 4663, 4664}}},
	// applyNewSID writes sid after releasing the lock.
	{"nats.go", "d455dd93453cc16c0739dd2194469c3593f2d3f3", "guard", []accessSite{{"js.go", 2203, 2200}, {"nats.go", 5104, 5119}}},
	// resetOrderedConsumer mutates shared ConsumerConfig under sub.mu while upsertConsumer marshals it outside sub.mu.
	{"nats.go", "15d96caf3a5947dcfde1c84b613dd77205e9e892", "escape", []accessSite{{"js.go", 2275, 2280}, {"jsm.go", 500, 500}}},
	// WatchFiltered closes w.updates channel without holding w.mu while sends hold w.mu.
	{"nats.go", "1949406fa68390b46b1963f0f4a04ec972c5152d", "guard", []accessSite{{"jetstream/kv.go", 1294, 1296}, {"jetstream/kv.go", 1248, 1248}, {"jetstream/kv.go", 1257, 1257}, {"jetstream/kv.go", 1304, 1306}}},
	// WithHeaders aliases caller header map/slices across concurrent handlers.
	{"nats.go", "24a26d897bd26f02666c749e9052a0513a13cedc", "escape", []accessSite{{"micro/request.go", 167, 171}, {"micro/request.go", 171, 174}, {"micro/request.go", 172, 175}}},
	// The worker starts before inst is set.
	{"opentelemetry-go", "d760665e7af90e4acb71a4177098e17d2f2b3a74", "order", []accessSite{{"sdk/metric/periodic_reader.go", 154, 149}, {"sdk/metric/periodic_reader.go", 302, 302}}},
}

func isRaceOrGuardRule(rule string) bool {
	switch rule {
	case report.RuleGoroutineRace, report.RuleRequestRace, report.RuleLazyInitRace, report.RuleMixedAtomic, report.RulePoolUseAfterPut, report.RuleUnlockedFieldAccess, report.RuleUnlockedOutlier, report.RuleWriteUnderRLock, report.RuleProtectedData, report.RuleMapAfterUnlock:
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
			var complete, before, after, cleared int
			byClassTotal := make(map[string]int)
			byClassCleared := make(map[string]int)
			for _, r := range holdout {
				t.Run(r.repo+"/"+r.commit[:10], func(t *testing.T) {
					repo := filepath.Join(root, r.repo)
					match := func(rev string) []string {
						lines := make(map[string]map[int]bool)
						var files []string
						for _, site := range r.sites {
							if lines[site.file] == nil {
								lines[site.file] = make(map[int]bool)
								files = append(files, site.file)
							}
							n := site.before
							if rev == r.commit {
								n = site.after
							}
							lines[site.file][n] = true
						}
						findings, err := findingsAt(t, repo, rev, files, mode.rules, false)
						if err != nil {
							t.Fatal(err)
						}
						rules := raceCandidates(findings, lines)
						t.Logf("%s %s %v", r.class, rev, rules)
						return rules
					}
					a, b := match(r.commit+"^"), match(r.commit)
					complete++
					byClassTotal[r.class]++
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
						byClassCleared[r.class]++
					}
				})
			}
			for _, class := range slices.Sorted(maps.Keys(byClassTotal)) {
				t.Logf("  class %-8s %d of %d cleared", class, byClassCleared[class], byClassTotal[class])
			}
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
	for _, rev := range []string{"HEAD^", "HEAD"} {
		findings, err := findingsAt(t, repo, rev, []string{"demo.go"}, "", false)
		if err != nil {
			t.Fatal(err)
		}
		hit := len(raceCandidates(findings, map[string]map[int]bool{"demo.go": {2: true}})) > 0
		if hit != (rev == "HEAD^") {
			t.Fatalf("%s: unexpected findings %v", rev, findings)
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
