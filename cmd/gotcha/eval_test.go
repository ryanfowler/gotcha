package main

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/races"
)

// evalEnv captures the reproducible environment metadata for benchmark and
// precision runs.
type evalEnv struct {
	AnalyzerRev  string
	GoVersion    string
	Platform     string
	Rules        string
	IncludeTests string
	Cache        string
}

func currentEvalEnv(rules, includeTests string) evalEnv {
	cache := os.Getenv("GOTCHA_CACHE")
	if cache == "" {
		cache = "default"
	}
	if rules == "" {
		rules = "default"
	}
	return evalEnv{
		AnalyzerRev:  analyzerRevision(),
		GoVersion:    runtime.Version(),
		Platform:     runtime.GOOS + "/" + runtime.GOARCH,
		Rules:        rules,
		IncludeTests: includeTests,
		Cache:        cache,
	}
}

func logEvalEnv(t *testing.T, env evalEnv) {
	t.Helper()
	t.Logf("eval env: rev=%s go=%s platform=%s rules=%s include_tests=%s cache=%s",
		env.AnalyzerRev, env.GoVersion, env.Platform, env.Rules, env.IncludeTests, env.Cache)
}

func analyzerRevision() string {
	cmd := exec.Command("git", "rev-parse", "--short=12", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func readRaceStats(file string) (races.Stats, error) {
	total := races.Stats{Pairs: make(map[string]int)}
	data, err := os.ReadFile(file)
	if err != nil {
		return total, err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var one races.Stats
		if err := json.Unmarshal([]byte(line), &one); err != nil {
			return total, err
		}
		for why, n := range one.Pairs {
			total.Pairs[why] += n
		}
		total.Conditional += one.Conditional
		total.UnknownGo += one.UnknownGo
		total.InterfaceCalls += one.InterfaceCalls
		total.FuncValueCalls += one.FuncValueCalls
		total.TruncatedAccesses += one.TruncatedAccesses
		total.TruncatedSpawns += one.TruncatedSpawns
		total.TruncatedFacts += one.TruncatedFacts
		total.RefinedSummaries += one.RefinedSummaries
	}
	return total, nil
}

func logSummaryTruncations(t *testing.T, file string) {
	t.Helper()
	total, err := readRaceStats(file)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("read race stats %s: %v", file, err)
		}
		return
	}
	t.Logf("summary truncations: accesses=%d spawns=%d facts=%d refined=%d",
		total.TruncatedAccesses, total.TruncatedSpawns, total.TruncatedFacts, total.RefinedSummaries)
}

func logRankedReasons(t *testing.T, pairs map[string]int) {
	t.Helper()
	reasons := slices.Sorted(maps.Keys(pairs))
	slices.SortStableFunc(reasons, func(a, b string) int { return pairs[b] - pairs[a] })
	for _, why := range reasons {
		t.Logf("  %-10s %6d", why, pairs[why])
	}
}

func TestEvalMetrics(t *testing.T) {
	env := currentEvalEnv("", "false")
	if env.GoVersion == "" || env.Platform == "" || env.Rules != "default" {
		t.Fatalf("unexpected eval env: %+v", env)
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if rss := peakRSSMiB(); rss <= 0 {
			t.Fatalf("expected positive peak RSS, got %d", rss)
		}
	}

	statsFile := t.TempDir() + "/stats.jsonl"
	content := `{"pairs":{"same":2,"lock":5},"truncatedAccesses":1,"truncatedSpawns":2,"truncatedFacts":3,"refinedSummaries":4}` + "\n" +
		`{"pairs":{"lock":3},"truncatedAccesses":4,"truncatedSpawns":0,"truncatedFacts":1,"refinedSummaries":2}` + "\n"
	if err := os.WriteFile(statsFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := readRaceStats(statsFile)
	if err != nil {
		t.Fatal(err)
	}
	if got.Pairs["lock"] != 8 || got.Pairs["same"] != 2 {
		t.Fatalf("unexpected pairs: %+v", got.Pairs)
	}
	if got.TruncatedAccesses != 5 || got.TruncatedSpawns != 2 || got.TruncatedFacts != 4 || got.RefinedSummaries != 6 {
		t.Fatalf("unexpected truncation counts: %+v", got)
	}
}
