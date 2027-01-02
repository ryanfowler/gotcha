package races_test

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestProvenRaceFirst checks that a proven race comes before a likely one for the same memory, and that a race that a different function reports
// stays one finding.
func TestProvenRaceFirst(t *testing.T) {
	t.Parallel()
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": `package p

type T struct{ n int }

func (t *T) set()   { t.n = 1 }
func (t *T) start() { for i := 0; i < 2; i++ { go t.set() } }

func Once(a bool) int {
	x := 0
	for i := 0; i < 2; i++ { go func() { x = 1 }() }
	return x
}

func Many(a bool) int {
	x := 0
	for i := 0; i < 2; i++ { go func() { x = 1 }() }
` + strings.Repeat("\tif a { _ = x }\n", 40) + `	return x
}

func TwoVariables(a bool) int {
	x, y := 0, 0
	for i := 0; i < 2; i++ { go func() { x = 1; y = 1 }() }
	return x + y
}

// The method start reports the two writes, also for these functions.
func First() int  { t := &T{}; for i := 0; i < 2; i++ { go t.set() }; return t.n }
func Second() int { t := &T{}; for i := 0; i < 2; i++ { go t.set() }; return t.n }
func Third() int  { t := &T{}; t.start(); return t.n }
`})
	want := map[string]string{
		"Once:x": report.ConfidenceProven, "Many:x": report.ConfidenceProven,
		"TwoVariables:x": report.ConfidenceProven, "TwoVariables:y": report.ConfidenceProven,
		"(*T).start:t.n": report.ConfidenceProven, "Third:T.n": report.ConfidenceProven,
		"First:T.n": report.ConfidenceLikely, "Second:T.n": report.ConfidenceLikely,
	}
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	for _, r := range analyzertest.Run(discard{t}, dir, analyzer, "p") {
		for _, f := range r.Result.(*races.Result).Findings {
			if want[f.Symbol] != f.Confidence {
				t.Errorf("%s: got %q, want %q", f.Symbol, f.Confidence, want[f.Symbol])
			}
			delete(want, f.Symbol)
		}
	}
	if len(want) > 0 {
		t.Errorf("no finding for %v", want)
	}
}
