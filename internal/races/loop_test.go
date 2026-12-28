package races_test

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestStartedOnce checks a go statement in a loop. The goroutines race only if one run of the function gets to the statement two times.
func TestStartedOnce(t *testing.T) {
	t.Parallel()
	const start = "go func() { s.n++ }()"
	cases := []struct{ name, confidence, code string }{
		{"one", "", "s := &S{}; const workers = 1; for i := 0; i < workers; i++ { GO }"},
		{"variable", "", "s := &S{}; workers := 1; for i := 0; i < workers; i++ { GO }"},
		{"rangeone", "", "s := &S{}; for range 1 { GO }"},
		{"element", "", "s := &S{}; for range []int{1} { GO }"},
		{"down", "", "s := &S{}; for i := 1; i > 0; i-- { GO }"},
		{"close", "", "c := make(chan int); for i := 0; i < 1; i++ { go func() { defer close(c); c <- 1 }() }"},
		{"step", "", "s := &S{}; for i := 0; i < 3; i += 5 { GO }"},
		{"smallest", "", "s := &S{}; for i := 0; i < min(1, k); i++ { GO }"},
		{"argument", "", "work(&S{}, 1); work(&S{}, 1) }; func work(p *S, n int) { s := &S{}; for i := 0; i < n; i++ { GO }"},
		{"twosteps", report.ConfidenceProven, "s := &S{}; for i := 0; i < 6; i += 5 { GO }"},
		{"smallesttwo", report.ConfidenceProven, "s := &S{}; for i := 0; i < min(2, k); i++ { GO }"},
		{"arguments", report.ConfidenceProven, "work(1); work(2) }; func work(n int) { s := &S{}; for i := 0; i < n; i++ { GO }"},
		{"exported", report.ConfidenceProven, "Work(1) }; func Work(n int) { s := &S{}; for i := 0; i < n; i++ { GO }"},
		{"wrapsup", report.ConfidenceProven, "s := &S{}; for i := uint8(250); i < 255; i += 10 { GO }"},
		{"wrapsdown", report.ConfidenceProven, "s := &S{}; for i := uint8(5); i >= 1; i -= 10 { GO }"},
		{"wrapsparameter", report.ConfidenceProven, "wrap(255) }; func wrap(n uint8) { s := &S{}; for i := uint8(250); i < n; i += 10 { GO }"},
		{"smalltype", "", "s := &S{}; for i := uint8(240); i < 245; i += 10 { GO }"},
		{"outer", report.ConfidenceProven, "s := &S{}; for range k { for i := 0; i < 1; i++ { GO } }"},
		{"field", report.ConfidenceLikely, "s := p; for range 4 { if s.done == nil { s.done = make(chan int); GO } }"},
		{"flag", report.ConfidenceLikely, "s := p; for range 4 { if !s.started { s.started = true; GO } }"},
		{"flagafter", report.ConfidenceLikely, "s := p; for range 4 { if s.started { continue }; GO; s.started = true }"},
		{"two", report.ConfidenceProven, "s := &S{}; const workers = 2; for i := 0; i < workers; i++ { GO }"},
		{"several", report.ConfidenceProven, "s := p; for range k { GO }"},
		{"elements", report.ConfidenceProven, "s := &S{}; for range []int{1, 2} { GO }"},
		{"later", report.ConfidenceProven, "s := p; for i := range 4 { if i > 0 { GO } }"},
		{"counter", report.ConfidenceLikely, "s := p; for range 4 { if s.k++; s.k == 3 { return }; GO }"},
		{"closetwo", report.ConfidenceProven, "c := make(chan int); for i := 0; i < k; i++ { go func() { defer close(c); c <- 1 }() }"},
	}
	files, pkgs := make(map[string]string), make([]string, 0, len(cases))
	for _, test := range cases {
		files[test.name+"/a.go"] = "package " + test.name + "\n\ntype S struct {\n\tn, k    int\n\tdone    chan int\n\tstarted bool\n}\n\nfunc Run(p *S, k int) {\n\t" +
			strings.Replace(test.code, "GO", start, 1) + "\n}\n"
		pkgs = append(pkgs, test.name)
	}
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleCloseRace: true}})
	got := make(map[string]string)
	for _, r := range analyzertest.Run(discard{t}, analyzertest.WriteFiles(t, files), analyzer, pkgs...) {
		for _, f := range r.Result.(*races.Result).Findings {
			got[r.Pass.Pkg.Path()] = f.Confidence
		}
	}
	for _, test := range cases {
		if got[test.name] != test.confidence {
			t.Errorf("%s: the finding is %q, want %q", test.name, got[test.name], test.confidence)
		}
	}
}
