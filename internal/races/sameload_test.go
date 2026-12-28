package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSameLoad checks two accesses through one pointer that the code loads one time from a field. A method gives the field a new pointer.
func TestSameLoad(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, confidence, code string }{
		{"captured", report.ConfidenceProven, "p := s.cur; go func() { p.n++ }(); println(p.n)"},
		{"argument", report.ConfidenceProven, "p := s.cur; go func(p *N) { p.n++ }(p); println(p.n)"},
		{"method", report.ConfidenceProven, "p := s.cur; go p.inc(); println(p.n)"},
		{"twostarts", report.ConfidenceProven, "p := s.cur; for range 3 { go func() { p.n++ }() }"},
		{"slice", report.ConfidenceProven, "b := s.batch; go func() { b[0]++ }(); println(b[0])"},
		{"replacedbefore", report.ConfidenceProven, "p := s.cur; s.cur = &N{}; go func() { p.n++ }(); println(p.n)"},
		{"onelock", report.ConfidenceProven, "p := s.cur; go func() { p.mu.Lock(); p.n++; p.mu.Unlock() }(); println(p.n)"},
		{"entry", report.ConfidenceProven, "p := s.named[\"a\"]; go func() { p.n++; close(p.done) }(); println(p.n); <-p.done"},
		{"element", report.ConfidenceProven, "p := s.all[0]; go func() { p.n++; close(p.done) }(); println(p.n); <-p.done"},
		{"nestedelement", report.ConfidenceProven, "p := s.inner.all[0]; go func() { p.n++ }(); println(p.n)"},
		{"nestedfield", report.ConfidenceProven, "p := s.cur.next; go func() { p.n++ }(); println(p.n)"},

		{"twoloads", "", "p := s.cur; s.cur = &N{}; go func() { p.n++ }(); println(s.cur.n)"},
		{"twovalues", "", "p := s.cur; go func(p *N) { p.n++ }(p); s.Reset(); p = s.cur; println(p.n)"},
		{"iterations", "", "for range 3 { p := s.cur; s.cur = &N{}; go func() { p.n++ }() }"},
		{"lock", "", "p := s.cur; go func() { p.mu.Lock(); p.n++; p.mu.Unlock() }(); p.mu.Lock(); println(p.n); p.mu.Unlock()"},
		{"group", "", "p := s.cur; p.wg.Add(1); go func() { defer p.wg.Done(); p.n++ }(); p.wg.Wait(); println(p.n)"},
		{"channel", "", "p := s.cur; go func() { p.n++; close(p.done) }(); <-p.done; println(p.n)"},
		{"channelofnewload", "", "p := s.cur; go func() { p.n++; close(p.done) }(); <-s.cur.done; println(p.n)"},
	}
	files := make(map[string]string)
	for _, tc := range cases {
		files[tc.name+"/a.go"] = "package " + tc.name + `

import "sync"

type N struct {
	n    int
	mu   sync.Mutex
	wg   sync.WaitGroup
	done chan struct{}
	next *N
}

func (n *N) inc() { n.n++ }

type S struct {
	cur   *N
	batch []int
	all   []*N
	named map[string]*N
	inner *S
}

func (s *S) Reset() {
	s.cur, s.batch = &N{done: make(chan struct{})}, make([]int, 1)
	s.all, s.named, s.inner = nil, map[string]*N{}, &S{}
}

func (s *S) Run() { ` + tc.code + " }\n"
	}
	pkgs := make([]string, len(cases))
	for i, tc := range cases {
		pkgs[i] = tc.name
	}
	got := make(map[string]string)
	for _, r := range analyzertest.Run(discard{t}, analyzertest.WriteFiles(t, files), races.NewAnalyzer(races.Config{}), pkgs...) {
		for _, f := range r.Result.(*races.Result).Findings {
			got[r.Pass.Pkg.Path()] = f.Confidence
		}
	}
	for _, tc := range cases {
		if got[tc.name] != tc.confidence {
			t.Errorf("%s: the finding is %q, want %q", tc.name, got[tc.name], tc.confidence)
		}
	}
}
