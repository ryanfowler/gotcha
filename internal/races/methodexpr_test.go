package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMethodExpressions checks that a call of a method expression, such as (*S).Update(s), gives the same result as the ordinary call
// s.Update() or a method value.
func TestMethodExpressions(t *testing.T) {
	t.Parallel()
	const race = report.ConfidenceProven
	cases := []struct{ name, confidence, code string }{
		{"ordinary", race, "go s.Update(); return s.Value()"},
		{"methodvalue", race, "f := s.Update; go f(); return s.Value()"},
		{"start", race, "go (*S).Update(s); return s.Value()"},
		{"read", race, "go s.Update(); return (*S).Value(s)"},
		{"both", race, "go (*S).Update(s); return (*S).Value(s)"},
		{"field", race, "go (*S).Update(s); return s.n"},
		{"literal", race, "go func() { (*S).Update(s) }(); return s.Value()"},
		{"variable", race, "f := (*S).Update; go f(s); return s.Value()"},
		{"argument", race, "go (*S).Add(s, 2); return s.Value()"},
		{"generic", race, "g := &G[int]{}; go (*G[int]).Set(g, 1); return g.v"},
		{"embeddedfield", race, "o := &struct{ S }{}; go (*S).Update(&o.S); return o.Value()"},

		{"otherreceiver", "", "go (*S).Update(s); return (*S).Value(other)"},
		{"locked", "", "go (*S).Update(s); return (*S).Locked(s)"},
		{"callerlock", "", "go (*S).Update(s); s.mu.Lock(); defer s.mu.Unlock(); return (*S).Value(s)"},
		{"lockexpression", "", "go s.Update(); (*sync.Mutex).Lock(&s.mu); defer (*sync.Mutex).Unlock(&s.mu); return s.Value()"},
		{"lockmethod", "", "go (*S).Update(s); (*S).Enter(s); defer (*S).Leave(s); return (*S).Value(s)"},
		{"joined", "", "s.wg.Add(1); go (*S).Work(s); s.wg.Wait(); return (*S).Value(s)"},
		{"joinexpression", "", "(*sync.WaitGroup).Add(&s.wg, 1); go (*S).Work(s); (*sync.WaitGroup).Wait(&s.wg); return s.Value()"},
		{"before", "", "n := (*S).Value(s); go (*S).Update(s); return n"},
		{"genericreceiver", "", "g, h := &G[int]{}, &G[int]{}; go (*G[int]).Set(g, 1); return h.v"},
	}
	files := make(map[string]string)
	pkgs := make([]string, len(cases))
	for i, tc := range cases {
		pkgs[i] = tc.name
		files[tc.name+"/a.go"] = "package " + tc.name + `

import "sync"

type S struct {
	mu sync.Mutex
	wg sync.WaitGroup
	n  int
}

func (s *S) Update()     { s.mu.Lock(); s.n++; s.mu.Unlock() }
func (s *S) Add(k int)   { s.mu.Lock(); s.n += k; s.mu.Unlock() }
func (s *S) Value() int  { return s.n }
func (s *S) Locked() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *S) Enter()      { s.mu.Lock() }
func (s *S) Leave()      { s.mu.Unlock() }
func (s *S) Work()       { defer s.wg.Done(); s.Update() }

type G[T any] struct{ v T }

func (g *G[T]) Set(v T) { g.v = v }

func Run() int {
	s, other := &S{}, &S{}
	_, _ = s, other
	` + tc.code + "\n}\n"
	}
	got := make(map[string]string)
	for _, r := range analyzertest.Run(discard{t}, analyzertest.WriteFiles(t, files), races.NewAnalyzer(races.Config{}), pkgs...) {
		for _, f := range r.Result.(*races.Result).Findings {
			if f.Rule != report.RuleGoroutineRace {
				t.Errorf("%s: an unexpected finding of %s", r.Pass.Pkg.Path(), f.Rule)
			}
			got[r.Pass.Pkg.Path()] = f.Confidence
		}
	}
	for _, tc := range cases {
		if got[tc.name] != tc.confidence {
			t.Errorf("%s: the finding is %q, want %q", tc.name, got[tc.name], tc.confidence)
		}
	}
}
