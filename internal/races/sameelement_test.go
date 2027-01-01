package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSameElement checks two accesses through one element that the code selects one time from a map or a slice. The methods of the element
// make the accesses: Update has a lock, and Value has none.
func TestSameElement(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, confidence, code string }{
		{"entry", report.ConfidenceProven, "func (r *R) Run(k string) int { s := r.named[k]; go s.Update(); return s.Value() }"},
		{"entryok", report.ConfidenceProven, `func (r *R) Run(k string) int {
			r.mu.Lock()
			s, ok := r.named[k]
			r.mu.Unlock()
			if !ok {
				return 0
			}
			go s.Update()
			return s.Value()
		}`},
		{"pointer", report.ConfidenceProven, "func (r *R) Run(i int) int { s := r.all[i]; go s.Update(); return s.Value() }"},
		{"address", report.ConfidenceProven, "func (r *R) Run(i int) int { s := &r.values[i]; go s.Update(); return s.Value() }"},
		{"global", report.ConfidenceProven, "func Run(k string) int { s := byName[k]; go s.Update(); return s.Value() }"},
		{"captured", report.ConfidenceProven, "func (r *R) Run(k string) int { s := r.named[k]; go func() { s.Update() }(); return s.Value() }"},
		{"helper", report.ConfidenceProven, "func start(s *S) { go s.Update() }; func (r *R) Run(k string) int { s := r.named[k]; start(s); return s.Value() }"},
		{"twostarts", report.ConfidenceProven, "func (r *R) Run(k string) { s := r.named[k]; go s.Update(); go s.Value() }"},
		{"iteration", report.ConfidenceProven, "func (r *R) Run(ks []string) { for _, k := range ks { s := r.named[k]; go s.Update(); s.Value() } }"},

		// Something orders the two accesses.
		{"locked", "", "func (r *R) Run(k string) int { s := r.named[k]; go s.Update(); return s.Locked() }"},
		{"callerlock", "", "func (r *R) Run(k string) int { s := r.named[k]; s.mu.Lock(); defer s.mu.Unlock(); go s.Update(); return s.Value() }"},
		{"channel", "", "func (r *R) Run(k string) int { s := r.named[k]; go func() { s.Update(); close(s.done) }(); <-s.done; return s.Value() }"},
		{"group", "", "func (r *R) Run(k string) int { s := r.named[k]; s.wg.Add(1); go func() { defer s.wg.Done(); s.Update() }(); s.wg.Wait(); return s.Value() }"},
		{"before", "", "func (r *R) Run(k string) int { s := r.named[k]; v := s.Value(); go s.Update(); return v }"},
		{"reads", "", "func (r *R) Run(k string) int { s := r.named[k]; go s.Locked(); return s.Value() }"},

		// The two elements can be different.
		{"twokeys", "", "func (r *R) Run(a, b string) int { s, o := r.named[a], r.named[b]; go s.Update(); return o.Value() }"},
		{"twoindexes", "", "func (r *R) Run(a, b int) int { s, o := &r.values[a], &r.values[b]; go s.Update(); return o.Value() }"},
		{"nextiteration", "", "func (r *R) Run(ks []string) { for _, k := range ks { s := r.named[k]; s.Value(); go s.Update() } }"},
		{"nested", "", `func (s *S) updatePart(k string) { s.parts[k].Update() }
			func (s *S) part(k string) int { return s.parts[k].Value() }
			func (r *R) Run(k, a, b string) int { s := r.named[k]; go s.updatePart(a); return s.part(b) }`},
		{"nestedinrange", "", `func (s *S) updatePart(k string) { s.parts[k].Update() }
			func (s *S) part(k string) int { return s.parts[k].Value() }
			func (r *R) Run(a, b string) { for _, s := range r.named { go s.updatePart(a); s.part(b); return } }`},

		// Each call of the function selects an element. The instruction is the same, but the element can be different.
		{"twocalls", "", "func update(k string) { s := byName[k]; s.n++ }; func Run(a, b string) { go update(a); update(b) }"},
		{"twogoroutines", "", "func update(k string) { s := byName[k]; s.n++ }; func Run(a, b string) { go update(a); go update(b) }"},
		{"twocallsoffield", "", "func (r *R) update(k string) { s := r.named[k]; s.n++ }; func (r *R) Run(a, b string) { go r.update(a); r.update(b) }"},
		{"callsinloop", "", "func update(k string) { s := byName[k]; s.n++ }; func Run(ks []string) { for _, k := range ks { go update(k) } }"},
		{"callsofclosure", "", "func Run(a, b string) { update := func(k string) { s := byName[k]; s.n++ }; go func() { update(a) }(); update(b) }"},
		{"requests", "", `func Run() { http.HandleFunc("/", func(_ http.ResponseWriter, r *http.Request) { s := byName[r.URL.Path]; s.n++ }) }`},
	}
	files := make(map[string]string)
	pkgs := make([]string, len(cases))
	for i, tc := range cases {
		pkgs[i] = tc.name
		files[tc.name+"/a.go"] = "package " + tc.name + `

import (
	"net/http"
	"sync"
)

var _ http.Handler

type S struct {
	mu    sync.Mutex
	wg    sync.WaitGroup
	done  chan struct{}
	n     int
	parts map[string]*S
}

func (s *S) Update()     { s.mu.Lock(); s.n++; s.mu.Unlock() }
func (s *S) Value() int  { return s.n }
func (s *S) Locked() int { s.mu.Lock(); defer s.mu.Unlock(); return s.n }

type R struct {
	mu     sync.Mutex
	named  map[string]*S
	all    []*S
	values []S
}

func (r *R) Add(k string, s *S) { r.mu.Lock(); r.named[k] = s; r.mu.Unlock() }

var byName = map[string]*S{}

` + tc.code + "\n"
	}
	got := make(map[string]string)
	for _, r := range analyzertest.Run(discard{t}, analyzertest.WriteFiles(t, files), races.NewAnalyzer(races.Config{}), pkgs...) {
		for _, f := range r.Result.(*races.Result).Findings {
			if f.Rule == report.RuleGoroutineRace {
				got[r.Pass.Pkg.Path()] = f.Confidence
			}
		}
	}
	for _, tc := range cases {
		if got[tc.name] != tc.confidence {
			t.Errorf("%s: the finding is %q, want %q", tc.name, got[tc.name], tc.confidence)
		}
	}
}
