package races_test

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCostOfUnrelatedWait checks that unrelated-wait-race does not need much memory for each pair of accesses that a wait hides. It measures
// memory, because time is not reliable.
func TestCostOfUnrelatedWait(t *testing.T) {
	var starts, handlers, register strings.Builder
	for i := range 8 { // the functions give a very large number of pairs with each other
		fmt.Fprintf(&starts, "func f%d(t *T, f func()) { f(); f%d(t, func() { t.n++; f() }); go f%d(t, f) }\n", i, (i+1)%8, (3*i+1)%8)
	}
	for i := range 40 { // each handler waits for the same lock
		fmt.Fprintf(&register, "\tmux.HandleFunc(\"/%d\", s.h%d)\n", i, i)
		fmt.Fprintf(&handlers, "func (s *S) h%d(w http.ResponseWriter, r *http.Request) { s.mu.Lock(); s.m[r.URL.Path]++; s.mu.Unlock(); s.n++; fmt.Fprint(w, s.n) }\n", i)
	}
	for _, tt := range []struct {
		name, code string
		limit      uint64 // in MB
	}{
		{"accesses", "package p\n\ntype T struct{ n int }\n\n" + starts.String(), 500},
		{"signals", "package p\n\nimport (\n\t\"fmt\"\n\t\"net/http\"\n\t\"sync\"\n)\n\ntype S struct {\n\tmu sync.Mutex\n\tm  map[string]int\n\tn  int\n}\n\n" +
			"func New(mux *http.ServeMux) {\n\ts := &S{m: map[string]int{}}\n" + register.String() + "}\n\n" + handlers.String(), 10},
	} {
		t.Run(tt.name, func(t *testing.T) {
			analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleUnrelatedWait: true}})
			run := analyzer.Run
			var memory uint64
			analyzer.Run = func(pass *analysis.Pass) (any, error) {
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				result, err := run(pass)
				runtime.ReadMemStats(&after)
				memory = after.TotalAlloc - before.TotalAlloc
				return result, err
			}
			ignoreFindings := &analysis.Analyzer{
				Name: "ignore", Doc: "needs the result of the analyzer", Requires: []*analysis.Analyzer{analyzer},
				Run: func(*analysis.Pass) (any, error) { return nil, nil },
			}
			analyzertest.Run(t, analyzertest.WriteFiles(t, map[string]string{"p/p.go": tt.code}), ignoreFindings, "p")
			if memory > tt.limit<<20 {
				t.Errorf("the analyzer needs %d MB, want less than %d MB", memory>>20, tt.limit)
			}
		})
	}
}
