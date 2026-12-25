package lockset_test

import (
	"bytes"
	"maps"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// TestModesExportSameFacts compares the facts of the three analyzers for net/http
// and all its dependencies.
func TestModesExportSameFacts(t *testing.T) {
	summaries := func(a *analysis.Analyzer) map[string][]byte {
		out := make(map[string][]byte)
		for _, res := range analyzertest.Run(noWants{}, t.TempDir(), a, "net/http") {
			for _, f := range res.Pass.AllObjectFacts() {
				data, err := facts.Encode(f.Fact)
				if err != nil {
					t.Fatal(err)
				}
				out[f.Object.Pkg().Path()+" "+f.Object.String()] = data
			}
		}
		return out
	}
	want := summaries(lockset.Analyzer)
	if len(want) < 1000 {
		t.Fatalf("got only %d facts", len(want))
	}
	for name, a := range map[string]*analysis.Analyzer{"accesses": lockset.AccessAnalyzer, "summary": lockset.SummaryAnalyzer} {
		got := summaries(a)
		if maps.EqualFunc(got, want, bytes.Equal) {
			continue
		}
		for obj := range want {
			if !bytes.Equal(got[obj], want[obj]) {
				t.Errorf("%s: the fact of %s is different", name, obj)
			}
		}
		for obj := range got {
			if want[obj] == nil {
				t.Errorf("%s: only this mode has a fact of %s", name, obj)
			}
		}
	}
}

// noWants ignores the facts, for which the source has no "want" comments.
type noWants struct{}

func (noWants) Errorf(string, ...any) {}
