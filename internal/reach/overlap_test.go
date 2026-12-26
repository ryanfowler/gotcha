package reach

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSettle checks what happens to a finding with and without the evidence that it needs.
func TestSettle(t *testing.T) {
	// Two handlers of one server. Only read and write run in requests.
	p := Join([]*Summary{{
		Package: "p",
		Entries: []entry{
			{Func: "p.read", Frame: []root{{Type: "p.S"}}, In: "p.main"},
			{Func: "p.write", Frame: []root{{Type: "p.S"}}, In: "p.main"},
		},
		Calls: []call{{Caller: "p.main", Callee: "p.change", Async: true, Frame: []root{{Type: "p.S"}}}},
	}})
	access := func(fn string) claim.Access { return claim.Access{Place: claim.Place{Func: fn}} }
	finding := func(symbol string, line int, c *claim.Claim) claim.Finding {
		return claim.Of(report.Finding{Rule: report.RuleProtectedData, Package: "p", Symbol: symbol, Line: line,
			Impact: report.Impact{Confidence: report.ConfidenceLikely}}, c)
	}
	proven := func(needs claim.Evidence) *claim.Claim {
		return &claim.Claim{Use: access("p.read"), Changes: []claim.Access{access("p.write")}, Needs: needs}
	}
	open := func(needs claim.Evidence) *claim.Claim {
		return &claim.Claim{Use: access("p.other"), Changes: []claim.Access{access("p.write")}, Needs: needs}
	}
	// The program shows only the types of the objects of these two runs.
	supported := &claim.Claim{Use: access("p.read"), Changes: []claim.Access{access("p.change")}, Needs: claim.Support}
	repeats := finding("a", 1, nil)
	repeats.Repeats = "p.other"
	again := finding("b", 1, nil)
	again.Repeats = "p.read"
	fixable := finding("a", 1, open(claim.Support))
	fixable.Fixes = []report.SuggestedFix{{Message: "use the lock"}}
	for _, tc := range []struct {
		name     string
		findings []claim.Finding
		want     []string // the confidence of each result
	}{
		{"no claim", []claim.Finding{finding("a", 1, nil)}, []string{report.ConfidenceLikely}},
		{"no need", []claim.Finding{finding("a", 1, open(claim.None))}, []string{report.ConfidenceLikely}},
		{"proof", []claim.Finding{finding("a", 1, proven(claim.Proof))}, []string{report.ConfidenceProven}},
		{"no proof", []claim.Finding{finding("a", 1, open(claim.Proof))}, []string{report.ConfidenceUnsupported}},
		{"nothing to support", []claim.Finding{finding("a", 1, claim.NeedSupport(nil))}, []string{report.ConfidenceUnsupported}},
		{"no repeated runs", []claim.Finding{repeats}, []string{report.ConfidenceUnsupported}},
		{"two places in one function", []claim.Finding{finding("a", 1, open(claim.Support)), finding("a", 2, open(claim.Support))}, []string{report.ConfidenceUnsupported}},
		{"a fix", []claim.Finding{fixable}, []string{report.ConfidenceUnsupported}},
		{"repeated runs at the place", []claim.Finding{finding("a", 1, open(claim.Support)), again}, []string{report.ConfidenceLikely}},
		{"a better finding at the place", []claim.Finding{finding("a", 1, open(claim.Support)), finding("b", 1, nil)}, []string{report.ConfidenceLikely}},
		{"a proven finding after a supported one", []claim.Finding{finding("a", 1, supported), finding("a", 2, proven(claim.Support))}, []string{report.ConfidenceProven}},
		{"a supported finding", []claim.Finding{finding("a", 1, supported)}, []string{report.ConfidenceLikely}},
		{"a better finding in the function", []claim.Finding{finding("a", 1, open(claim.Support)), finding("a", 2, proven(claim.Support))}, []string{report.ConfidenceProven}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := p.Settle(tc.findings)
			if len(got) != len(tc.want) {
				t.Fatalf("%d findings, want %d", len(got), len(tc.want))
			}
			for i, f := range got {
				if f.Confidence == report.ConfidenceUnsupported && len(f.Fixes) > 0 {
					t.Error("an unsupported finding has an automatic fix")
				}
				if f.Confidence != tc.want[i] {
					t.Errorf("confidence %q, want %q", f.Confidence, tc.want[i])
				}
			}
		})
	}
}

func TestDeadlockTrigger(t *testing.T) {
	p := Join([]*Summary{{
		Package: "p",
		Entries: []entry{
			{Func: "p.orderAB", Frame: []root{{Type: "p.S"}}, In: "p.main"},
			{Func: "p.orderBA", Frame: []root{{Type: "p.S"}}, In: "p.main"},
		},
	}})
	c := &claim.Claim{
		Use:      claim.Access{Place: claim.Place{Func: "p.orderBA"}},
		Changes:  []claim.Access{{Place: claim.Place{Func: "p.orderAB"}}},
		Deadlock: true,
	}
	f := claim.Of(report.Finding{
		Rule:    report.RuleLockOrder,
		Package: "p",
		Symbol:  "p.orderBA:S.a<->S.b",
		Line:    10,
		Impact:  report.Impact{Confidence: report.ConfidenceLikely},
	}, c)
	got := p.Settle([]claim.Finding{f})
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	if !strings.Contains(got[0].Trigger, "runs the opposite lock order") {
		t.Errorf("Trigger = %q, want substring %q", got[0].Trigger, "runs the opposite lock order")
	}
}

func TestProtectedDataPrivateSuppressed(t *testing.T) {
	p := Join([]*Summary{{
		Package: "p",
		Calls: []call{
			{Caller: "p.New", Callee: "p.initField", New: []int{0}},
		},
	}})
	c := &claim.Claim{
		Use:     claim.Access{Place: claim.Place{Func: "p.initField"}},
		Changes: []claim.Access{{Place: claim.Place{Func: "p.write"}}},
		Private: &claim.Place{Func: "p.initField"},
	}
	f := claim.Of(report.Finding{
		Rule:    report.RuleProtectedData,
		Package: "p",
		Symbol:  "p.initField:S.x",
		Line:    20,
		Impact:  report.Impact{Confidence: report.ConfidenceLikely},
	}, c)
	if got := p.Settle([]claim.Finding{f}); len(got) != 0 {
		t.Fatalf("got %d findings for private protected-data access, want 0", len(got))
	}
}
