package reach

import (
	"slices"
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestJoinPartial checks that a program without some of its packages does not remove a
// finding because the known code shows no defect, and that it still proves a defect.
func TestJoinPartial(t *testing.T) {
	summaries := []*Summary{{
		Package: "p",
		Entries: []entry{{Func: "(*p.S).ServeHTTP", Frame: []root{{Type: "p.S"}}, In: "p.main"}},
		// Each known call of set passes a new object.
		Calls: []call{{Caller: "p.main", Callee: "p.set", New: []int{0}}},
		Data: []datum{{
			Name: "p.S.env", Consequence: report.ConsequenceCorruption,
			Uses: []use{{
				Access: claim.Access{Place: claim.Place{Func: "(*p.S).ServeHTTP"}, Write: true},
				Symbol: "(*S).ServeHTTP", File: "p.go", Line: 10, Lazy: true, Filled: "p.S.env",
			}},
		}},
		Made: []string{"p.S"}, // and no package makes one without a value
	}}
	access := func(fn string) claim.Access { return claim.Access{Place: claim.Place{Func: fn}} }
	finding := func(c *claim.Claim) []claim.Finding {
		return []claim.Finding{claim.Of(report.Finding{Rule: report.RuleUnlockedOutlier, Package: "p", Symbol: "f", Line: 1,
			Impact: report.Impact{Confidence: report.ConfidenceLikely}}, c)}
	}
	private := finding(&claim.Claim{Use: access("p.set"), Private: &claim.Place{Func: "p.set"}})
	proven := finding(&claim.Claim{Use: access("(*p.S).ServeHTTP"), Changes: []claim.Access{access("(*p.S).ServeHTTP")}, Needs: claim.Proof})

	for _, tc := range []struct {
		name string
		join func([]*Summary) *Program
		want int // the findings that only a complete program removes
	}{
		{"complete", Join, 0},
		{"partial", JoinPartial, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.join(summaries)
			if got := p.Settle(private); len(got) != tc.want {
				t.Errorf("private object: %d findings, want %d", len(got), tc.want)
			}
			if got := p.Races(map[string]bool{report.RuleLazyInitRace: true}); len(got) != tc.want {
				t.Errorf("field with a value: %d findings, want %d", len(got), tc.want)
			}
			if got := p.Settle(proven); len(got) != 1 || got[0].Confidence != report.ConfidenceProven {
				t.Errorf("proof: findings = %+v, want one that is proven", got)
			}
		})
	}
}

// TestSettingOfOtherCode checks a finding that is wrong if the program has a setting: only all the code of the
// program shows that no package has it.
func TestSettingOfOtherCode(t *testing.T) {
	rule, _ := report.LookupRule(report.RuleSelfDeadlock)
	f := claim.Of(report.Finding{Rule: rule.ID, Package: "p", Impact: rule.Impact()}, nil)
	f.Unless = claim.FiberCopies
	library, command := &Summary{Package: "p"}, &Summary{Package: "main", Command: true, Needs: []string{"p"}}
	with := &Summary{Package: "main", Command: true, Settings: []claim.Setting{claim.FiberCopies}}
	for _, tc := range []struct {
		name string
		p    *Program
		want []string // the confidence of each finding
	}{
		{"the whole program", Join([]*Summary{library, command}), []string{report.ConfidenceProven}},
		{"a library", Join([]*Summary{library}), []string{report.ConfidenceLikely}},
		{"a package without a summary", Join([]*Summary{command}), []string{report.ConfidenceLikely}},
		{"a package with an error", JoinPartial([]*Summary{library, command}), []string{report.ConfidenceLikely}},
		{"the setting", Join([]*Summary{library, with}), nil},
	} {
		var got []string
		for _, f := range tc.p.Settle([]claim.Finding{f}) {
			got = append(got, f.Confidence)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: confidence %q, want %q", tc.name, got, tc.want)
		}
	}
}
