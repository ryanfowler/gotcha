package leaks

import (
	"slices"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// Each rule of the modules leaks and security has a check, and each check has a
// rule of these modules.
func TestChecks(t *testing.T) {
	t.Parallel()
	rules := slices.Concat(report.RulesOf(report.ModuleLeaks), report.RulesOf(report.ModuleSecurity))
	known := make(map[string]bool)
	for _, rule := range rules {
		known[rule.ID] = true
	}
	checked := make(map[string]bool)
	for _, check := range checks {
		if !known[check.rule] {
			t.Errorf("a check has the rule %q, which is not in the modules of this package", check.rule)
		}
		checked[check.rule] = true
	}
	for _, rule := range rules {
		if !checked[rule.ID] {
			t.Errorf("no check looks for the findings of %s", rule.ID)
		}
	}
}
