package suite

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
)

func config(enable, disable []string) Config {
	return Config{Locks: locks.DefaultConfig(), Enable: enable, Disable: disable}
}

func TestSelection(t *testing.T) {
	all := []string{"gotchalocks", "gotchaunsafe", "gotcharaces", "gotchaleaks"}
	for _, tc := range []struct {
		name            string
		enable, disable []string
		want            []string
	}{
		{"default", nil, nil, all},
		{"empty names", []string{"", " "}, []string{""}, all},
		{"one module", []string{"locks"}, nil, all[:1]},
		{"module off", nil, []string{"locks"}, all[1:]},
		{"races", []string{"races"}, nil, all[2:3]},
		{"leaks", []string{"leaks"}, nil, all[3:]},
		{"security", []string{"security"}, nil, all[3:]},
		{"one rule", []string{"legacy-header"}, nil, all[1:2]},
		{"rule off", nil, []string{"legacy-header"}, all},
		{"all rules of a module off", nil, []string{"unlocked-field-access", "unlocked-access-outlier", "protected-data", "write-under-rlock", "self-deadlock", "mismatched-unlock", "double-unlock", "missing-unlock", "cond-wait-unlocked", "map-use-after-unlock", "wait-with-lock"}, all[1:]},
	} {
		s, err := New(config(tc.enable, tc.disable))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		var got []string
		whole := false // the analysis of the whole program
		for _, a := range s.Analyzers {
			if a == reach.Analyzer {
				whole = true
			} else {
				got = append(got, a.Name)
			}
		}
		if want := !slices.Equal(got, []string{"gotchaunsafe"}); whole != want {
			t.Errorf("%s: the analysis of the whole program runs: %t, want %t", tc.name, whole, want)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: analyzers %v, want %v", tc.name, got, tc.want)
		}
		if err := analysis.Validate(s.Analyzers); err != nil {
			t.Errorf("%s: the analyzers are not valid: %v", tc.name, err)
		}
	}

	for _, tc := range []struct {
		name            string
		enable, disable []string
		want            bool
	}{
		{"default", nil, nil, false},
		{"module", []string{"locks"}, nil, false},
		{"rule", []string{report.RuleUnlockedOutlier}, nil, true},
		{"modules and rule", []string{"locks", "races", report.RuleUnlockedOutlier}, nil, true},
		{"all", []string{AllRules}, nil, true},
		{"all but the module", []string{AllRules}, []string{"locks"}, false},
		{"module off", []string{"unsafe", report.RuleUnlockedOutlier}, []string{"locks"}, false},
	} {
		s, err := New(config(tc.enable, tc.disable))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := s.rules[report.RuleUnlockedOutlier]; got != tc.want {
			t.Errorf("%s: all findings of the rule selected: %t, want %t", tc.name, got, tc.want)
		}
	}

	bad := config(nil, nil)
	bad.Locks.MinAccesses = 0
	for name, cfg := range map[string]Config{
		"unknown name":  config([]string{"lock"}, nil),
		"unknown rule":  config(nil, []string{"legacy-headers"}),
		"all off":       config(nil, []string{AllRules}),
		"nothing left":  config(nil, []string{"locks", "unsafe", "races", "leaks", "security"}),
		"enable is off": config([]string{"legacy-header"}, []string{"unsafe"}),
		"bad tuning":    bad,
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}

	inc := config(nil, nil)
	inc.IncludeTests = true
	s, err := New(inc)
	if err != nil {
		t.Fatalf("IncludeTests: %v", err)
	}
	if err := analysis.Validate(s.Analyzers); err != nil {
		t.Fatalf("IncludeTests: invalid analyzers: %v", err)
	}

	// Rules that do not need provenance should not require gotchaprovenance.
	for _, tc := range []struct {
		rule     string
		wantProv bool
	}{
		{report.RuleUnsafeAlign, false},
		{report.RuleAtomicAlign32, false},
		{report.RuleUintptrSafepoint, true},
		{report.RuleLegacyHeader, true},
		{report.RuleReadonlyMutation, true},
		{report.RuleCgoNestedPtr, true},
	} {
		s, err := New(config([]string{tc.rule}, nil))
		if err != nil {
			t.Fatalf("%s: %v", tc.rule, err)
		}
		hasProv := false
		for _, req := range s.Analyzers[0].Requires {
			if req.Name == "gotchaprovenance" {
				hasProv = true
			}
		}
		if hasProv != tc.wantProv {
			t.Errorf("%s: requires gotchaprovenance = %t, want %t", tc.rule, hasProv, tc.wantProv)
		}
	}
}

func TestDisableByDefaultKeepsIfSupported(t *testing.T) {
	var locksByDefault []string
	var locksIfSupported []string
	for _, rule := range report.Rules {
		if rule.Module != report.ModuleLocks {
			continue
		}
		switch rule.Selection {
		case report.ByDefault:
			locksByDefault = append(locksByDefault, rule.ID)
		case report.IfSupported:
			locksIfSupported = append(locksIfSupported, rule.ID)
		}
	}
	if len(locksByDefault) == 0 || len(locksIfSupported) == 0 {
		t.Fatalf("unexpected locks rules: %d ByDefault, %d IfSupported", len(locksByDefault), len(locksIfSupported))
	}

	for _, tc := range []struct {
		name          string
		enable        []string
		wantAnalyzers []string
	}{
		{
			name:          "enable locks only",
			enable:        []string{report.ModuleLocks},
			wantAnalyzers: []string{"gotchalocks"},
		},
		{
			name:          "default enable",
			enable:        nil,
			wantAnalyzers: []string{"gotchalocks", "gotchaunsafe", "gotcharaces", "gotchaleaks"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(config(tc.enable, locksByDefault))
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}
			var got []string
			hasReach := false
			for _, a := range s.Analyzers {
				if a == reach.Analyzer {
					hasReach = true
				} else {
					got = append(got, a.Name)
				}
			}
			if !hasReach {
				t.Errorf("reach.Analyzer missing from suite")
			}
			if !slices.Equal(got, tc.wantAnalyzers) {
				t.Errorf("analyzers = %v, want %v", got, tc.wantAnalyzers)
			}
			for _, id := range locksIfSupported {
				if !s.ifSupported[id] {
					t.Errorf("expected %q in s.ifSupported", id)
				}
			}
			for _, id := range locksByDefault {
				if s.rules[id] || s.ifSupported[id] {
					t.Errorf("disabled rule %q still active", id)
				}
			}
			if err := analysis.Validate(s.Analyzers); err != nil {
				t.Errorf("invalid analyzers: %v", err)
			}
		})
	}

	// Disabling both ByDefault and IfSupported rules of locks with -enable=locks
	// leaves no rule to run.
	allLocks := append(slices.Clone(locksByDefault), locksIfSupported...)
	if _, err := New(config([]string{report.ModuleLocks}, allLocks)); err == nil {
		t.Error("expected error when all ByDefault and IfSupported rules of locks are disabled")
	}
}

func TestFactKey(t *testing.T) {
	key := func(enable, disable string) []string {
		t.Helper()
		s, err := New(Config{Locks: locks.DefaultConfig(), Enable: strings.Split(enable, ","), Disable: strings.Split(disable, ",")})
		if err != nil {
			t.Fatal(err)
		}
		return s.FactKey()
	}
	all := key("", "")
	for _, same := range []struct{ enable, disable string }{
		{"", "time-layout"},
		{"", "self-deadlock"},
		{"", "unsafe-align"},
		{"locks,unsafe,races,leaks,security,shadowed-error", ""},
	} {
		if got := key(same.enable, same.disable); !slices.Equal(got, all) {
			t.Errorf("enable %q, disable %q: the key changed, but the facts are the same:\n%q\n%q", same.enable, same.disable, got, all)
		}
	}
	for _, other := range []struct{ enable, disable string }{
		{"", "races"},
		{"", "locks"},
		{"", "leaks,security"},
		{"", "goroutine-race"},
		{"", "mixed-atomic-access"},
		{"", "uintptr-safepoint,readonly-mutation,legacy-header,cgo-nested-ptr"}, // no provenance
		{"locks,unsafe,races,leaks,security,mixed-atomic-access", ""},
	} {
		if got := key(other.enable, other.disable); slices.Equal(got, all) {
			t.Errorf("enable %q, disable %q: the key is the same, but the facts can be different", other.enable, other.disable)
		}
	}
}
