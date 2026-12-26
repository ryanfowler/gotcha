package suite

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
	all := []string{"gotchalocks", "gotchaunsafe", "gotcharaces", "gotchaleaks", "gotchasecurity"}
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
		{"leaks", []string{"leaks"}, nil, all[3:4]},
		{"security", []string{"security"}, nil, all[4:5]},
		{"one rule", []string{"legacy-header"}, nil, all[1:2]},
		{"one race rule", []string{"goroutine-race"}, nil, all[2:3]},
		{"one security rule", []string{"constant-iv"}, nil, all[4:5]},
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
		if err := analysis.Validate(s.DepAnalyzers); err != nil {
			t.Errorf("%s: the dependency analyzers are not valid: %v", tc.name, err)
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

	// Verify leaks and security scope their fact analyzers independently
	// and deduplicate shared dependency analyzers when both are enabled.
	leaksOnly, err := New(config([]string{report.ModuleLeaks}, nil))
	if err != nil {
		t.Fatal(err)
	}
	secOnly, err := New(config([]string{report.ModuleSecurity}, nil))
	if err != nil {
		t.Fatal(err)
	}
	both, err := New(config([]string{report.ModuleLeaks, report.ModuleSecurity}, nil))
	if err != nil {
		t.Fatal(err)
	}
	depNames := func(s *Suite) []string {
		var names []string
		for _, a := range s.DepAnalyzers {
			names = append(names, a.Name)
		}
		return names
	}
	if names := depNames(leaksOnly); slices.Contains(names, "gotchasecuritytext") {
		t.Errorf("leaks-only DepAnalyzers unexpectedly includes security fact analyzer: %v", names)
	}
	if names := depNames(secOnly); slices.Contains(names, "gotchaleakshelpers") {
		t.Errorf("security-only DepAnalyzers unexpectedly includes leaks fact analyzer: %v", names)
	}
	if names := depNames(both); len(names) != len(slices.Compact(slices.Clone(names))) {
		t.Errorf("leaks+security DepAnalyzers contains duplicates: %v", names)
	}

	// Verify NeedsReach rules schedule reach.Analyzer while other leaks rules do not.
	for _, tc := range []struct {
		rule      string
		wantReach bool
	}{
		{report.RuleDecimalFileMode, false},
		{report.RuleTransportPerCall, true},
		{report.RuleReusedRequestText, true},
	} {
		s, err := New(config([]string{tc.rule}, nil))
		if err != nil {
			t.Fatalf("%s: %v", tc.rule, err)
		}
		gotReach := slices.Contains(s.Analyzers, reach.Analyzer)
		if gotReach != tc.wantReach {
			t.Errorf("%s: schedules reach.Analyzer = %t, want %t", tc.rule, gotReach, tc.wantReach)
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
			wantAnalyzers: []string{"gotchalocks", "gotchaunsafe", "gotcharaces", "gotchaleaks", "gotchasecurity"},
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
		{"", "http-body-leak"}, // other rules need the same analyzer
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
		{"locks,unsafe,races,leaks,security,typed-nil-error", ""},
		{"", "nil-result-use"},
		{"", "request-in-sql,request-in-path,request-in-command"},
	} {
		if got := key(other.enable, other.disable); slices.Equal(got, all) {
			t.Errorf("enable %q, disable %q: the key is the same, but the facts can be different", other.enable, other.disable)
		}
	}
}

// TestDependencyFacts checks that the dependencies export only the facts that the selected rules of the modules leaks
// and security need, and that the key of the facts tells the selections apart.
func TestDependencyFacts(t *testing.T) {
	keys := make(map[string]string)
	for _, tc := range []struct {
		enable string
		want   []string // in addition to gotchanoreturn
	}{
		{"decimal-file-mode", nil},
		{"constant-iv", nil},
		{"resource-leak", []string{"gotchahelpers"}},
		{"use-before-error-check", []string{"gotchafailures", "gotchahelpers"}},
		{"typed-nil-error", []string{"gotchanilerrors"}},
		{"nil-result-use", []string{"gotchanilresults"}},
		{"ended-context", []string{"gotchacontexts"}},
		{"early-env-read", []string{"gotchaenv"}},
		{"request-in-sql", []string{"gotchatexts"}},
		{"password-in-reply", []string{"gotchajson", "gotchapasswords"}},
		{"decimal-file-mode,typed-nil-error,request-in-sql", []string{"gotchanilerrors", "gotchatexts"}},
	} {
		s, err := New(config(strings.Split(tc.enable, ","), nil))
		if err != nil {
			t.Fatalf("%s: %v", tc.enable, err)
		}
		want := slices.Sorted(slices.Values(append([]string{"gotchanoreturn"}, tc.want...)))
		if got := factAnalyzers(s.DepAnalyzers); !slices.Equal(got, want) {
			t.Errorf("%s: the dependencies run %v, want %v", tc.enable, got, want)
		}
		for name, analyzers := range map[string][]*analysis.Analyzer{"root": s.Analyzers, "dependency": s.DepAnalyzers} {
			if err := analysis.Validate(analyzers); err != nil {
				t.Errorf("%s: the %s analyzers are not valid: %v", tc.enable, name, err)
			}
		}
		// Two selections with one key must run the same analyzers with facts.
		analyzers := strings.Join(append(factAnalyzers(s.Analyzers), want...), " ")
		key := strings.Join(s.FactKey(), "\n")
		if other, ok := keys[key]; ok && other != analyzers {
			t.Errorf("%s: the key is that of a selection with the analyzers %s, but its own are %s", tc.enable, other, analyzers)
		}
		keys[key] = analyzers
	}
}

// TestRulesHaveChecks finds a rule of the catalog that the code of its module does not
// report. Such a rule is in the documentation, but it never has a finding.
func TestRulesHaveChecks(t *testing.T) {
	names := ruleNames(t)
	code := map[string][]string{
		report.ModuleLocks:  {"../locks"},
		report.ModuleRaces:  {"../races", "../reach"},
		report.ModuleUnsafe: {"../unsafeaudit/checks"},
		// The table in this file connects each rule to its check.
		report.ModuleLeaks:    {"../leaks/analyzer.go"},
		report.ModuleSecurity: {"../leaks/analyzer.go"},
	}
	used := make(map[string]map[string]bool)
	for _, module := range report.Modules {
		if len(code[module]) == 0 {
			t.Fatalf("the test does not know the code of the module %s", module)
		}
		used[module] = make(map[string]bool)
		for _, path := range code[module] {
			for _, file := range parseCode(t, path) {
				findRules(file, used[module])
			}
		}
	}
	for _, rule := range report.Rules {
		if name := names[rule.ID]; name == "" {
			t.Errorf("the rule %s has no constant", rule.ID)
		} else if !used[rule.Module][name] {
			t.Errorf("the module %s does not report its rule %s: no code in %q uses report.%s", rule.Module, rule.ID, code[rule.Module], name)
		}
	}
}

// ruleNames returns the name of the constant of each rule.
func ruleNames(t *testing.T) map[string]string {
	names := make(map[string]string)
	for _, file := range parseCode(t, "../report/rules.go") {
		ast.Inspect(file, func(n ast.Node) bool {
			if spec, ok := n.(*ast.ValueSpec); ok && len(spec.Values) == 1 && strings.HasPrefix(spec.Names[0].Name, "Rule") {
				if lit, ok := spec.Values[0].(*ast.BasicLit); ok {
					id, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					names[id] = spec.Names[0].Name
				}
			}
			return true
		})
	}
	return names
}

// parseCode parses a Go file, or the files of a directory without its tests.
func parseCode(t *testing.T, path string) []*ast.File {
	t.Helper()
	paths := []string{path}
	if info, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if info.IsDir() {
		if paths, err = filepath.Glob(filepath.Join(path, "*.go")); err != nil {
			t.Fatal(err)
		}
	}
	var files []*ast.File
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	return files
}

// findRules adds the names of the rules that a file uses to used. The question if a rule
// is on, such as cfg.enabled(report.RuleX) or cfg.Rules[report.RuleX], does not count: it
// is not a report.
func findRules(file *ast.File, used map[string]bool) {
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if fun, ok := x.Fun.(*ast.SelectorExpr); ok && strings.EqualFold(fun.Sel.Name, "enabled") {
				return false
			}
		case *ast.IndexExpr:
			return false
		case *ast.SelectorExpr:
			if pkg, ok := x.X.(*ast.Ident); ok && pkg.Name == "report" && strings.HasPrefix(x.Sel.Name, "Rule") {
				used[x.Sel.Name] = true
			}
		}
		return true
	})
}
