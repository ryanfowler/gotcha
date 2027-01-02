// Package suite selects the analyzers and the rules of gotcha from a
// configuration.
package suite

import (
	"errors"
	"fmt"
	"go/types"
	"maps"
	"math"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/callbacks"
	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/checks"
)

// Config selects and tunes the analysis.
type Config struct {
	RaceTrace  *races.Trace
	ExplainAll bool
	// Locks tunes the lock module.
	Locks locks.Config
	// IncludeTests makes code in _test.go files reportable across all
	// modules, and in the locks module counts accesses in _test.go files
	// toward guard inference. It overrides Locks.IncludeTests.
	IncludeTests bool
	// Enable and Disable hold names of modules, as in report.Modules, and of
	// rules. An empty Enable list selects all modules.
	// Disable takes rules away from that selection. A module selects each
	// of its rules as report.RuleInfo.Selection tells. The name of a rule
	// selects all its findings. The name AllRules does so for every rule.
	Enable, Disable []string
}

// AllRules is the name that selects all the findings of every rule.
const AllRules = "all"

// Suite is a validated selection of rules, with the analyzers that
// compute them.
type Suite struct {
	// Analyzers are the analyzers of the modules that have a selected
	// rule. A driver must run all of them as roots: it keeps the
	// results of root analyzers only.
	Analyzers []*analysis.Analyzer

	// DepAnalyzers are the fact-producing analyzers to run on non-root
	// dependency packages. They export the same facts as Analyzers while
	// skipping target-only diagnostic work.
	DepAnalyzers []*analysis.Analyzer

	// IncludeTests tells the driver to load the test files too.
	IncludeTests bool

	cfg     Config
	unread  *reach.Unread     // see SetFiles
	modules map[string]string // see SetFiles
	rules   map[string]bool
	// ifSupported holds the rules that only the selection of their module
	// selects, and whose findings then count only if the whole program
	// supports them; see report.IfSupported.
	ifSupported map[string]bool
	// named holds the rules for which the user wants all findings; see HideUnlessNamed. They are also in rules.
	named map[string]bool
	// depFilters maps a dependency analyzer in DepAnalyzers to an optional
	// pre-filter that reports whether it can possibly export facts for a
	// dependency package before building SSA.
	depFilters map[*analysis.Analyzer]func(*types.Package, *types.Info, func() []analysis.PackageFact) bool
}

// New returns the suite for a configuration. It returns an error if a
// name is unknown, if no rule is left, or if a tuning value is out of
// range.
func New(cfg Config) (*Suite, error) {
	enabled, err := expand(cfg.Enable, false)
	if err != nil {
		return nil, fmt.Errorf("enable: %w", err)
	}
	if len(enabled) == 0 {
		enabled, _ = expand(report.Modules, false)
	}
	disabled, err := expand(cfg.Disable, true)
	if err != nil {
		return nil, fmt.Errorf("disable: %w", err)
	}
	if err := cfg.Locks.Validate(); err != nil {
		return nil, err
	}
	s := &Suite{
		IncludeTests: cfg.IncludeTests,
		cfg:          cfg,
		rules:        make(map[string]bool),
		ifSupported:  make(map[string]bool),
		named:        make(map[string]bool),
		depFilters:   make(map[*analysis.Analyzer]func(*types.Package, *types.Info, func() []analysis.PackageFact) bool),
	}
	appendDep := func(list ...*analysis.Analyzer) {
		for _, a := range list {
			if !slices.Contains(s.DepAnalyzers, a) {
				s.DepAnalyzers = append(s.DepAnalyzers, a)
			}
		}
	}
	modules := make(map[string]bool)
	needsReach := false
	for _, rule := range report.Rules {
		if slices.Contains(enabled, rule.ID) && !slices.Contains(disabled, rule.ID) {
			s.rules[rule.ID] = true
			s.named[rule.ID] = isNamed(cfg.Enable, rule.ID)
			modules[rule.Module] = true
			if rule.NeedsReach {
				needsReach = true
			}
		}
	}
	for _, rule := range report.Rules {
		if rule.Selection == report.IfSupported && !s.rules[rule.ID] && !slices.Contains(disabled, rule.ID) && selectsModule(cfg.Enable, rule.Module) {
			s.ifSupported[rule.ID] = true
			modules[rule.Module] = true
			if rule.NeedsReach {
				needsReach = true
			}
		}
	}
	if len(s.rules) == 0 && len(s.ifSupported) == 0 {
		return nil, errors.New("the enable and disable lists leave no rule to run")
	}
	if cfg.RaceTrace != nil && !cfg.ExplainAll && !s.rules[report.RuleGoroutineRace] {
		return nil, errors.New("--explain-race requires the goroutine-race rule")
	}
	if modules[report.ModuleLocks] {
		locksCfg := cfg.Locks
		if cfg.RaceTrace != nil {
			locksCfg.TraceGuard = cfg.RaceTrace.Record
		}
		locksCfg.IncludeTests = cfg.IncludeTests
		locksCfg.Rules = s.rules
		locksCfg.IfSupported = s.ifSupported
		s.Analyzers = append(s.Analyzers, locks.NewAnalyzer(locksCfg))
		locksetDep := lockset.SummaryAnalyzer
		if modules[report.ModuleRaces] {
			locksetDep = lockset.AccessAnalyzer
		}
		appendDep(locksetDep, lockset.NoWaitAnalyzer, outcome.Analyzer, callbacks.ForDependencies(locksetDep))
	}
	// The summaries are necessary for more than the rules that make a claim: Finish also uses them to tell if a request
	// runs the code of any other finding. The module leaks does without this, except for rules marked NeedsReach.
	if modules[report.ModuleLocks] || modules[report.ModuleRaces] || modules[report.ModuleSecurity] || needsReach {
		s.Analyzers = append(s.Analyzers, reach.Analyzer)
	}
	if modules[report.ModuleUnsafe] {
		checksCfg := checks.Config{
			IncludeTests: cfg.IncludeTests,
			Rules:        s.rules,
		}
		s.Analyzers = append(s.Analyzers, checks.NewAnalyzer(checksCfg))
		if s.rules[report.RuleReadonlyMutation] || s.rules[report.RuleUnsafeAlign] {
			appendDep(outcome.Analyzer)
		}
	}
	if modules[report.ModuleRaces] {
		racesCfg := races.Config{
			Trace:        cfg.RaceTrace,
			IncludeTests: cfg.IncludeTests,
			Rules:        s.rules,
			IfSupported:  s.ifSupported,
		}
		s.Analyzers = append(s.Analyzers, races.NewAnalyzer(racesCfg))
		depRacesCfg := racesCfg
		depRacesCfg.FactsOnly = true
		depRaces := races.NewAnalyzer(depRacesCfg)
		// Keep lockset.AccessAnalyzer as an explicit dependency analyzer so
		// skipping depRaces on skipFactPkg packages still exports lock summaries.
		appendDep(lockset.AccessAnalyzer, depRaces, outcome.Analyzer, callbacks.ForDependencies(lockset.AccessAnalyzer))
		s.depFilters[depRaces] = func(pkg *types.Package, _ *types.Info, _ func() []analysis.PackageFact) bool {
			return races.MayExportFacts(depRacesCfg, pkg)
		}
	}
	if modules[report.ModuleLeaks] || modules[report.ModuleSecurity] {
		leaksCfg := leaks.Config{
			IncludeTests: cfg.IncludeTests,
			Rules:        s.rules,
		}
		if cfg.RaceTrace != nil && cfg.ExplainAll {
			leaksCfg.Trace = cfg.RaceTrace.Record
			leaksCfg.MarkFile = cfg.RaceTrace.MarkFile
		}
		addLeaksDeps := func(list []*analysis.Analyzer) {
			for _, a := range list {
				appendDep(a)
				if fn := leaks.FactPreFilter(a); fn != nil {
					s.depFilters[a] = fn
				}
			}
		}
		if modules[report.ModuleLeaks] {
			s.Analyzers = append(s.Analyzers, leaks.NewLeaksAnalyzer(leaksCfg))
			addLeaksDeps(leaks.ModuleFactAnalyzers(leaksCfg, report.ModuleLeaks))
		}
		if modules[report.ModuleSecurity] {
			s.Analyzers = append(s.Analyzers, leaks.NewSecurityAnalyzer(leaksCfg))
			addLeaksDeps(leaks.ModuleFactAnalyzers(leaksCfg, report.ModuleSecurity))
		}
	}
	return s, nil
}

// HasDepFilter reports whether a has a dependency pre-filter registered.
func (s *Suite) HasDepFilter(a *analysis.Analyzer) bool {
	return s != nil && s.depFilters[a] != nil
}

// DepMayExportFacts reports whether the dependency analyzer a can possibly
// export facts for pkg. Returning false lets a driver skip a (and SSA
// construction if no remaining dependency analyzer requires engine.Analyzer).
func (s *Suite) DepMayExportFacts(a *analysis.Analyzer, pkg *types.Package, info *types.Info, pkgFacts func() []analysis.PackageFact) bool {
	if s == nil {
		return true
	}
	if fn := s.depFilters[a]; fn != nil {
		return fn(pkg, info, pkgFacts)
	}
	return true
}

// selectsModule reports whether an enable list selects a module by its name,
// or by default.
func selectsModule(enable []string, module string) bool {
	names := slices.DeleteFunc(slices.Clone(enable), func(name string) bool { return strings.TrimSpace(name) == "" })
	return len(names) == 0 || slices.ContainsFunc(names, func(name string) bool { return strings.TrimSpace(name) == module })
}

// isNamed reports whether an enable list selects all findings of a rule: by the name of the rule, or by AllRules.
func isNamed(enable []string, rule string) bool {
	return slices.ContainsFunc(enable, func(name string) bool { name = strings.TrimSpace(name); return name == rule || name == AllRules })
}

// expand returns the rules that a list of module and rule names
// selects. A module name selects the rules that do not run by default only if
// every is true. The name AllRules selects every rule. It ignores empty names.
func expand(names []string, every bool) ([]string, error) {
	var out []string
	for _, name := range names {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		found := false
		for _, rule := range report.Rules {
			if name == AllRules || rule.ID == name || rule.Module == name && (every || rule.Selection == report.ByDefault || rule.Selection == report.IfProven) {
				out = append(out, rule.ID)
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown module or rule %q", name)
		}
	}
	return out, nil
}

// Findings returns the findings of the selected rules in the result of
// one of the Analyzers. The configured analyzers already skip unselected
// rules; this check also filters results from unconfigured analyzers.
func (s *Suite) Findings(result any) []claim.Finding {
	res, ok := result.(claim.Result)
	if !ok {
		return nil
	}
	var out []claim.Finding
	for _, f := range res.AllFindings() {
		if s.rules[f.Rule] || s.ifSupported[f.Rule] && !f.Final() {
			out = append(out, f)
		}
	}
	return out
}

// Matrices returns the lock matrices in the result of one of the
// Analyzers.
func (s *Suite) Matrices(result any) []report.LockMatrixReport {
	if res, ok := result.(*locks.Result); ok {
		return res.Matrices
	}
	return nil
}

// Finish returns the findings of the whole program. Those that the program does not
// support have report.ConfidenceUnsupported; see reach.Program.Settle. The findings of
// the packages come from Findings. The summaries are the results of the analyzer
// reach.Analyzer, which is one of the Analyzers. complete is false if some packages have
// no results, such as those that do not compile; see reach.JoinPartial.
func (s *Suite) Finish(findings []claim.Finding, summaries []*reach.Summary, complete bool) []report.Finding {
	return s.finish(findings, s.joins(complete)(summaries))
}

// HideUnlessNamed gives report.ConfidenceUnsupported to the findings that a run shows only if the user names their rule: those without a
// proof of a rule with report.IfProven, and those in a _test.go file of a rule with report.RuleInfo.HarmlessInTests. No later step can
// prove a finding, so this is the last one.
func (s *Suite) HideUnlessNamed(findings []report.Finding) {
	for i := range findings {
		f := &findings[i]
		if s.named[f.Rule] || f.Confidence == report.ConfidenceUnsupported {
			continue
		}
		rule, _ := report.LookupRule(f.Rule)
		switch {
		case rule.HarmlessInTests && strings.HasSuffix(f.File, "_test.go"):
			f.Assume(report.AssumesEffectInTest)
			f.Confidence = report.ConfidenceUnsupported
		case rule.Selection == report.IfProven && f.Confidence != report.ConfidenceProven:
			f.Confidence = report.ConfidenceUnsupported
		}
	}
}

// FinishAndAsk returns the findings of the whole program and, when ask is true,
// the open doubts that can change one of them; see reach.Program.Undecided.
func (s *Suite) FinishAndAsk(findings []claim.Finding, summaries []*reach.Summary, complete, ask bool) ([]report.Finding, map[string]bool) {
	p := s.joins(complete)(summaries)
	if ask {
		p.RecordDoubts()
	}
	settled := s.finish(findings, p)
	if !ask {
		return settled, nil
	}
	return settled, p.Undecided(summaries, settled)
}

func (s *Suite) joins(complete bool) func([]*reach.Summary) *reach.Program {
	join := reach.Join
	if !complete {
		join = reach.JoinPartial
	}
	return func(summaries []*reach.Summary) *reach.Program {
		p := join(summaries)
		if !complete && s.unread != nil {
			s.unread = s.unread.For(p) // a package without a result does not get one later
		}
		p.Unread, p.Modules = s.unread, s.modules
		if s.findsRequestRaces() { // only the search for races uses most of the tables
			p.Prepare()
		}
		return p
	}
}

// Examine completes the summary of a package after its analysis, when the program still has the code of the package. findings are those of
// the package, and asked has the doubts to decide in all cases. See reach.Summary.Examine.
func (s *Suite) Examine(findings []claim.Finding, summary *reach.Summary, asked map[string]bool) {
	if !s.usesRuns() {
		summary.ForgetCode()
		return
	}
	summary.Examine(findings, asked, func(p *reach.Program) { s.finish(findings, p) })
}

// usesRuns reports whether a selected rule asks which runs of the program make two accesses at the same time.
func (s *Suite) usesRuns() bool {
	return slices.ContainsFunc(report.Rules, func(rule report.RuleInfo) bool {
		return (s.rules[rule.ID] || s.ifSupported[rule.ID]) && (rule.Module == report.ModuleRaces || rule.Module == report.ModuleLocks)
	})
}

func (s *Suite) finish(findings []claim.Finding, p *reach.Program) []report.Finding {
	if s.findsRequestRaces() {
		for _, f := range p.Races(s.rules) {
			findings = append(findings, claim.Of(f, nil))
		}
	}
	if s.rules[report.RuleLockOrder] {
		findings = append(findings, p.LockOrderInversions(s.rules)...)
	}
	if !s.IncludeTests {
		findings = p.WithoutTests(findings)
	}
	return p.Settle(findings)
}

func (s *Suite) findsRequestRaces() bool {
	return s.rules[report.RuleRequestRace] || s.rules[report.RuleLazyInitRace]
}

// SetFiles tells the suite which files a run analyzes, with the package of each file, and the module of each package. root is the
// directory of the program.
func (s *Suite) SetFiles(root string, files, modules map[string]string) {
	s.modules = modules
	s.unread = &reach.Unread{Root: root, Read: files, Tests: s.IncludeTests}
	for name := range files {
		s.cfg.RaceTrace.MarkFile(name)
	}
}

// Key returns a text for each setting that changes the findings of a package. Two
// suites with the same key give the same findings for the same source.
func (s *Suite) Key() []string {
	key := []string{
		fmt.Sprint("include tests: ", s.cfg.IncludeTests),
		fmt.Sprintf("guards: %d, %x", s.cfg.Locks.MinAccesses, math.Float64bits(s.cfg.Locks.DominanceRatio)),
	}
	key = append(key, slices.Sorted(maps.Keys(s.rules))...)
	for _, rule := range slices.Sorted(maps.Keys(s.ifSupported)) {
		key = append(key, rule+" if supported")
	}
	return key
}

// FactKey returns a text for each setting that changes the facts of a package.
// Two suites with the same key export the same facts for the same source, also
// if they report different rules.
//
// Only the races module has facts that depend on its rules. For the other
// modules, the analyzers that run are sufficient. This includes the mode of
// package lockset for dependencies, which follows from the races module, and
// the analyzers that leaks.FactAnalyzers selects for the rules.
func (s *Suite) FactKey() []string {
	key := []string{fmt.Sprint("include tests: ", s.cfg.IncludeTests)}
	for _, group := range []struct {
		name      string
		analyzers []*analysis.Analyzer
	}{{"root ", s.Analyzers}, {"dependency ", s.DepAnalyzers}} {
		for _, name := range factAnalyzers(group.analyzers) {
			key = append(key, group.name+name)
		}
	}
	for _, rule := range report.Rules {
		if rule.Module != report.ModuleRaces {
			continue
		}
		if s.rules[rule.ID] {
			key = append(key, rule.ID)
		} else if s.ifSupported[rule.ID] {
			key = append(key, rule.ID+" if supported")
		}
	}
	return key
}

// factAnalyzers returns the sorted names of the analyzers that export facts:
// those of roots, and those that they need.
func factAnalyzers(roots []*analysis.Analyzer) []string {
	names := make(map[string]bool)
	seen := make(map[*analysis.Analyzer]bool)
	var visit func(a *analysis.Analyzer)
	visit = func(a *analysis.Analyzer) {
		if seen[a] {
			return
		}
		seen[a] = true
		if len(a.FactTypes) > 0 {
			names[a.Name] = true
		}
		for _, req := range a.Requires {
			visit(req)
		}
	}
	for _, a := range roots {
		visit(a)
	}
	return slices.Sorted(maps.Keys(names))
}
