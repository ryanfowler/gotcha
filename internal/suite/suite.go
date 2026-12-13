// Package suite selects the analyzers and the rules of goguard from a
// configuration. The command-line tool and the golangci-lint plugin
// get the same selection from it.
package suite

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/goguard/internal/locks/inference"
	"github.com/ryanfowler/goguard/internal/races"
	"github.com/ryanfowler/goguard/internal/report"
	"github.com/ryanfowler/goguard/internal/unsafeaudit/checks"
	"github.com/ryanfowler/goguard/internal/unsafeaudit/provenance"
)

// Config selects and tunes the analysis.
type Config struct {
	// Locks tunes the lock module.
	Locks inference.Config
	// Enable and Disable hold names of modules ("locks", "unsafe",
	// "races") and of rules. An empty Enable list selects all modules.
	// Disable takes rules away from that selection. A module does not
	// select its opt-in rules; see report.RuleInfo.
	Enable, Disable []string
}

// Suite is a validated selection of rules, with the analyzers that
// compute them.
type Suite struct {
	// Analyzers are the analyzers of the modules that have a selected
	// rule. A driver must run all of them as roots: it keeps the
	// results of root analyzers only.
	Analyzers []*analysis.Analyzer

	rules map[string]bool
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
		enabled, _ = expand([]string{report.ModuleLocks, report.ModuleUnsafe, report.ModuleRaces}, false)
	}
	disabled, err := expand(cfg.Disable, true)
	if err != nil {
		return nil, fmt.Errorf("disable: %w", err)
	}
	if err := cfg.Locks.Validate(); err != nil {
		return nil, err
	}
	s := &Suite{rules: make(map[string]bool)}
	modules := make(map[string]bool)
	for _, rule := range report.Rules {
		if slices.Contains(enabled, rule.ID) && !slices.Contains(disabled, rule.ID) {
			s.rules[rule.ID] = true
			modules[rule.Module] = true
		}
	}
	if len(s.rules) == 0 {
		return nil, errors.New("the enable and disable lists leave no rule to run")
	}
	if modules[report.ModuleLocks] {
		s.Analyzers = append(s.Analyzers, inference.NewAnalyzer(cfg.Locks))
	}
	if modules[report.ModuleUnsafe] {
		s.Analyzers = append(s.Analyzers, checks.Analyzers...)
	}
	if modules[report.ModuleRaces] {
		s.Analyzers = append(s.Analyzers, races.NewAnalyzer(races.Config{IncludeTests: cfg.Locks.IncludeTests}))
	}
	return s, nil
}

// expand returns the rules that a list of module and rule names
// selects. A module name selects the opt-in rules of the module only if
// optIn is true. It ignores empty names.
func expand(names []string, optIn bool) ([]string, error) {
	var out []string
	for _, name := range names {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		found := false
		for _, rule := range report.Rules {
			if rule.ID == name || rule.Module == name && (optIn || !rule.OptIn) {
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
// one of the Analyzers. A module also computes the rules that are not
// selected; this function removes them.
func (s *Suite) Findings(result any) []report.Finding {
	var all []report.Finding
	switch res := result.(type) {
	case *inference.Result:
		all = res.Findings
	case *checks.Result:
		all = res.Findings
	case *provenance.Result:
		all = res.Findings
	case *races.Result:
		all = res.Findings
	}
	var out []report.Finding
	for _, f := range all {
		if s.rules[f.Rule] {
			out = append(out, f)
		}
	}
	return out
}

// Matrices returns the lock matrices in the result of one of the
// Analyzers.
func (s *Suite) Matrices(result any) []report.LockMatrixReport {
	if res, ok := result.(*inference.Result); ok {
		return res.Matrices
	}
	return nil
}

// Reporter returns one analyzer, with the name "goguard", that reports
// the findings of the selected rules.
//
// It is for a driver that shows the diagnostics of its root analyzers
// to the user, such as golangci-lint. Such a driver gets the Reporter
// as its only root. The Analyzers report all rules of a module, and
// they attach the evidence chain as related information, which some
// drivers show as separate issues. The Reporter reports each selected
// finding once, with the rule in the message.
func (s *Suite) Reporter() *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     "goguard",
		Doc:      "goguard finds struct fields that are used without their mutex, data races between goroutines, and unsafe code that breaks the rules of the garbage collector, of memory layout, and of cgo",
		URL:      "https://github.com/ryanfowler/goguard",
		Requires: s.Analyzers,
		Run: func(pass *analysis.Pass) (any, error) {
			for _, a := range s.Analyzers {
				for _, f := range s.Findings(pass.ResultOf[a]) {
					pass.Report(analysis.Diagnostic{
						Pos:      f.Pos,
						Category: f.Rule,
						Message:  fmt.Sprintf("%s [%s]", f.Message, f.Rule),
					})
				}
			}
			return nil, nil
		},
	}
}
