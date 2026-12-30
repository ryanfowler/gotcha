// Package locks is the locks module of gotcha: zero-annotation thread-safety
// analysis of struct fields.
//
// The analyzer needs no annotations. It observes which mutex is held at
// each access to a struct field, infers the guard of a field from the
// accesses that agree, and reports the accesses that do not hold it.
package locks

import (
	"flag"
	"fmt"
	"go/token"
	"maps"
	"reflect"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Config holds the tuning parameters of the locks module.
type Config struct {
	TraceGuard func(token.Position, string)
	// MinAccesses is the smallest number of counted accesses to a field
	// for which a guard is inferred.
	MinAccesses int
	// DominanceRatio is the smallest share of the accesses that must hold
	// the same lock.
	DominanceRatio float64
	// IncludeTests makes accesses in _test.go files count and reportable.
	IncludeTests bool
	// Rules selects which rules to report. A nil map enables all rules.
	Rules map[string]bool
	// IfSupported holds rules whose findings count only if the analysis of the
	// whole program supports their claims. Rules does not hold them.
	IfSupported map[string]bool
}

func (c Config) enabled(rule string) bool {
	return c.Rules == nil || c.Rules[rule]
}

// wants reports whether the analyzer must look for the findings of a rule.
func (c Config) wants(rule string) bool { return c.enabled(rule) || c.IfSupported[rule] }

// DefaultConfig returns the default tuning parameters.
func DefaultConfig() Config {
	return Config{MinAccesses: 4, DominanceRatio: 0.75}
}

// Validate reports whether the parameters are in the supported range.
// A ratio of 0.5 or less can make two locks the guard of one field.
func (c Config) Validate() error {
	if c.MinAccesses < 1 {
		return fmt.Errorf("min-accesses must be 1 or more, got %d", c.MinAccesses)
	}
	// The condition has this form so that it rejects NaN.
	if !(c.DominanceRatio > 0.5 && c.DominanceRatio <= 1) {
		return fmt.Errorf("dominance-ratio must be more than 0.5 and at most 1, got %v", c.DominanceRatio)
	}
	return nil
}

// minGuarded is the smallest number of accesses that must hold a lock
// before the lock can be inferred as a guard.
const minGuarded = 3

// minHolderFuncs is the smallest number of different functions that must
// access a field under a lock before the lock can be inferred as its
// guard. This rule is a deliberate addition to the specification: it
// keeps one long function from deciding the guard of a field.
const minHolderFuncs = 2

// Result is the output of the locks module for one package.
type Result struct {
	Findings []claim.Finding
	Matrices []report.LockMatrixReport
}

// AllFindings implements claim.Result.
func (r *Result) AllFindings() []claim.Finding {
	if r == nil {
		return nil
	}
	return r.Findings
}

// Analyzer is the locks module with the default configuration. Its flags
// --min-accesses, --dominance-ratio, and --include-tests change the
// configuration.
var Analyzer = NewAnalyzer(DefaultConfig())

// NewAnalyzer returns a locks analyzer that starts with cfg. The flags
// of the returned analyzer change its own copy of the configuration.
func NewAnalyzer(cfg Config) *analysis.Analyzer {
	cfg.Rules = maps.Clone(cfg.Rules)
	cfg.IfSupported = maps.Clone(cfg.IfSupported)
	c := &cfg
	a := &analysis.Analyzer{
		Name: "gotchalocks",
		Doc: "reports struct fields accessed without their inferred mutex\n\n" +
			"The analyzer infers which mutex guards each struct field from the\n" +
			"accesses that hold one, without annotations.",
		// MetaAnalyzer precomputes the enclosing function and exposure metadata
		// so locks does not keep syntax trees alive.
		Requires:   []*analysis.Analyzer{report.MetaAnalyzer, engine.Analyzer, lockset.Analyzer, lockset.NoWaitAnalyzer, outcome.Analyzer},
		ResultType: reflect.TypeFor[*Result](),
		Run: func(pass *analysis.Pass) (any, error) {
			r := &runner{
				pass:     pass,
				cfg:      *c,
				prog:     pass.ResultOf[engine.Analyzer].(*engine.Program),
				locks:    pass.ResultOf[lockset.Analyzer].(*lockset.Result),
				waits:    pass.ResultOf[lockset.NoWaitAnalyzer].(*lockset.WaitResult),
				outcomes: pass.ResultOf[outcome.Analyzer].(*outcome.Results),
			}
			result := r.run()
			result.Findings = outcome.WithRun(r.outcomes, result.Findings)
			return result, nil
		},
	}
	a.Flags.Init(a.Name, flag.ContinueOnError)
	a.Flags.IntVar(&c.MinAccesses, "min-accesses", c.MinAccesses,
		"smallest number of accesses to a field for which a guard is inferred")
	a.Flags.Float64Var(&c.DominanceRatio, "dominance-ratio", c.DominanceRatio,
		"smallest share of accesses that must hold the same lock")
	a.Flags.BoolVar(&c.IncludeTests, "include-tests", c.IncludeTests,
		"count and report accesses in _test.go files")
	return a
}
