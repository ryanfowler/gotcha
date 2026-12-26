// Package checks reports all rules of the unsafe module: uintptr-safepoint,
// alignment, writes to string memory, the deprecated reflect header types,
// and the cgo pointer rules. Package provenance computes pointer origins,
// cross-package facts, and safepoint crossings.
package checks

import (
	"go/token"
	"maps"
	"reflect"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/types/typeutil"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/provenance"
)

// Config holds the parameters of the unsafe checks analyzer.
type Config struct {
	// IncludeTests makes code in _test.go files reportable.
	IncludeTests bool
	// Rules selects which rules to run. A nil map enables all rules.
	Rules map[string]bool
}

func (c Config) enabled(rule string) bool {
	return c.Rules == nil || c.Rules[rule]
}

// NeedsProvenance reports whether any enabled rule in c requires
// pointer-provenance facts.
func (c Config) NeedsProvenance() bool {
	return c.enabled(report.RuleUintptrSafepoint) ||
		c.enabled(report.RuleReadonlyMutation) ||
		c.enabled(report.RuleLegacyHeader) ||
		c.enabled(report.RuleCgoNestedPtr)
}

// Analyzer reports all rules of the unsafe module.
var Analyzer = NewAnalyzer(Config{})

// NewAnalyzer returns an unsafe analyzer with the given configuration.
func NewAnalyzer(cfg Config) *analysis.Analyzer {
	cfg.Rules = maps.Clone(cfg.Rules)
	// report.MetaAnalyzer precomputes the enclosing function and exposure metadata
	// so unsafe checks do not keep syntax trees alive.
	reqs := []*analysis.Analyzer{report.MetaAnalyzer, engine.Analyzer}
	if cfg.enabled(report.RuleReadonlyMutation) || cfg.enabled(report.RuleUnsafeAlign) {
		reqs = append(reqs, outcome.Analyzer)
	}
	if cfg.NeedsProvenance() {
		reqs = append(reqs, provenance.Analyzer)
	}
	return &analysis.Analyzer{
		Name:       "gotchaunsafe",
		Doc:        "reports misuse of unsafe.Pointer, sync/atomic alignment, string memory, and cgo pointers",
		Requires:   reqs,
		ResultType: reflect.TypeFor[*Result](),
		Run: func(pass *analysis.Pass) (any, error) {
			return run(pass, cfg)
		},
	}
}

// Result lists the findings of the checks for one package.
type Result struct {
	Findings []report.Finding
}

// AllFindings implements claim.Result.
func (r *Result) AllFindings() []claim.Finding {
	if r == nil {
		return nil
	}
	out := make([]claim.Finding, len(r.Findings))
	for i, f := range r.Findings {
		out[i] = claim.Of(f, nil)
	}
	return out
}

// checker holds the state of one pass.
type checker struct {
	pass *analysis.Pass
	cfg  Config
	prov *provenance.Result
	// outcomes is nil if no enabled rule needs it.
	outcomes *outcome.Results
	// reported holds the findings by source line, so that one source
	// construct gives a message once.
	reported map[reportKey]bool
	findings []report.Finding

	// misaligned holds the calls that atomic-align-32 found, by struct.
	misaligned map[string][]atomicUse
	// shifted has the types for which shifted32 is true. It is nil before the first use.
	shifted *typeutil.Map
	// for32 holds the results of buildsFor32, by file name.
	for32 map[string]bool
}

type reportKey struct {
	rule, msg string
	file      string
	line      int
}

func run(pass *analysis.Pass, cfg Config) (any, error) {
	c := &checker{
		pass:     pass,
		cfg:      cfg,
		reported: make(map[reportKey]bool),

		misaligned: make(map[string][]atomicUse),
		for32:      make(map[string]bool),
	}
	c.outcomes, _ = pass.ResultOf[outcome.Analyzer].(*outcome.Results)
	if cfg.NeedsProvenance() {
		c.prov = pass.ResultOf[provenance.Analyzer].(*provenance.Result)
	}
	if cfg.enabled(report.RuleUintptrSafepoint) {
		c.reportSafepoints()
	}
	doAlign := cfg.enabled(report.RuleUnsafeAlign)
	doAtomicAlign := cfg.enabled(report.RuleAtomicAlign32)
	doReadOnly := cfg.enabled(report.RuleReadonlyMutation)
	doLegacy := cfg.enabled(report.RuleLegacyHeader)
	doCgo := cfg.enabled(report.RuleCgoNestedPtr)
	if !doAlign && !doAtomicAlign && !doReadOnly && !doLegacy && !doCgo {
		return &Result{Findings: c.findings}, nil
	}
	prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
	for _, fn := range prog.Funcs {
		for _, b := range fn.Blocks {
			if engine.Excluded(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if doAlign {
					c.checkAlign(fn, instr)
				}
				if doAtomicAlign {
					c.checkAtomicAlign(fn, instr)
				}
				if doReadOnly {
					c.checkReadOnly(fn, instr)
				}
				if doLegacy {
					c.checkLegacyHeader(fn, instr)
				}
				if doCgo {
					c.checkCgo(fn, instr)
				}
			}
		}
	}
	c.emitMisaligned()
	return &Result{Findings: c.findings}, nil
}

// emit reports one finding without a title; see emitTitled.
func (c *checker) emit(fn *ssa.Function, rule string, pos token.Pos, msg string, evidence ...report.Evidence) {
	c.emitTitled(fn, rule, pos, "", msg, evidence...)
}

// emitTitled reports one finding. The title is a short form of the message;
// see report.Finding. A message is reported once for each source line.
// The result is nil if there is no new finding.
func (c *checker) emitTitled(fn *ssa.Function, rule string, pos token.Pos, title, msg string, evidence ...report.Evidence) *report.Finding {
	if !pos.IsValid() {
		return nil
	}
	p := c.pass.Fset.Position(pos)
	if !c.cfg.IncludeTests && strings.HasSuffix(p.Filename, "_test.go") {
		return nil
	}
	key := reportKey{rule, msg, p.Filename, p.Line}
	if c.reported[key] {
		return nil
	}
	c.reported[key] = true
	symbol := engine.Frame(fn).RelString(c.pass.Pkg)
	f := report.Emit(c.pass, rule, pos, symbol, msg, evidence)
	f.Title = title
	c.findings = append(c.findings, f)
	return &c.findings[len(c.findings)-1]
}

// emitTogether is emit for a defect that needs two steps of fn. It reports nothing if no run does both, and it names the
// condition that possibly prevents this. first can be nil if the first step is not in fn. more has other assumptions.
func (c *checker) emitTogether(first, second ssa.Instruction, more []string, rule string, pos token.Pos, msg string, evidence ...report.Evidence) {
	assumptions := more
	if first != nil && first != second {
		conditions, possible := c.outcomes.Together(first, second)
		if !possible {
			return
		}
		assumptions = append(conditions, more...)
	}
	if f := c.emitTitled(second.Parent(), rule, pos, "", msg, evidence...); f != nil {
		for _, text := range assumptions {
			f.Assume(text)
		}
	}
}
