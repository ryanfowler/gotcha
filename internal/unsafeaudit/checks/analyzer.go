// Package checks reports all rules of the unsafe module: uintptr-safepoint,
// alignment, writes to string memory, the deprecated reflect header types,
// and the cgo pointer rules. Package provenance computes pointer origins,
// cross-package facts, and safepoint crossings.
package checks

import (
	"go/constant"
	"go/token"
	"maps"
	"reflect"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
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

// Analyzer reports all rules of the unsafe module: uintptr-safepoint,
// unsafe-align, atomic-align-32, readonly-mutation, legacy-header, and
// cgo-nested-ptr.
var Analyzer = NewAnalyzer(Config{})

// NewAnalyzer returns an unsafe analyzer with the given configuration.
func NewAnalyzer(cfg Config) *analysis.Analyzer {
	cfg.Rules = maps.Clone(cfg.Rules)
	reqs := []*analysis.Analyzer{engine.Analyzer}
	if cfg.NeedsProvenance() {
		reqs = append(reqs, provenance.Analyzer)
	}
	return &analysis.Analyzer{
		Name: "gotchaunsafe",
		Doc: "reports misuse of unsafe.Pointer, sync/atomic alignment, string memory, and cgo pointers\n\n" +
			"uintptr-safepoint: a uintptr from a Go pointer that is live across a GC safepoint.\n" +
			"unsafe-align: a pointer cast that accesses memory after the object, or\n" +
			"that gives a pointer an address that may not be aligned.\n" +
			"atomic-align-32: a 64-bit atomic operation on a field that is not\n" +
			"64-bit aligned on 32-bit platforms.\n" +
			"readonly-mutation: a write to a byte slice that shares the memory of a string.\n" +
			"legacy-header: a slice or a string made from a reflect.SliceHeader or reflect.StringHeader variable.\n" +
			"cgo-nested-ptr: Go memory that contains Go pointers passed to C.",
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

// checker holds the state of one pass.
type checker struct {
	pass *analysis.Pass
	cfg  Config
	prov *provenance.Result
	// reported holds the findings by source line, so that one source
	// construct gives a message once.
	reported map[reportKey]bool
	findings []report.Finding

	// misaligned holds the calls that atomic-align-32 found, by struct.
	misaligned map[string][]atomicUse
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
	}
	if cfg.NeedsProvenance() {
		c.prov = pass.ResultOf[provenance.Analyzer].(*provenance.Result)
	}
	if cfg.enabled(report.RuleUintptrSafepoint) {
		for _, sp := range c.prov.Safepoints {
			if !sp.Pos.IsValid() {
				continue
			}
			if !c.cfg.IncludeTests && strings.HasSuffix(c.pass.Fset.Position(sp.Pos).Filename, "_test.go") {
				continue
			}
			symbol := engine.Frame(sp.Fn).RelString(c.pass.Pkg)
			f := report.Emit(c.pass, report.RuleUintptrSafepoint, sp.Pos, symbol, sp.Message, sp.Evidence)
			f.Title = sp.Title
			c.findings = append(c.findings, f)
		}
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
			if unreachable(b) {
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

// emit reports one finding. A message is reported once for each source
// line.
func (c *checker) emit(fn *ssa.Function, rule string, pos token.Pos, msg string, evidence ...report.Evidence) {
	if !pos.IsValid() {
		return
	}
	p := c.pass.Fset.Position(pos)
	if !c.cfg.IncludeTests && strings.HasSuffix(p.Filename, "_test.go") {
		return
	}
	key := reportKey{rule, msg, p.Filename, p.Line}
	if c.reported[key] {
		return
	}
	c.reported[key] = true
	symbol := engine.Frame(fn).RelString(c.pass.Pkg)
	c.findings = append(c.findings, report.Emit(c.pass, rule, pos, symbol, msg, evidence))
}

// unreachable reports whether a constant condition excludes block b, as
// in the code for another word size:
//
//	if unsafe.Sizeof(uintptr(0)) == 4 { ... }
func unreachable(b *ssa.BasicBlock) bool {
	for ; b != nil; b = b.Idom() {
		if len(b.Preds) != 1 {
			continue
		}
		pred := b.Preds[0]
		branch, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If)
		if !ok || pred.Succs[0] == pred.Succs[1] {
			continue
		}
		cond, ok := branch.Cond.(*ssa.Const)
		if ok && constant.BoolVal(cond.Value) != (pred.Succs[0] == b) {
			return true
		}
	}
	return false
}
