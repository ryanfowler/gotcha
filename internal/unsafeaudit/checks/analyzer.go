// Package checks holds the checks of Module B that work on one
// instruction at a time: alignment, writes to string memory, the
// deprecated reflect header types, and the cgo pointer rules. The
// uintptr-safepoint rule is in package provenance, which also gives
// these checks the origin of each value.
package checks

import (
	"go/constant"
	"go/token"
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
}

// Analyzer reports the rules unsafe-align, atomic-align-32,
// readonly-mutation, legacy-header, and cgo-nested-ptr.
var Analyzer = newAnalyzer(Config{}, provenance.Analyzer)

func newAnalyzer(cfg Config, prov *analysis.Analyzer) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: "gotchaunsafe",
		Doc: "reports misuse of unsafe.Pointer, sync/atomic alignment, string memory, and cgo pointers\n\n" +
			"unsafe-align: a pointer cast that accesses memory after the object, or\n" +
			"that gives a pointer an address that may not be aligned.\n" +
			"atomic-align-32: a 64-bit atomic operation on a field that is not\n" +
			"64-bit aligned on 32-bit platforms.\n" +
			"readonly-mutation: a write to a byte slice that shares the memory of a string.\n" +
			"legacy-header: a slice or a string made from a reflect.SliceHeader or reflect.StringHeader variable.\n" +
			"cgo-nested-ptr: Go memory that contains Go pointers passed to C.",
		Requires:   []*analysis.Analyzer{engine.Analyzer, prov},
		ResultType: reflect.TypeFor[*Result](),
		Run: func(pass *analysis.Pass) (any, error) {
			return run(pass, cfg, prov)
		},
	}
}

// Analyzers lists the analyzers that report the rules of Module B. A
// driver must run all of them: a driver shows the diagnostics and the
// results of the analyzers that it runs directly, not those of their
// requirements.
var Analyzers = []*analysis.Analyzer{provenance.Analyzer, Analyzer}

// NewAnalyzers returns the analyzers of the unsafe module configured with cfg.
func NewAnalyzers(cfg Config) []*analysis.Analyzer {
	prov := provenance.NewAnalyzer(provenance.Config{IncludeTests: cfg.IncludeTests})
	return []*analysis.Analyzer{prov, newAnalyzer(cfg, prov)}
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
}

type reportKey struct {
	rule, msg string
	file      string
	line      int
}

func run(pass *analysis.Pass, cfg Config, prov *analysis.Analyzer) (any, error) {
	c := &checker{
		pass:     pass,
		cfg:      cfg,
		prov:     pass.ResultOf[prov].(*provenance.Result),
		reported: make(map[reportKey]bool),
	}
	prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
	for _, fn := range prog.Funcs {
		for _, b := range fn.Blocks {
			if unreachable(b) {
				continue
			}
			for _, instr := range b.Instrs {
				c.checkAlign(fn, instr)
				c.checkAtomicAlign(fn, instr)
				c.checkReadOnly(fn, instr)
				c.checkLegacyHeader(fn, instr)
				c.checkCgo(fn, instr)
			}
		}
	}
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
