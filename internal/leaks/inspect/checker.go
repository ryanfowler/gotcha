package inspect

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Config holds the parameters of the leaks module.
type Config struct {
	// IncludeTests makes code in _test.go files reportable.
	IncludeTests bool
	// Rules selects which rules to run. A nil map enables all rules.
	Rules map[string]bool
	// Trace optionally records explanation decisions at a targeted file:line.
	// Nil disables all explanation tracing with zero overhead.
	Trace func(token.Position, string)
	// MarkFile optionally records analyzed file paths for --explain diagnostics.
	MarkFile func(string)
}

// Enabled reports whether the run reports the findings of a rule.
func (c Config) Enabled(rule string) bool {
	return c.Rules == nil || c.Rules[rule]
}

// Checker is one run of the module for a package. It has the package, and what the rules know of it, and it
// collects the findings.
type Checker struct {
	Pass     *analysis.Pass
	Cfg      Config
	Prog     *engine.Program
	Findings []claim.Finding
	reported map[token.Pos]bool
	Helpers  Helpers
	// HelpersFound is true if Helpers has each function that the package calls.
	HelpersFound  bool
	callers       Callers                   // see FindCallers
	initialValues map[*ssa.Global]ssa.Value // see InitialValue
	fullNames     map[*types.Func]string    // see FullName
	index         *ssaIndex                 // see ensureIndex
	memos         map[reflect.Type]any      // see Memo
	diags         []analysis.Diagnostic     // buffered diagnostics on Fork()
}

// NewChecker returns a Checker without findings for the package of pass.
func NewChecker(pass *analysis.Pass, cfg Config) *Checker {
	return &Checker{
		Pass:      pass,
		Cfg:       cfg,
		Prog:      pass.ResultOf[engine.Analyzer].(*engine.Program),
		reported:  make(map[token.Pos]bool),
		Helpers:   make(Helpers),
		fullNames: make(map[*types.Func]string),
		memos:     make(map[reflect.Type]any),
	}
}

// PrebuildIndex eagerly constructs the shared read-only SSA instruction index.
// Call before Fork so forked Checkers share the same index without rebuilding it.
func (c *Checker) PrebuildIndex() {
	c.ensureIndex()
}

// Fork returns an independent Checker for concurrent execution of checks on the
// same package. It shares immutable inputs (Cfg, Prog, Helpers) and any prebuilt
// SSA index, while giving the fork its own mutable caches, finding state, and
// buffered Pass.Report callback so the parent Pass.Report is never called
// concurrently.
func (c *Checker) Fork() *Checker {
	helpers := c.Helpers
	if !c.HelpersFound {
		helpers = make(Helpers)
	}
	w := &Checker{
		Cfg:          c.Cfg,
		Prog:         c.Prog,
		reported:     make(map[token.Pos]bool),
		Helpers:      helpers,
		HelpersFound: c.HelpersFound,
		fullNames:    make(map[*types.Func]string),
		index:        c.index,
		memos:        make(map[reflect.Type]any),
	}
	if c.Pass != nil {
		passCopy := *c.Pass
		passCopy.Report = func(d analysis.Diagnostic) {
			w.diags = append(w.diags, d)
		}
		w.Pass = &passCopy
	}
	return w
}

// TakeFindings returns the findings and buffered diagnostics accumulated on c
// and resets c's finding, diagnostic, and reported-position state so c can be
// reused for another check.
func (c *Checker) TakeFindings() ([]claim.Finding, []analysis.Diagnostic) {
	findings, diags := c.Findings, c.diags
	c.Findings, c.diags = nil, nil
	clear(c.reported)
	return findings, diags
}

// Memo returns the result of find, and calls find only one time for each Checker. The type T is the key, so each user
// must have a type of its own.
func Memo[T any](c *Checker, find func() T) T {
	key := reflect.TypeFor[T]()
	if known, ok := c.memos[key]; ok {
		return known.(T)
	}
	found := find()
	c.memos[key] = found
	return found
}

// Skip reports whether the run does not examine the code at pos: test code, usually.
func (c *Checker) Skip(pos token.Pos) bool {
	if !pos.IsValid() {
		return false
	}
	return !c.Cfg.IncludeTests && strings.HasSuffix(c.Prog.Position(pos).Filename, "_test.go")
}

// At formats a position for a message, as "store.go:42".
func (c *Checker) At(pos token.Pos) string {
	return ShortPosition(c.Prog.Position(pos))
}

// ShortPosition formats a position as "store.go:42".
func ShortPosition(p token.Position) string {
	return filepath.Base(p.Filename) + ":" + strconv.Itoa(p.Line)
}

// TraceAt records a decision about the code at pos, for the flag --explain.
func (c *Checker) TraceAt(pos token.Pos, format string, args ...any) {
	if c.Cfg.Trace == nil || !pos.IsValid() {
		return
	}
	c.Cfg.Trace(c.Prog.Position(pos), fmt.Sprintf(format, args...))
}

// Emit reports a finding in fn. It returns nil if the run does not report the rule or the code, or if the position
// already has a finding. The caller can change the result.
func (c *Checker) Emit(fn *ssa.Function, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence) *claim.Finding {
	return c.EmitWithFixes(fn, rule, pos, symbol, title, msg, evidence, nil)
}

// EmitWithFixes is like Emit, for a finding with the result of Fix. A nil slice is correct.
func (c *Checker) EmitWithFixes(fn *ssa.Function, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence, fixes []analysis.SuggestedFix) *claim.Finding {
	return c.EmitIn(engine.Frame(fn).RelString(c.Pass.Pkg), rule, pos, symbol, title, msg, evidence, fixes)
}

// EmitIn is like EmitWithFixes, for a finding that is in the declaration with the name owner.
func (c *Checker) EmitIn(owner, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence, fixes []analysis.SuggestedFix) *claim.Finding {
	if !c.Cfg.Enabled(rule) || !pos.IsValid() || c.Skip(pos) || c.reported[pos] {
		return nil
	}
	c.reported[pos] = true
	f := report.EmitWithFixes(c.Pass, rule, pos, symbol, msg, evidence, fixes)
	f.Title = title
	f.Struct = owner
	c.Findings = append(c.Findings, claim.Of(f, nil))
	return &c.Findings[len(c.Findings)-1]
}

// ConfirmAt is f.Confirm(open...) for a defect that needs a run to the instruction at. If open is empty, the condition that possibly prevents
// such a run takes its place. If there is no run, it does nothing: the code of the defect is dead.
func (c *Checker) ConfirmAt(f *claim.Finding, at ssa.Instruction, open ...string) {
	doubt, isReached := c.Outcomes().DoubtAt(at)
	if doubt != "" && len(open) == 0 {
		open = []string{doubt}
	}
	if isReached {
		f.Confirm(open...)
	}
}

// ConfirmWay is ConfirmAt for a defect that needs a run from the instruction first to the instruction second. The run executes no instruction for
// which stop is true, and takes no step for which blocked is true. blocked can be nil.
func (c *Checker) ConfirmWay(f *claim.Finding, first, second ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) {
	switch open, found := c.Outcomes().WayPast(first, second, stop, blocked); {
	case !found:
	case open != nil:
		c.ConfirmAt(f, first, outcome.Doubt(c.Pass.Fset, open))
	default:
		c.ConfirmAt(f, first)
	}
}

// InModule reports whether pkg belongs to the module of the package of pass, or can belong to it because the module is
// unknown.
func InModule(pass *analysis.Pass, pkg *types.Package) bool {
	return pass.Module == nil || pass.Module.Path == "" || pkg == pass.Pkg ||
		pkg.Path() == pass.Module.Path || strings.HasPrefix(pkg.Path(), pass.Module.Path+"/")
}

// InKnownModule reports whether pkg belongs to the module of the package of pass.
// Unlike InModule, it returns false for other packages when the module is unknown, and for nil, the package of error.Error.
func InKnownModule(pass *analysis.Pass, pkg *types.Package) bool {
	return pkg == pass.Pkg || pkg != nil && pass.Module != nil && pass.Module.Path != "" && InModule(pass, pkg)
}

// FuncsAndInit returns all functions of the package plus its initializer, if any.
func (c *Checker) FuncsAndInit() []*ssa.Function {
	if c.Prog.SSA == nil {
		return c.Prog.Funcs
	}
	if init := c.Prog.SSA.Pkg.Func("init"); init != nil {
		return append(slices.Clip(c.Prog.Funcs), init)
	}
	return c.Prog.Funcs
}

// Mentions reports whether n contains a use of v.
func (c *Checker) Mentions(n ast.Node, v types.Object) bool {
	found := false
	ast.Inspect(n, func(n ast.Node) bool {
		name, ok := n.(*ast.Ident)
		found = found || ok && c.Pass.TypesInfo.Uses[name] == v
		return !found
	})
	return found
}

// EachNode calls visit for each syntax node of each non-skipped function, without
// entering nested function literals (which are visited as their own functions).
func (c *Checker) EachNode(visit func(fn *ssa.Function, n ast.Node) bool) {
	for _, fn := range c.Prog.Funcs {
		syntax := fn.Syntax()
		if c.Skip(fn.Pos()) || syntax == nil {
			continue
		}
		ast.Inspect(syntax, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok && lit != syntax {
				return false
			}
			return visit(fn, n)
		})
	}
}

// UnreachableBlock reports whether b does not run in the usual flow of its function.
func UnreachableBlock(b *ssa.BasicBlock) bool {
	if b == nil {
		return true
	}
	fn := b.Parent()
	return b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0)
}

// HelpsTestsAt reports whether the file at pos imports the package testing.
func (c *Checker) HelpsTestsAt(pos token.Pos) bool {
	file := c.fileAt(pos)
	return file != nil && slices.ContainsFunc(file.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == `"testing"` })
}
