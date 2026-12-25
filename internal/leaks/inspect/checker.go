package inspect

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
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
	// MarkFile optionally records analyzed file paths for -explain diagnostics.
	MarkFile func(string)
}

func (c Config) Enabled(rule string) bool {
	return c.Rules == nil || c.Rules[rule]
}

type Checker struct {
	Pass     *analysis.Pass
	Cfg      Config
	Prog     *engine.Program
	reported map[token.Pos]bool
	Helpers  Helpers
	Stores   map[*types.Var][]ssa.Value // see fieldStores
	// helpersFound is true if helpers has each function that the package calls.
	HelpersFound  bool
	Closed        []types.Type              // the elements of the channels that the package can close; see closes
	callers       Callers                   // see FindCallers
	NewFolders    map[*types.Var]bool       // see isNewFolder
	Replies       map[*ssa.Function]Reply   // see helperReply
	initialValues map[*ssa.Global]ssa.Value // see InitialValue
	ChangedFlags  map[*ssa.Call]bool        // see changesFlag
	fullNames     map[*types.Func]string    // see FullName
	namedCalls    []namedCall               // see EachNamedCall
	Findings      []claim.Finding
}

func NewChecker(pass *analysis.Pass, cfg Config) *Checker {
	return &Checker{
		Pass:      pass,
		Cfg:       cfg,
		Prog:      pass.ResultOf[engine.Analyzer].(*engine.Program),
		reported:  make(map[token.Pos]bool),
		Helpers:   make(Helpers),
		fullNames: make(map[*types.Func]string),
	}
}

func (c *Checker) Skip(pos token.Pos) bool {
	if !pos.IsValid() {
		return false
	}
	return !c.Cfg.IncludeTests && strings.HasSuffix(c.Pass.Fset.Position(pos).Filename, "_test.go")
}

func (c *Checker) At(pos token.Pos) string {
	p := c.Pass.Fset.Position(pos)
	return fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line)
}

func (c *Checker) TraceAt(pos token.Pos, format string, args ...any) {
	if c.Cfg.Trace == nil || !pos.IsValid() {
		return
	}
	c.Cfg.Trace(c.Pass.Fset.Position(pos), fmt.Sprintf(format, args...))
}

func (c *Checker) Emit(fn *ssa.Function, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence) *claim.Finding {
	return c.EmitIn(engine.Frame(fn).RelString(c.Pass.Pkg), rule, pos, symbol, title, msg, evidence)
}

// EmitIn is like emit, for a finding that is in the declaration with the name owner.
func (c *Checker) EmitIn(owner, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence) *claim.Finding {
	if !c.Cfg.Enabled(rule) || !pos.IsValid() || c.Skip(pos) || c.reported[pos] {
		return nil
	}
	c.reported[pos] = true
	f := report.Emit(c.Pass, rule, pos, symbol, msg, evidence)
	f.Title = title
	f.Struct = owner
	c.Findings = append(c.Findings, claim.Of(f, nil))
	return &c.Findings[len(c.Findings)-1]
}

func UnreachableBlock(b *ssa.BasicBlock) bool {
	if b == nil {
		return true
	}
	fn := b.Parent()
	return b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0)
}

// testWords has the first words of a name such as mock_server.
var testWords = Words("test tests mock mocks fake fakes")

// IsTestPackage reports whether path is that of a package with helpers for tests, such as internal/testutil,
// http_mock, or test_helper. They usually write to a new folder.
func IsTestPackage(path string) bool {
	for element := range strings.SplitSeq(path, "/") {
		first, _, more := strings.Cut(element, "_")
		if more && slices.Contains(testWords, first) {
			return true
		}
		word := element[strings.LastIndexByte(element, '_')+1:]
		if StartsWithFold(word, "test", "mock", "fake") && !strings.ContainsAny(word, "0123456789.-") {
			return true
		}
	}
	return false
}

// HelpsTestsAt reports whether the file at pos imports the package testing.
func (c *Checker) HelpsTestsAt(pos token.Pos) bool {
	if !pos.IsValid() {
		return false
	}
	for _, file := range c.Pass.Files {
		if file.FileStart <= pos && pos < file.FileEnd {
			return slices.ContainsFunc(file.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == `"testing"` })
		}
	}
	return false
}
