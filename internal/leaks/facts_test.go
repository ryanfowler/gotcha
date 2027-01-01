package leaks

import (
	"go/ast"
	"go/types"
	"maps"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/errcheck"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/leaks/misuse"
	"github.com/ryanfowler/gotcha/internal/leaks/resource"
	"github.com/ryanfowler/gotcha/internal/leaks/security"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// module is the path of this package.
const module = "github.com/ryanfowler/gotcha/internal/leaks"

// factReaders maps each declaration that gives access to the result of a fact analyzer to the analyzer. The checks read
// the result of a fact analyzer through its variable, but they get the helpers and the failures from methods of the Checker.
var factReaders = map[string]*analysis.Analyzer{
	"(*" + module + "/inspect.Checker).HelperOf":          inspect.HelperAnalyzer,
	"(*" + module + "/inspect.Checker).GivesNilWithError": inspect.FailureAnalyzer,
	"(*" + module + "/inspect.Checker).RetryOf":           inspect.RetryAnalyzer,
	"(*" + module + "/inspect.Checker).Outcomes":          outcome.Analyzer,
	module + "/inspect.CommandAnalyzer":                   inspect.CommandAnalyzer,
	module + "/errcheck.NilErrorAnalyzer":                 errcheck.NilErrorAnalyzer,
	module + "/errcheck.NilResultAnalyzer":                errcheck.NilResultAnalyzer,
	module + "/resource.ContextAnalyzer":                  resource.ContextAnalyzer,
	module + "/misuse.EnvAnalyzer":                        misuse.EnvAnalyzer,
	module + "/misuse.SQLiteAnalyzer":                     misuse.SQLiteAnalyzer,
	module + "/security.TextAnalyzer":                     security.TextAnalyzer,
	module + "/security.JSONAnalyzer":                     security.JSONAnalyzer,
	module + "/security.PasswordAnalyzer":                 security.PasswordAnalyzer,
	module + "/security.HashAnalyzer":                     security.HashAnalyzer,
	module + "/security.MemoryAnalyzer":                   security.MemoryAnalyzer,
	module + "/security.PanicAnalyzer":                    security.PanicAnalyzer,
	module + "/security.MessageAnalyzer":                  security.MessageAnalyzer,
	module + "/security.RandomAnalyzer":                   security.RandomAnalyzer,
	module + "/security.RedirectAnalyzer":                 security.RedirectAnalyzer,
}

// TestRulesNameTheirFacts compares the table factsOf with the code of the checks. Without a necessary entry, a check
// panics, or it does not know the functions of other packages. An entry that is not necessary costs time.
func TestRulesNameTheirFacts(t *testing.T) {
	t.Parallel()
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadSyntax}, "./...")
	if err != nil {
		t.Fatal(err)
	}
	uses := make(map[string]map[string]bool) // the declarations of the module that a declaration uses
	var checkFuncs []string                  // the functions of the table checks, in its sequence
	for _, pkg := range pkgs {
		for _, err := range pkg.Errors {
			t.Fatal(err)
		}
		for _, file := range pkg.Syntax {
			eachDeclaration(pkg.TypesInfo, file, func(name string, decl ast.Node) {
				uses[name] = declarationsIn(pkg.TypesInfo, decl)
				if name == module+".checks" {
					for _, check := range decl.(*ast.ValueSpec).Values[0].(*ast.CompositeLit).Elts {
						run := check.(*ast.CompositeLit).Elts[1].(*ast.SelectorExpr)
						checkFuncs = append(checkFuncs, declarationName(pkg.TypesInfo.Uses[run.Sel]))
					}
				}
			})
		}
	}
	if len(checkFuncs) != len(checks) {
		t.Fatalf("found %d functions in the table checks, want %d", len(checkFuncs), len(checks))
	}
	for name := range factReaders {
		if uses[name] == nil {
			t.Fatalf("no declaration of %s", name)
		}
	}

	want := make(map[string]map[*analysis.Analyzer]bool)
	for i, check := range checks {
		if want[check.rule] == nil {
			want[check.rule] = make(map[*analysis.Analyzer]bool)
		}
		seen := map[string]bool{checkFuncs[i]: true}
		for work := []string{checkFuncs[i]}; len(work) > 0; {
			name := work[len(work)-1]
			work = work[:len(work)-1]
			if a := factReaders[name]; a != nil {
				want[check.rule][a] = true
				continue // what the analyzer itself uses is in its field Requires
			}
			for used := range uses[name] {
				if !seen[used] {
					seen[used] = true
					work = append(work, used)
				}
			}
		}
	}
	for rule := range factsOf {
		if want[rule] == nil {
			t.Errorf("factsOf has the rule %s, but no check reports it", rule)
		}
	}
	for rule, analyzers := range want {
		got := make(map[*analysis.Analyzer]bool)
		for _, a := range factsOf[rule] {
			got[a] = true
		}
		if !maps.Equal(got, analyzers) {
			t.Errorf("factsOf[%q] has %v, but the checks read the results of %v", rule, slices.Collect(maps.Keys(got)), slices.Collect(maps.Keys(analyzers)))
		}
	}
}

// eachDeclaration calls visit for each function and each package variable of file.
func eachDeclaration(info *types.Info, file *ast.File, visit func(name string, decl ast.Node)) {
	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			visit(declarationName(info.Defs[decl.Name]), decl)
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				if spec, ok := spec.(*ast.ValueSpec); ok {
					for _, name := range spec.Names {
						visit(declarationName(info.Defs[name]), spec)
					}
				}
			}
		}
	}
}

// declarationsIn returns the functions and the package variables of the module that the code of node names.
func declarationsIn(info *types.Info, node ast.Node) map[string]bool {
	names := make(map[string]bool)
	ast.Inspect(node, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		obj := info.Uses[id]
		if obj == nil || obj.Pkg() == nil || !strings.HasPrefix(obj.Pkg().Path(), module) {
			return true
		}
		_, isFunc := obj.(*types.Func)
		if isFunc || obj.Parent() == obj.Pkg().Scope() {
			names[declarationName(obj)] = true
		}
		return true
	})
	return names
}

func declarationName(obj types.Object) string {
	if fn, ok := obj.(*types.Func); ok {
		return fn.Origin().FullName()
	}
	return obj.Pkg().Path() + "." + obj.Name()
}

func TestFactAnalyzers(t *testing.T) {
	t.Parallel()
	only := func(rules ...string) Config {
		cfg := Config{Rules: make(map[string]bool)}
		for _, rule := range rules {
			cfg.Rules[rule] = true
		}
		return cfg
	}
	for _, tc := range []struct {
		name string
		cfg  Config
		want []*analysis.Analyzer // in addition to engine.NoReturnAnalyzer
	}{
		{"no facts", only(report.RuleDecimalFileMode), nil},
		{"one", only(report.RuleTypedNil, report.RuleDecimalFileMode), []*analysis.Analyzer{errcheck.NilErrorAnalyzer}},
		{"shared", only(report.RuleResourceLeak, report.RuleHTTPBodyLeak, report.RuleEarlyUse), []*analysis.Analyzer{inspect.HelperAnalyzer, inspect.CommandAnalyzer, inspect.FailureAnalyzer, outcome.Analyzer}},
		{"security", only(report.RulePasswordInReply), []*analysis.Analyzer{security.PasswordAnalyzer}},
	} {
		got := FactAnalyzers(tc.cfg)
		// The order does not change the results, but it must be the same in each run.
		if !slices.Equal(got, FactAnalyzers(tc.cfg)) {
			t.Errorf("%s: the order changes", tc.name)
		}
		want := append([]*analysis.Analyzer{engine.NoReturnAnalyzer}, tc.want...)
		if len(got) != len(want) || slices.ContainsFunc(want, func(a *analysis.Analyzer) bool { return !slices.Contains(got, a) }) {
			t.Errorf("%s: got %v, want %v", tc.name, got, want)
		}
		requires := NewAnalyzer(tc.cfg).Requires
		if slices.ContainsFunc(got, func(a *analysis.Analyzer) bool { return !slices.Contains(requires, a) }) {
			t.Errorf("%s: the analyzer requires %v, but it needs the facts of %v", tc.name, requires, got)
		}
	}
}
