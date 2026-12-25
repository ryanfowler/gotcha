package engine

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

// buildSSA type-checks src as package "example.com/p" and runs the real
// buildssa analyzer on it, so tests see the SSA form that production sees.
func buildSSA(t *testing.T, src string) *buildssa.SSA {
	t.Helper()
	return buildProgram(t, src).SSA
}

// typeCheck parses and type-checks src as package path and returns a base
// analysis.Pass with no-op fact functions.
func typeCheck(t *testing.T, fset *token.FileSet, path, src string, imp types.Importer) analysis.Pass {
	t.Helper()
	file, err := parser.ParseFile(fset, "p.go", src, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	files := []*ast.File{file}
	info := &types.Info{
		Types:        make(map[ast.Expr]types.TypeAndValue),
		Defs:         make(map[*ast.Ident]types.Object),
		Uses:         make(map[*ast.Ident]types.Object),
		Implicits:    make(map[ast.Node]types.Object),
		Instances:    make(map[*ast.Ident]types.Instance),
		Scopes:       make(map[ast.Node]*types.Scope),
		Selections:   make(map[*ast.SelectorExpr]*types.Selection),
		FileVersions: make(map[*ast.File]string),
	}
	conf := &types.Config{Importer: imp}
	pkg, err := conf.Check(path, fset, files, info)
	if err != nil {
		t.Fatal(err)
	}
	return analysis.Pass{
		Fset:             fset,
		Files:            files,
		Pkg:              pkg,
		TypesInfo:        info,
		ResultOf:         map[*analysis.Analyzer]any{},
		ImportObjectFact: func(types.Object, analysis.Fact) bool { return false },
		ExportObjectFact: func(types.Object, analysis.Fact) {},
	}
}

// buildProgram is like buildSSA, but returns the complete result of Analyzer.
func buildProgram(t *testing.T, src string) *Program {
	t.Helper()
	fset := token.NewFileSet()
	base := typeCheck(t, fset, "example.com/p", src, importer.ForCompiler(fset, "source", nil))
	// Run engine.Analyzer and its dependencies, in dependency order.
	results := make(map[*analysis.Analyzer]any)
	for _, a := range []*analysis.Analyzer{NoReturnAnalyzer, Analyzer} {
		pass := base
		pass.Analyzer = a
		pass.ResultOf = results
		res, err := a.Run(&pass)
		if err != nil {
			t.Fatal(err)
		}
		results[a] = res
	}
	return results[Analyzer].(*Program)
}

// srcFunc returns the source function with the given name.
func srcFunc(t *testing.T, res *buildssa.SSA, name string) *ssa.Function {
	t.Helper()
	for _, fn := range res.SrcFuncs {
		if fn.Name() == name {
			return fn
		}
	}
	t.Fatalf("function %s not found", name)
	return nil
}

// findInstr returns the first instruction of type T in fn or in its nested
// anonymous functions for which match is true.
func findInstr[T ssa.Instruction](fn *ssa.Function, match func(T) bool) (T, bool) {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if x, ok := instr.(T); ok && match(x) {
				return x, true
			}
		}
	}
	for _, anon := range fn.AnonFuncs {
		if x, ok := findInstr(anon, match); ok {
			return x, true
		}
	}
	var zero T
	return zero, false
}
