package engine

import (
	"go/ast"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// unusedTests returns the functions of the package in _test.go files that no code uses. For example, a generator writes a function only so that the
// compiler examines a type. Only the package itself can use a function without an exported name. A file for a different system can use it too, so the
// result is empty if there is one. A method is not in the result: an interface can call it. linked is the value of Program.Linked.
func unusedTests(pass *analysis.Pass, linked []string) []string {
	if len(pass.IgnoredFiles) > 0 {
		return nil
	}
	unused := make(map[types.Object]*ast.FuncDecl)
	for _, file := range pass.Files {
		if !strings.HasSuffix(pass.Fset.Position(file.FileStart).Filename, "_test.go") {
			continue
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && !fn.Name.IsExported() && !slices.Contains([]string{"_", "init", "main"}, fn.Name.Name) {
				unused[pass.TypesInfo.Defs[fn.Name]] = fn
			}
		}
	}
	if len(unused) == 0 {
		return nil
	}
	for name, obj := range pass.TypesInfo.Uses {
		if fn := unused[obj]; fn != nil && (name.Pos() < fn.Pos() || name.Pos() >= fn.End()) { // not a call of itself
			delete(unused, obj)
		}
	}
	var out []string
	for obj := range unused {
		if id := pass.Pkg.Path() + "." + obj.Name(); !slices.Contains(linked, id) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}
