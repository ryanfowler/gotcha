package engine

import (
	"go/ast"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

// linked returns the functions and the variables that code outside of the Go files of the package can use:
//
//   - A comment go:linkname is for a different package, and it can be in the package of the name or in the other package.
//   - C and WebAssembly call a function with a comment such as //export.
//   - The compiler gives a variable with a comment go:embed its value.
//   - An assembly file writes ·name for a name of the package.
func linked(pass *analysis.Pass) []string {
	pkg := pass.Pkg.Path() + "."
	var out []string
	for _, file := range pass.Files {
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if hasDirective(decl.Doc, "//export ", "//go:wasmexport ") {
					out = append(out, pkg+decl.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					if spec, ok := spec.(*ast.ValueSpec); ok && (hasDirective(decl.Doc, "//go:embed ") || hasDirective(spec.Doc, "//go:embed ")) {
						out = append(out, pkg+spec.Names[0].Name)
					}
				}
			}
		}
		for _, group := range file.Comments {
			for _, comment := range group.List {
				names := strings.Fields(comment.Text)
				if names[0] != "//go:linkname" {
					continue
				}
				for i, name := range names[1:] {
					if i == 0 {
						name = pkg + name
					}
					out = append(out, name)
				}
			}
		}
	}
	for _, path := range pass.OtherFiles {
		if text, err := pass.ReadFile(path); err == nil && strings.HasSuffix(path, ".s") {
			for _, after := range strings.Split(string(text), "·")[1:] {
				out = append(out, pkg+after[:len(after)-len(strings.TrimLeftFunc(after, isInName))])
			}
		}
	}
	return out
}

func isInName(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

func hasDirective(doc *ast.CommentGroup, directives ...string) bool {
	return doc != nil && slices.ContainsFunc(doc.List, func(comment *ast.Comment) bool {
		return slices.ContainsFunc(directives, func(directive string) bool { return strings.HasPrefix(comment.Text, directive) })
	})
}

// CallsC reports whether cgo made fn to call a function of C. C writes the result of fn, and its Go code never assigns it.
func CallsC(fn *ssa.Function) bool {
	return strings.HasPrefix(fn.Name(), "_Cfunc_") || strings.HasPrefix(fn.Name(), "_C2func_")
}
