package engine

import (
	"go/ast"
	"slices"
	"strings"
)

// linked returns the functions that code outside of the package can call because of a comment. A comment go:linkname is for a different
// package, and it can be in the package of the function or in the other package. The other comments are for C and for WebAssembly.
func linked(files []*ast.File, pkg string) []string {
	var out []string
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Doc != nil && slices.ContainsFunc(fn.Doc.List, func(comment *ast.Comment) bool {
				return strings.HasPrefix(comment.Text, "//export ") || strings.HasPrefix(comment.Text, "//go:wasmexport ")
			}) {
				out = append(out, pkg+"."+fn.Name.Name)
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
						name = pkg + "." + name
					}
					out = append(out, name)
				}
			}
		}
	}
	return out
}
