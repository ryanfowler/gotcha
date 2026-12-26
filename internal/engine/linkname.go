package engine

import (
	"go/ast"
	"strings"
)

// linked returns the functions that a different package can call because of a comment go:linkname. The comment can be in the
// package of the function or in the other package.
func linked(files []*ast.File, pkg string) []string {
	var out []string
	for _, file := range files {
		for _, group := range file.Comments {
			for _, comment := range group.List {
				names, ok := strings.CutPrefix(comment.Text, "//go:linkname ")
				if !ok {
					continue
				}
				for i, name := range strings.Fields(names) {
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
