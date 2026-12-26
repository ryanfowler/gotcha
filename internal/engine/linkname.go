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
