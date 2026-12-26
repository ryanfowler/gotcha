package engine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"testing"
)

// TestLinked checks which functions another package can call because of a comment.
func TestLinked(t *testing.T) {
	const code = `package p

import _ "unsafe"

//go:linkname own
func own() {}

// A comment about go:linkname other.
func other() {}

//go:linkname	pull  example.com/q.push
func pull()
`
	file, err := parser.ParseFile(token.NewFileSet(), "p.go", code, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com/p.own", "example.com/p.pull", "example.com/q.push"}
	if got := linked([]*ast.File{file}, "example.com/p"); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
