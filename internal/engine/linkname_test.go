package engine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"
)

// TestLinked checks which functions and variables code outside of the Go files can use.
func TestLinked(t *testing.T) {
	const code = `package p

import _ "unsafe"

//go:linkname own
func own() {}

// A comment about go:linkname other.
func other() {}

//go:linkname	pull  example.com/q.push
func pull()

//export ready
func ready() {}

//go:embed p.txt
var text []byte
`
	const assembly = "TEXT ·sum(SB),4,$0\n\tCALL ·helper(SB)\n\tMOVQ $3, ·level+8(SB)\n"
	file, err := parser.ParseFile(token.NewFileSet(), "p.go", code, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	pass := &analysis.Pass{
		Files: []*ast.File{file}, Pkg: types.NewPackage("example.com/p", "p"), OtherFiles: []string{"p.h", "p.s"},
		ReadFile: func(string) ([]byte, error) { return []byte(assembly), nil },
	}
	want := []string{
		"example.com/p.ready", "example.com/p.text", "example.com/p.own", "example.com/p.pull", "example.com/q.push",
		"example.com/p.sum", "example.com/p.helper", "example.com/p.level",
	}
	if got := linked(pass); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
