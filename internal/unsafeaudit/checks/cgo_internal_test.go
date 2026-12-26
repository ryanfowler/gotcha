package checks

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"
)

func TestGoPointer(t *testing.T) {
	const src = `package p

import "unsafe"

type _Ctype_char int8

type Flat struct{ A int32; B [4]float64 }
type Str struct{ ID int; Name string }
type Deep struct{ ID int; In struct{ Tags [2][]int } }
type CPtrs struct{ S *_Ctype_char; V unsafe.Pointer; Out **_Ctype_char; F *[0]byte }
type Ptr struct{ P *int }
type Zero struct{ _ [0]func(); X int }
type List struct{ Next *List }
type Iface struct{ V any }
type Gen[T any] struct{ V T }
type GenInt = Gen[int]
type GenStr = Gen[string]
type RecPtr *RecPtr
type RecPtrField struct{ P RecPtr }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := (&types.Config{Importer: importer.Default()}).Check("p", fset, []*ast.File{file}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		path, kind string
		found      bool
	}{
		"Flat":        {},
		"Str":         {"Name", "string", true},
		"Deep":        {"In.Tags[i]", "slice", true},
		"CPtrs":       {},
		"Ptr":         {"P", "pointer", true},
		"Zero":        {},
		"List":        {"Next", "pointer", true},
		"Iface":       {"V", "interface", true},
		"GenInt":      {},
		"GenStr":      {"V", "string", true},
		"RecPtrField": {"P", "pointer", true},
	} {
		path, kind, found := goPointer(pkg.Scope().Lookup(name).Type())
		if path != want.path || kind != want.kind || found != want.found {
			t.Errorf("%s: got (%q, %q, %v), want (%q, %q, %v)", name, path, kind, found, want.path, want.kind, want.found)
		}
	}
	// The type parameter of the generic type itself can be anything.
	gen := pkg.Scope().Lookup("Gen").Type()
	if _, _, found := goPointer(gen); found {
		t.Error("Gen[T]: a type parameter must not count as a Go pointer")
	}
}
