package engine_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// TestTypeIs compares TypeIs with types.TypeString, which defines its result.
func TestTypeIs(t *testing.T) {
	const src = `package p

import "time"

type (
	Named            struct{}
	Alias            = Named
	TimeAlias        = time.Time
	PointerAlias     = *Named
	Generic[T any]   struct{}
	GenericAlias[T any] = Generic[T]
)

var (
	named        Named
	pointer      *Named
	double       **Named
	alias        Alias
	toAlias      *Alias
	timeAlias    TimeAlias
	std          time.Time
	pointerAlias PointerAlias
	generic      Generic[int]
	genericAlias GenericAlias[int]
	err          error
	basic        int
	anyValue     any
	slice        []Named
	function     func(Named)
)

func f[T any](param T, local Generic[T]) {
	type Inside struct{}
	var inside Inside
	_ = inside
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Defs: make(map[*ast.Ident]types.Object)}
	clock := types.NewPackage("time", "time")
	moment := types.NewTypeName(token.NoPos, clock, "Time", nil)
	types.NewNamed(moment, types.NewStruct(nil, nil), nil)
	clock.Scope().Insert(moment)
	clock.MarkComplete()
	conf := types.Config{Importer: importerFunc(func(string) (*types.Package, error) { return clock, nil })}
	if _, err := conf.Check("example.com/a.b/p", fset, []*ast.File{file}, info); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{"": true, "*": true, ".": true, "p.Named": true, "Named": true, "time.Tim": true, "example.com/a.b/pNamed": true, "example.com/a.b/p.Generic": true, "example.com/a.b/p.GenericAlias": true, ".Local": true, "Local": true}
	var all []types.Type
	for _, obj := range info.Defs {
		if obj == nil || obj.Type() == nil {
			continue
		}
		all = append(all, obj.Type())
		// TypeIs knows only names, and pointers to them.
		elem := obj.Type()
		for {
			ptr, ok := elem.(*types.Pointer)
			if !ok {
				break
			}
			elem = ptr.Elem()
		}
		switch x := elem.(type) {
		case *types.Named:
			if x.TypeArgs().Len()+x.TypeParams().Len() == 0 {
				names[types.TypeString(obj.Type(), nil)] = true
			}
		case *types.Alias:
			if x.TypeArgs().Len()+x.TypeParams().Len() == 0 {
				names[types.TypeString(obj.Type(), nil)] = true
			}
		}
	}
	if !names["error"] || !names["**example.com/a.b/p.Named"] || !names["example.com/a.b/p.TimeAlias"] {
		t.Fatalf("the test does not have the names that it needs: %v", names)
	}
	// A package can have no path.
	local := types.NewTypeName(token.NoPos, types.NewPackage("", "p"), "Local", nil)
	all = append(all, types.NewNamed(local, types.NewStruct(nil, nil), nil))
	for _, typ := range all {
		for name := range names {
			if got, want := engine.TypeIs(typ, name), types.TypeString(typ, nil) == name; got != want {
				t.Errorf("TypeIs(%v, %q) = %v, want %v", typ, name, got, want)
			}
		}
	}
	pointer := types.NewPointer(moment.Type())
	if !engine.TypeIs(pointer, "*time.Time") {
		t.Error("TypeIs does not know *time.Time")
	}
	if n := testing.AllocsPerRun(10, func() { engine.TypeIs(pointer, "*time.Time") }); n > 0 {
		t.Errorf("TypeIs allocates %v times", n)
	}
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }
