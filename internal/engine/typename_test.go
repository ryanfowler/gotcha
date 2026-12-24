package engine_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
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

// TestFuncIs compares FuncIs with the method FullName, which defines its result.
func TestFuncIs(t *testing.T) {
	const src = `package p

type (
	T              struct{}
	Alias          = T
	Generic[P any] struct{}
	Doer           interface{ Do() }
)

func (T) Value()          {}
func (*T) Pointer()       {}
func (*Alias) Aliased()   {}
func (*Generic[P]) Many() {}
func Do()                 {}
func Map[P any](P)        {}

var _ interface{ Literal() }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Defs: make(map[*ast.Ident]types.Object)}
	if _, err := new(types.Config).Check("example.com/a.b/p", fset, []*ast.File{file}, info); err != nil {
		t.Fatal(err)
	}
	failure := types.Universe.Lookup("error").Type().Underlying().(*types.Interface).Method(0)
	funcs := []*types.Func{failure}
	for _, obj := range info.Defs {
		if fn, ok := obj.(*types.Func); ok {
			funcs = append(funcs, fn)
		}
	}
	names := []string{"", "Do", "p.Do", ".Do", "().Do", "(T).Value", "T.Value", "(example.com/a.b/p.T)Value",
		"(example.com/a.b/p.T).Pointer", "(*example.com/a.b/p.T).Value", "(*example.com/a.b/p.T).", "example.com/a.b/p.T.Value"}
	for _, fn := range funcs {
		// FuncIs does not know a receiver with type parameters, or without a name.
		if fn.Name() != "Many" && fn.Name() != "Literal" {
			names = append(names, fn.FullName())
		}
	}
	for _, fn := range funcs {
		for _, name := range names {
			if got, want := engine.FuncIs(fn, name), fn.FullName() == name; got != want {
				t.Errorf("FuncIs(%s, %q) = %v, want %v", fn.FullName(), name, got, want)
			}
		}
		if !slices.Contains(names, fn.FullName()) {
			continue
		}
		if !engine.FuncIs(fn, "errors.Is", fn.FullName()) {
			t.Errorf("FuncIs does not find %s after a different name", fn.FullName())
		}
	}
	if engine.FuncIs(nil, names...) {
		t.Error("FuncIs finds a name for a nil function")
	}
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }
