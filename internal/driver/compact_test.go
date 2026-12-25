package driver

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"testing"

	"golang.org/x/tools/go/gcexportdata"
)

const compactSource = `package p

import (
	"io"
	"sync/atomic"

	_ "unique" // no declaration refers to it
)

const (
	Small   = 1
	Big     = 1 << 100
	Third   = 1.0 / 3
	Text    = "text"
	Complex = 1 + 2i
	hidden  = 7
)

type List[T any] struct {
	next *List[T]
	Item T
}

func (l *List[E]) Next() *List[E]                            { return l.next }
func (l List[_]) Len() int                                   { type local int; return int(local(0)) }
func Map[K comparable, V ~[]K | ~map[K]V2, V2 any](v V) (r K) { return r }

type Ordered interface {
	~int | ~string
	Compare(other any) int
}
type Sorted[T Ordered, L interface{ Add(T) L }] struct{ list L }

type Tree struct {
	*List[int]
	Left, Right *Tree
	parent      *node ` + "`json:\"-\"`" + `
	Counter     atomic.Pointer[Tree]
	Hook        func(t *Tree, more ...string) (n int, err error)
	Inline      struct{ io.Reader; X, y chan<- [4]Tree }
}

func (Tree) unexported() {}

type node struct{ owner Alias }
type unused struct{}
type Alias = *Tree
type Self = *struct{ Again Holder }
type Holder struct{ s Self }
type Pair[A any] = struct{ First, Second A }
type Box[T any] interface{ Get() T }
type Same Tree
type Ints List[int]
type Reader interface {
	io.Reader
	Again() Reader
	private()
}

var (
	Root    Tree
	Pairs   Pair[Tree]
	Boxed   Box[Tree]
	Number  atomic.Pointer[int]
	Literal interface{ Do(Reader) interface{ Done() } }
	Any     any
	Err     error
	Plain   map[string][]int
	Private node
)

func Variadic(first int, rest ...*Tree) (named <-chan Alias) { return nil }
`

// TestCompactPackage compares the copies with the result of gcexportdata, which has the
// same declarations.
func TestCompactPackage(t *testing.T) {
	fset := token.NewFileSet()
	std := importer.ForCompiler(fset, "source", nil).(types.ImporterFrom)
	file, err := parser.ParseFile(fset, "p.go", compactSource, 0)
	if err != nil {
		t.Fatal(err)
	}
	conf := types.Config{Importer: std}
	own, err := conf.Check("example.com/p", fset, []*ast.File{file}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var imports []string
	for _, p := range compactPackage(own).Imports() {
		imports = append(imports, p.Path())
	}
	if want := []string{"io", "sync/atomic"}; !slices.Equal(imports, want) {
		t.Errorf("the copy imports %v, want %v", imports, want)
	}
	if number := own.Scope().Lookup("Number").Type(); compactPackage(own).Scope().Lookup("Number").Type() == number {
		t.Error("the copy uses an instance of the type checker, which can refer to the original package")
	}

	hidden := types.NewPackage("example.com/hidden", "hidden")
	hidden.Scope().Insert(types.NewVar(token.NoPos, hidden, "private", types.Typ[types.Int]))
	hidden.MarkComplete()
	if names := compactPackage(hidden).Scope().Names(); len(names) > 0 {
		t.Errorf("the copy has the unexported declarations %v", names)
	}

	pkgs := []*types.Package{own}
	for _, path := range []string{"io", "iter", "maps", "slices", "reflect", "sync/atomic", "go/ast", "unique"} {
		pkg, err := std.ImportFrom(path, ".", 0)
		if err != nil {
			t.Fatal(err)
		}
		pkgs = append(pkgs, pkg)
	}
	for _, pkg := range pkgs {
		t.Run(pkg.Path(), func(t *testing.T) {
			var buf bytes.Buffer
			if err := gcexportdata.Write(&buf, fset, pkg); err != nil {
				t.Fatal(err)
			}
			read, err := gcexportdata.Read(&buf, fset, make(map[string]*types.Package), pkg.Path())
			if err != nil {
				t.Fatal(err)
			}
			copied := compactPackage(pkg)
			if !copied.Complete() {
				t.Error("the copy is not complete")
			}
			got, want := describePackage(t, fset, copied, pkg), describePackage(t, fset, read, pkg)
			if len(want) == 0 {
				t.Fatal("the package has no declarations")
			}
			for _, line := range got {
				if !slices.Contains(want, line) {
					t.Errorf("only in the copy: %s", line)
				}
			}
			for _, line := range want {
				if !slices.Contains(got, line) {
					t.Errorf("not in the copy: %s", line)
				}
			}
		})
	}
}

// describePackage returns a text for each object that the declarations of pkg use. The
// objects must not be in the package from.
func describePackage(t *testing.T, fset *token.FileSet, pkg, from *types.Package) (lines []string) {
	seen := make(map[any]bool)
	var visit func(typ types.Type)
	object := func(obj types.Object) {
		if obj.Pkg() == from {
			t.Errorf("%s refers to the original package", obj)
		}
		if obj.Pkg() != nil && obj.Pkg().Path() == pkg.Path() {
			if obj.Pkg() != pkg {
				t.Errorf("%s is in a different copy of the package", obj)
			}
			lines = append(lines, fmt.Sprintf("%s: %s", fset.Position(obj.Pos()), types.ObjectString(obj, nil)))
		}
	}
	tuple := func(list *types.Tuple) {
		for v := range list.Variables() {
			object(v)
			lines = append(lines, fmt.Sprintf("%s is a %s", v.Name(), v.Kind()))
			visit(v.Type())
		}
	}
	params := func(list *types.TypeParamList) {
		for p := range list.TypeParams() {
			visit(p)
		}
	}
	visit = func(typ types.Type) {
		if typ == nil || seen[typ] {
			return
		}
		seen[typ] = true
		switch x := typ.(type) {
		case *types.Named:
			object(x.Obj())
			for arg := range x.TypeArgs().Types() {
				visit(arg)
			}
			if x.Origin() != x {
				visit(x.Origin())
			}
			if x.Obj().Pkg() != pkg {
				return
			}
			params(x.TypeParams())
			visit(x.Underlying())
			for m := range x.Methods() {
				object(m)
				object(m.Signature().Recv())
				visit(m.Signature().Recv().Type())
				params(m.Signature().RecvTypeParams())
				visit(m.Signature())
			}
		case *types.Alias:
			object(x.Obj())
			for arg := range x.TypeArgs().Types() {
				visit(arg)
			}
			visit(x.Origin())
			if x.Obj().Pkg() == pkg {
				params(x.TypeParams())
				visit(x.Rhs())
			}
		case *types.TypeParam:
			object(x.Obj())
			visit(x.Constraint())
		case *types.Pointer:
			visit(x.Elem())
		case *types.Slice:
			visit(x.Elem())
		case *types.Array:
			visit(x.Elem())
		case *types.Chan:
			visit(x.Elem())
		case *types.Map:
			visit(x.Key())
			visit(x.Elem())
		case *types.Signature:
			params(x.TypeParams())
			tuple(x.Params())
			tuple(x.Results())
		case *types.Struct:
			for i := range x.NumFields() {
				object(x.Field(i))
				lines = append(lines, fmt.Sprintf("%s: tag %q, embedded %v", x.Field(i).Name(), x.Tag(i), x.Field(i).Embedded()))
				visit(x.Field(i).Type())
			}
		case *types.Interface:
			lines = append(lines, fmt.Sprintf("%s: %d methods, implicit %v, comparable %v", x, x.NumMethods(), x.IsImplicit(), x.IsComparable()))
			for m := range x.ExplicitMethods() {
				object(m)
				object(m.Signature().Recv())
				visit(m.Signature().Recv().Type())
				visit(m.Signature())
			}
			for e := range x.EmbeddedTypes() {
				visit(e)
			}
		case *types.Union:
			for term := range x.Terms() {
				visit(term.Type())
			}
		}
	}
	for _, name := range pkg.Scope().Names() {
		obj := pkg.Scope().Lookup(name)
		object(obj)
		visit(obj.Type())
	}
	slices.Sort(lines)
	return slices.Compact(lines)
}

type mapImporter map[string]*types.Package

func (m mapImporter) Import(path string) (*types.Package, error) {
	if pkg, ok := m[path]; ok {
		return pkg, nil
	}
	return nil, fmt.Errorf("unexpected import %q", path)
}

func TestCompactPackageRecursiveConstraints(t *testing.T) {
	cases := []struct {
		name              string
		src               string
		consumer          string
		skipGCExportCheck bool // x/tools gcexportdata.Read bug on mutually recursive generic aliases
	}{
		{
			name: "f-bounded interface",
			src: `package rec

type Comparable[T Comparable[T]] interface {
	Compare(T) int
}

type Int int

func (a Int) Compare(b Int) int { return int(a - b) }

func Min[T Comparable[T]](a, b T) T {
	if a.Compare(b) <= 0 {
		return a
	}
	return b
}
`,
			consumer: `package use

import "example.com/rec"

var _ = rec.Min[rec.Int](1, 2)
`,
		},
		{
			name: "f-bounded struct and method",
			src: `package rec

type Node[T Node[T]] struct {
	Val T
}

func (n *Node[E]) Get() E { return n.Val }
`,
			consumer: `package use

import "example.com/rec"

type useNode[T rec.Node[T]] struct{ n *rec.Node[T] }

func getNode[T rec.Node[T]](n *rec.Node[T]) T { return n.Get() }
`,
		},
		{
			name: "mutually recursive generic structs",
			src: `package rec

type A[T interface {
	AsA() *A[T]
	AsB() *B[T]
}] struct {
	V T
}
type B[U interface {
	AsA() *A[U]
	AsB() *B[U]
}] struct {
	V U
}
`,
			consumer: `package use

import "example.com/rec"

type abImpl struct{}

func (abImpl) AsA() *rec.A[abImpl] { return nil }
func (abImpl) AsB() *rec.B[abImpl] { return nil }

var _ rec.A[abImpl]
var _ rec.B[abImpl]
`,
		},
		{
			name: "mutually recursive generic interfaces",
			src: `package rec

type MutIfaceA[T interface {
	ToA() MutIfaceA[T]
	ToB() MutIfaceB[T]
}] interface {
	ToA() MutIfaceA[T]
	ToB() MutIfaceB[T]
}
type MutIfaceB[U MutIfaceA[U]] interface {
	ToA() MutIfaceA[U]
	ToB() MutIfaceB[U]
}
`,
			consumer: `package use

import "example.com/rec"

type mutImpl struct{}

func (m mutImpl) ToA() rec.MutIfaceA[mutImpl] { return m }
func (m mutImpl) ToB() rec.MutIfaceB[mutImpl] { return m }

var _ rec.MutIfaceA[mutImpl] = mutImpl{}
var _ rec.MutIfaceB[mutImpl] = mutImpl{}
`,
		},
		{
			name: "unexported recursive constraint",
			src: `package rec

type ExportedRec[T unexportedRec[T]] struct {
	V T
}
type unexportedRec[U interface{ Do(ExportedRec[U]) }] interface {
	Do(ExportedRec[U])
}
`,
			consumer: `package use

import "example.com/rec"

type expRecImpl struct{}

func (expRecImpl) Do(rec.ExportedRec[expRecImpl]) {}

var _ rec.ExportedRec[expRecImpl]
`,
		},
		{
			name: "generic alias with f-bounded constraint",
			src: `package rec

type Comparable[T Comparable[T]] interface {
	Compare(T) int
}
type Int int

func (a Int) Compare(b Int) int { return int(a - b) }

type AliasComp[T Comparable[T]] = struct{ X T }
`,
			consumer: `package use

import "example.com/rec"

var _ rec.AliasComp[rec.Int]
`,
		},
		{
			name:              "mutually recursive generic aliases",
			skipGCExportCheck: true,
			src: `package rec

type AliasA[T NamedB[T]] = struct{ X T }
type NamedB[U interface{ M(AliasA[U]) }] interface {
	M(AliasA[U])
}

type AInterface[U interface{ N(ZAlias[U]) }] interface {
	N(ZAlias[U])
}
type ZAlias[T AInterface[T]] = struct{ X T }

type ExportedViaAlias[T unexportedAlias[T]] struct {
	V T
}
type unexportedAlias[U interface{ Use(ExportedViaAlias[U]) }] = interface {
	Use(ExportedViaAlias[U])
}
`,
			consumer: `package use

import "example.com/rec"

type namedBImpl struct{}

func (namedBImpl) M(rec.AliasA[namedBImpl]) {}

var _ rec.AliasA[namedBImpl]
var _ rec.NamedB[namedBImpl] = namedBImpl{}

type aIfaceImpl struct{}

func (aIfaceImpl) N(rec.ZAlias[aIfaceImpl]) {}

var _ rec.ZAlias[aIfaceImpl]
var _ rec.AInterface[aIfaceImpl] = aIfaceImpl{}

type expAliasImpl struct{}

func (expAliasImpl) Use(rec.ExportedViaAlias[expAliasImpl]) {}

var _ rec.ExportedViaAlias[expAliasImpl]
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "rec.go", tc.src, 0)
			if err != nil {
				t.Fatal(err)
			}
			orig, err := (&types.Config{}).Check("example.com/rec", fset, []*ast.File{file}, nil)
			if err != nil {
				t.Fatal(err)
			}

			copied := compactPackage(orig)
			if !copied.Complete() {
				t.Fatal("the copy is not complete")
			}

			got := describePackage(t, fset, copied, orig)
			if len(got) == 0 {
				t.Fatal("the copy has no declarations")
			}
			if !tc.skipGCExportCheck {
				var buf bytes.Buffer
				if err := gcexportdata.Write(&buf, fset, orig); err != nil {
					t.Fatal(err)
				}
				read, err := gcexportdata.Read(&buf, fset, make(map[string]*types.Package), orig.Path())
				if err != nil {
					t.Fatalf("gcexportdata.Read: %v", err)
				}
				want := describePackage(t, fset, read, orig)
				if len(want) == 0 {
					t.Fatal("the package has no declarations")
				}
				for _, line := range got {
					if !slices.Contains(want, line) {
						t.Errorf("only in the copy: %s", line)
					}
				}
				for _, line := range want {
					if !slices.Contains(got, line) {
						t.Errorf("not in the copy: %s", line)
					}
				}
			}

			// Verify a downstream package type-checks identically against orig and copied.
			useFile, err := parser.ParseFile(fset, "use.go", tc.consumer, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, target := range []struct {
				label string
				pkg   *types.Package
			}{
				{"orig", orig},
				{"copied", copied},
			} {
				useConf := types.Config{Importer: mapImporter{"example.com/rec": target.pkg}}
				if _, err := useConf.Check("example.com/use", fset, []*ast.File{useFile}, nil); err != nil {
					t.Fatalf("consumer failed to type-check against %s package: %v", target.label, err)
				}
			}
		})
	}
}
