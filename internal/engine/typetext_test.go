package engine_test

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// TestTypeText checks that two types have one text only if they are identical.
func TestTypeText(t *testing.T) {
	t.Parallel()
	const code = `package p

import "io"

type (
	Mode  int
	Other int
	Alias = Mode
	List[T any] struct{ next *List[T] }
	Same[T any] = List[T]
)

func f() {
	type local struct{ a int }
	_ = []any{
		Mode(0), Alias(0), Other(0), new(Mode), new(Alias),
		[]Mode{}, []Alias{}, []Other{}, [2]Mode{}, [2]Alias{}, [3]Mode{},
		map[Mode]Alias{}, map[Alias]Mode{}, map[Mode]Other{},
		make(chan Mode), make(chan Alias), make(<-chan Mode), make(chan<- Mode), make(chan (<-chan int)), make(chan<- chan int), make(<-chan chan int),
		[]any{}, []interface{}{}, []error{}, []byte{}, []uint8{}, []rune{}, []int32{},
		func(a Mode) {}, func(b Alias) {}, func(Mode) {}, func(a, b int) {}, func(int, int) {}, func(int, ...int) {}, func(int, []int) {},
		func() (n int, err error) { return }, func() (int, error) { return 0, nil }, func() error { return nil }, func(int) {},
		struct{ a int }{}, struct{ b int }{}, struct{ a Mode }{}, struct{ a Alias }{}, struct { a int ` + "`json:\"a\"`" + ` }{}, struct{ Mode }{}, struct{ Mode Mode }{},
		[]interface{ Do(a int) }{}, []interface{ Do(b int) }{}, []interface{ Do(b Mode) }{}, []interface{ io.Reader; io.Closer }{}, []io.ReadCloser{}, []interface{ io.Closer; io.Reader }{},
		List[Mode]{}, List[Alias]{}, List[Other]{}, Same[Mode]{}, []List[[]Alias]{}, []List[[]Mode]{},
		local{}, []local{},
	}
	{
		type local struct{ b int }
		_ = []any{local{}, new(local), []local{}}
	}
	_ = func() { type local struct{}; _ = []any{local{}} }
}

func g() { type local struct{ a int }; _ = []any{local{}, []local{}} }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", code, 0)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{Types: make(map[ast.Expr]types.TypeAndValue)}
	config := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	if _, err := config.Check("p", fset, []*ast.File{file}, info); err != nil {
		t.Fatal(err)
	}
	var all []types.Type
	ast.Inspect(file, func(n ast.Node) bool {
		if list, ok := n.(*ast.CompositeLit); ok && types.Identical(info.Types[list].Type, types.NewSlice(types.Universe.Lookup("any").Type())) {
			for _, element := range list.Elts {
				all = append(all, info.Types[element].Type)
			}
		}
		return true
	})
	if len(all) < 60 {
		t.Fatalf("got %d types", len(all))
	}
	for i, a := range all {
		for _, b := range all[:i] {
			if same := engine.TypeText(a) == engine.TypeText(b); same != types.Identical(a, b) {
				t.Errorf("%s and %s have the texts %q and %q, want identical: %v", a, b, engine.TypeText(a), engine.TypeText(b), !same)
			}
		}
	}
	if got := engine.TypeText(types.NewPointer(all[0])); got != "*p.Mode" {
		t.Errorf("got %q, want *p.Mode", got)
	}
}
