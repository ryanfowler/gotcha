package engine_test

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// TestSSAFuncNames compares SSAFuncIs and FuncTable with the method String of a function,
// which defines their results.
func TestSSAFuncNames(t *testing.T) {
	const src = `package p

type (
	T              struct{}
	Outer          struct{ *T }
	Generic[P any] struct{}
	Doer           interface{ Do() }
)

func (T) Value()          {}
func (*T) Do()            { func() { func() {}() }() }
func (*Generic[P]) Do()   {}
func Do()                 {}
func Map[P any](P)        {}

func use(d Doer) {
	Map(1)
	Map(T{})
	new(Generic[int]).Do()
	bound, thunk, wrapper, method := new(T).Do, (*T).Do, Doer.Do, d.Do
	bound()
	thunk(nil)
	wrapper(d)
	method()
	Doer(Outer{}).Do()
	text := error.Error // has no package
	text(nil)
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg, _, err := ssautil.BuildPackage(&types.Config{Importer: importer.Default()}, fset, types.NewPackage("example.com/a.b/p", "p"), []*ast.File{file}, ssa.InstantiateGenerics)
	if err != nil {
		t.Fatal(err)
	}
	funcs := ssautil.AllFunctions(pkg.Prog)
	names := map[string]int{"Do": 1, "": 2, "p.Do": 3, "(*example.com/a.b/p.T).Value": 4, "other.Do": 5}
	for fn := range funcs {
		// The names in a table have no type arguments.
		if !strings.Contains(fn.String(), "[") {
			names[fn.String()] = len(names) + 1
		}
	}
	for _, want := range []string{"example.com/a.b/p.Do", "(*example.com/a.b/p.T).Do", "(*example.com/a.b/p.T).Do$1$1", "(*example.com/a.b/p.T).Do$bound", "(*example.com/a.b/p.T).Do$thunk", "(example.com/a.b/p.Outer).Do", "(error).Error$thunk"} {
		if names[want] == 0 {
			t.Fatalf("the test does not have the name %s: %v", want, names)
		}
	}
	table := engine.NewFuncTable(names)
	set := engine.NewFuncSet(map[string]string{
		"example.com/a.b/p":                         "Do Map*",
		"(*example.com/a.b/p.T) (example.com/v*.T)": "Do*",
	})
	for fn := range funcs {
		if got, want := set.HasSSAFunc(fn), set.Has(fn.String()); got != want {
			t.Errorf("HasSSAFunc(%v) = %v, want %v", fn, got, want)
		}
		for name := range names {
			want := fn.String() == name
			if got := engine.SSAFuncIs(fn, name); got != want {
				t.Errorf("SSAFuncIs(%v, %q) = %v, want %v", fn, name, got, want)
			}
			if got := engine.SSAFuncIs(fn, "p.Do", name); got != want {
				t.Errorf("SSAFuncIs(%v, \"p.Do\", %q) = %v, want %v", fn, name, got, want)
			}
		}
		want, wantOK := names[fn.String()]
		if got, ok := table.Of(fn); got != want || ok != wantOK {
			t.Errorf("Of(%v) = %v, %v, want %v, %v", fn, got, ok, want, wantOK)
		}
	}
	if set.HasSSAFunc(nil) || !set.HasSSAFunc(pkg.Func("Do")) || set.HasSSAFunc(pkg.Func("use")) {
		t.Error("HasSSAFunc gives a wrong result")
	}
	if _, ok := table.Of(nil); ok || engine.SSAFuncIs(nil, "") {
		t.Error("a nil function has a name")
	}
}

func TestFuncSet(t *testing.T) {
	set := engine.NewFuncSet(map[string]string{
		"os io/ioutil": "Open ReadFile",
		"(*example.com/web/v*.Context) (example.com/web/v*.Context)": "JSON Bind*",
		"example.com/web/v*": "New",
		"example.com/log/v2": "Print",
		"(*os.File)":         "*",
		"bufio  io ":         " NewReader\tNew* ",
	})
	for name, want := range map[string]bool{
		"os.Open":                                true,
		"io/ioutil.ReadFile":                     true,
		"io.Open":                                false,
		"os.OpenFile":                            false,
		"io.NewReader":                           true,
		"bufio.NewWriter":                        true,
		" .NewReader":                            false,
		"example.com/log/v2/v3.Print":            false,
		"(example.com/web/v4.Context).JSON[int]": false,
		"(*os.File).Open":                        true,
		"(os.File).Open":                         false,
		"Open":                                   false,
		"":                                       false,
		"(*example.com/web.Context).JSON":        true,
		"(example.com/web/v12.Context).JSON":     true,
		"(*example.com/web/v3.Context).Bind":     true,
		"(*example.com/web/v3.Context).BindXML":  true,
		"(*example.com/web/v3.Context).New":      false,
		"(*example.com/web/v.Context).JSON":      false,
		"(*example.com/web/v3x.Context).JSON":    false,
		"(*example.com/web/x.Context).JSON":      false,
		"(*example.com/web/v3/x.Context).JSON":   false,
		"example.com/web.New":                    true,
		"example.com/web/v2.New":                 true,
		"example.com/webv2.New":                  false,
		"example.com/log/v2.Print":               true,
		"example.com/log.Print":                  false,
	} {
		if got := set.Has(name); got != want {
			t.Errorf("Has(%q) = %v, want %v", name, got, want)
		}
	}

	if none := (engine.FuncSet{}); none.Has("") || none.Has("os.Open") {
		t.Error("the zero set is not empty")
	}

	open := func(path string) *types.Func {
		return types.NewFunc(token.NoPos, types.NewPackage(path, "p"), "Open", types.NewSignatureType(nil, nil, nil, nil, nil, false))
	}
	if !set.HasFunc(open("os")) || set.HasFunc(open("io")) || set.HasFunc(nil) {
		t.Error("HasFunc does not give the same result as Has")
	}
}

func TestSplitName(t *testing.T) {
	for full, want := range map[string][2]string{
		"":                      {"", ""},
		"len":                   {"", "len"},
		"fmt.Errorf":            {"fmt", "Errorf"},
		"example.com/a.b.Do":    {"example.com/a.b", "Do"},
		"(*net/http.Client).Do": {"(*net/http.Client)", "Do"},
	} {
		if owner, name := engine.SplitName(full); owner != want[0] || name != want[1] {
			t.Errorf("SplitName(%q) = %q, %q, want %q", full, owner, name, want)
		}
	}
}

func TestWithoutVersion(t *testing.T) {
	for path, want := range map[string]string{
		"":                    "",
		"fmt":                 "fmt",
		"example.com/web":     "example.com/web",
		"example.com/web/v12": "example.com/web",
		"example.com/web/v":   "example.com/web/v",
		"example.com/web/v2x": "example.com/web/v2x",
		"example.com/v2/web":  "example.com/v2/web",
	} {
		if got := engine.WithoutVersion(path); got != want {
			t.Errorf("WithoutVersion(%q) = %q, want %q", path, got, want)
		}
	}
}
