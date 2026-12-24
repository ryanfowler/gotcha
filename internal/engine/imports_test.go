package engine

import (
	"bytes"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

// TestCreateImports compares the SSA of a package with the SSA that complete imports give.
// Each concrete method of a direct import must be a member of its package, because SSA gives no
// package to a method that it makes later.
func TestCreateImports(t *testing.T) {
	const src = `package p

import (
	"bytes"
	"container/list"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"slices"
	"strings"
	. "sync"
	"sync/atomic"
	"text/template"
	_ "time"
)

type builder = strings.Builder

type inner struct{ *bytes.Buffer }

type outer struct {
	inner
	http.Server
	count atomic.Pointer[strings.Builder]
}

var sink any = os.Stdout

var parsed = template.Must(template.New("").Parse(""))

func use(w io.Writer, o *outer, requests map[string][]*http.Request) (err error) {
	const limit = math.MaxInt8
	fmt.Fprintln(w, limit, math.Pi, http.StatusOK)
	fmt.Fprintln(os.Stderr, o, *o)
	sink = list.New().Front()                // the code does not name the type Element
	sink = http.DefaultClient                // a variable
	sink = o.WriteString                     // a promoted method as a value
	sink = (*strings.Builder).Len            // a method expression
	sink = o.count.Load()                    // a type argument
	sink = struct{ *strings.Reader }{}       // a method of an embedded field
	defer o.Close()
	for _, list := range requests {
		for _, r := range list {
			sink = r.URL                     // a field of an import that is not direct
			sink = r.Header
			sink = r.Cookies()[0]
		}
	}
	if f, ok := w.(*os.File); ok {
		_, err = f.Write(nil)
	}
	switch x := sink.(type) {
	case *os.PathError:
		sink = x
	case *builder, *WaitGroup:
		sink = x
	}
	sink = new(builder)
	sink = OnceValue(os.Getpid) // a generic function from a dot import
	sink = slices.Clone(o.TLSConfig.Certificates)
	return parsed.Execute(w, nil)
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	pass := &analysis.Pass{Fset: fset, Files: []*ast.File{file}, TypesInfo: &types.Info{
		Types:        make(map[ast.Expr]types.TypeAndValue),
		Defs:         make(map[*ast.Ident]types.Object),
		Uses:         make(map[*ast.Ident]types.Object),
		Implicits:    make(map[ast.Node]types.Object),
		Instances:    make(map[*ast.Ident]types.Instance),
		Scopes:       make(map[ast.Node]*types.Scope),
		Selections:   make(map[*ast.SelectorExpr]*types.Selection),
		FileVersions: make(map[*ast.File]string),
	}}
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	if pass.Pkg, err = conf.Check("p", fset, pass.Files, pass.TypesInfo); err != nil {
		t.Fatal(err)
	}
	build := func(createImports func(*ssa.Program)) (string, *ssa.Package) {
		prog := ssa.NewProgram(fset, 0)
		createImports(prog)
		pkg := prog.CreatePackage(pass.Pkg, pass.Files, pass.TypesInfo, false)
		pkg.Build()
		var text bytes.Buffer
		pkg.Func("init").WriteTo(&text)
		pkg.Func("use").WriteTo(&text)
		return text.String(), pkg
	}
	want, _ := build(func(prog *ssa.Program) {
		for _, p := range pass.Pkg.Imports() {
			prog.CreatePackage(p, nil, nil, true)
		}
	})
	got, pkg := build(func(prog *ssa.Program) { createImports(prog, pass) })
	if got != want {
		t.Errorf("the SSA is\n%s\nwant\n%s", got, want)
	}

	direct := make(map[*types.Package]bool)
	for _, p := range pass.Pkg.Imports() {
		direct[p] = true
	}
	methods := 0
	for _, b := range slices.Concat(pkg.Func("init").Blocks, pkg.Func("use").Blocks) {
		for _, instr := range b.Instrs {
			value, ok := instr.(*ssa.MakeInterface)
			if !ok {
				continue
			}
			mset := pkg.Prog.MethodSets.MethodSet(value.X.Type())
			for i := range mset.Len() {
				m := mset.At(i).Obj().(*types.Func).Origin()
				if !direct[m.Pkg()] || types.IsInterface(m.Signature().Recv().Type()) {
					continue
				}
				methods++
				if pkg.Prog.FuncValue(m) == nil {
					t.Errorf("the method %s of %s is not a member of its package", m.FullName(), value.X.Type())
				}
			}
		}
	}
	if methods < 50 {
		t.Errorf("the test examined only %d methods", methods)
	}
	if n := len(pkg.Prog.ImportedPackage("net/http").Members); n > 10 {
		t.Errorf("net/http has %d members, although the code uses few of them", n)
	}
}
