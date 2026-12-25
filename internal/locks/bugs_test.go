package locks

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Bug 8: isMainFunc must return false for a method named main on a struct in
// package main, and true for package-level func main().
func TestIsMainFuncMethodVsFunc(t *testing.T) {
	const src = `package main

type server struct{}

func (s *server) main() {}

func main() {
	(&server{}).main()
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Implicits:  make(map[ast.Node]types.Object),
		Instances:  make(map[*ast.Ident]types.Instance),
		Scopes:     make(map[ast.Node]*types.Scope),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{Importer: importer.Default()}
	pkg, err := conf.Check("example.com/cmd", fset, []*ast.File{file}, info)
	if err != nil {
		t.Fatal(err)
	}
	prog := ssa.NewProgram(fset, ssa.BuilderMode(0))
	ssapkg := prog.CreatePackage(pkg, []*ast.File{file}, info, false)
	ssapkg.Build()

	var mainFn, methodMain *ssa.Function
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		fn := ssapkg.Prog.FuncValue(info.Defs[fd.Name].(*types.Func))
		if fd.Recv == nil && fd.Name.Name == "main" {
			mainFn = fn
		} else if fd.Recv != nil && fd.Name.Name == "main" {
			methodMain = fn
		}
	}
	if mainFn == nil || methodMain == nil {
		t.Fatalf("missing functions: mainFn=%v methodMain=%v", mainFn, methodMain)
	}
	if !isMainFunc(mainFn) {
		t.Errorf("isMainFunc(main.main) = false, want true")
	}
	if isMainFunc(methodMain) {
		t.Errorf("isMainFunc((*server).main) = true, want false")
	}
}

// Bug 9: protection.class must return ("", false) instead of panicking when
// k.IsGlobal() references a symbol not found in p.pass.Pkg.Scope().
func TestProtectionClassMissingGlobalSymbol(t *testing.T) {
	pkg := types.NewPackage("example.com/p", "p")
	p := &protection{
		runner: &runner{pass: &analysis.Pass{Pkg: pkg}},
	}
	k := engine.LockKey{
		Origin:    engine.LockOriginGlobal,
		PkgPath:   pkg.Path(),
		Symbol:    "missingGlobal",
		FieldPath: "mu",
	}
	cls, ok := p.class(nil, k)
	if ok || cls != "" {
		t.Errorf("p.class(missingGlobal.mu) = (%q, %v), want (\"\", false)", cls, ok)
	}
}
