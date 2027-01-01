package report

import (
	"go/ast"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// MetaAnalyzer precomputes the lightweight, AST-free package metadata that
// report.Emit needs (enclosing function names and exposure graph). Root
// analyzers that only emit diagnostics from SSA can require MetaAnalyzer
// instead of engine.Syntax, allowing the driver to release ASTs and
// types.Info early.
var MetaAnalyzer = &analysis.Analyzer{
	Name:       "gotchameta",
	Doc:        "precomputes enclosing function names and exposure metadata for diagnostic reporting",
	Requires:   []*analysis.Analyzer{engine.Syntax},
	ResultType: reflect.TypeFor[*PackageMeta](),
	Run: func(pass *analysis.Pass) (any, error) {
		return buildPackageMeta(pass), nil
	},
}

// PackageMeta holds compact, AST-free metadata for a single package.
type PackageMeta struct {
	TestFiles []string // the names of the files with code for tests

	files []fileMeta
	decls []declMeta
	nodes []codeNode
}

type fileMeta struct {
	start, end token.Pos
	testCode   bool
}

type declMeta struct {
	start, end token.Pos
	fullName   string
}

type codeNode struct {
	start, end token.Pos
	isLit      bool
	entry      string
	users      []int
}

func packageMeta(pass *analysis.Pass) *PackageMeta {
	if pass == nil {
		return nil
	}
	if m, ok := pass.ResultOf[MetaAnalyzer].(*PackageMeta); ok && m != nil {
		return m
	}
	if len(pass.Files) == 0 || pass.TypesInfo == nil {
		return nil
	}
	return buildPackageMeta(pass)
}

func buildPackageMeta(pass *analysis.Pass) *PackageMeta {
	if len(pass.Files) == 0 || pass.TypesInfo == nil {
		return &PackageMeta{}
	}
	m := &PackageMeta{
		files: make([]fileMeta, 0, len(pass.Files)),
	}

	decls := make(map[types.Object]int)
	nodeIndex := make(map[ast.Node]int)
	var astNodes []ast.Node

	addNode := func(n ast.Node, isLit bool) int {
		if idx, ok := nodeIndex[n]; ok {
			return idx
		}
		idx := len(m.nodes)
		nodeIndex[n] = idx
		m.nodes = append(m.nodes, codeNode{start: n.Pos(), end: n.End(), isLit: isLit})
		astNodes = append(astNodes, n)
		return idx
	}

	for _, file := range pass.Files {
		name := pass.Fset.Position(file.FileStart).Filename
		isTest := strings.HasSuffix(name, "_test.go") || pass.Pkg.Name() != "main" && helpsTests(file, pass.TypesInfo)
		if isTest {
			m.TestFiles = append(m.TestFiles, name)
		}
		m.files = append(m.files, fileMeta{
			start:    file.FileStart,
			end:      file.FileEnd,
			testCode: isTest,
		})
		for _, d := range file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				obj := pass.TypesInfo.Defs[fd.Name]
				if fn, ok := obj.(*types.Func); ok {
					m.decls = append(m.decls, declMeta{
						start:    fd.Pos(),
						end:      fd.End(),
						fullName: fn.FullName(),
					})
				}
				if obj != nil {
					decls[obj] = addNode(fd, false)
				}
			}
		}
	}

	async := make([]bool, len(m.nodes))
	markAsync := func(idx int) {
		for len(async) <= idx {
			async = append(async, false)
		}
		async[idx] = true
	}

	target := func(e ast.Expr) (int, bool) {
		switch x := ast.Unparen(e).(type) {
		case *ast.FuncLit:
			return addNode(x, true), true
		case *ast.Ident:
			idx, ok := decls[pass.TypesInfo.Uses[x]]
			return idx, ok
		case *ast.SelectorExpr:
			idx, ok := decls[pass.TypesInfo.Uses[x.Sel]]
			return idx, ok
		}
		return 0, false
	}

	for _, file := range pass.Files {
		var stack []int
		var parents []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				last := parents[len(parents)-1]
				parents = parents[:len(parents)-1]
				if len(stack) > 0 {
					if idx, ok := nodeIndex[last]; ok && stack[len(stack)-1] == idx {
						stack = stack[:len(stack)-1]
					}
				}
				return true
			}
			parents = append(parents, n)
			outer := -1
			if len(stack) > 0 {
				outer = stack[len(stack)-1]
			}
			switch x := n.(type) {
			case *ast.FuncDecl:
				idx := addNode(x, false)
				if outer >= 0 {
					m.nodes[idx].users = append(m.nodes[idx].users, outer)
				}
				stack = append(stack, idx)
			case *ast.FuncLit:
				idx := addNode(x, true)
				if outer >= 0 {
					m.nodes[idx].users = append(m.nodes[idx].users, outer)
				}
				stack = append(stack, idx)
			case *ast.GoStmt:
				if idx, ok := target(x.Call.Fun); ok {
					markAsync(idx)
				}
			case *ast.Ident:
				if outer >= 0 {
					if obj := pass.TypesInfo.Uses[x]; obj != nil {
						if idx, ok := decls[obj]; ok {
							m.nodes[idx].users = append(m.nodes[idx].users, outer)
						}
					}
				}
			}
			return true
		})
	}

	for idx, n := range astNodes {
		isAsync := idx < len(async) && async[idx]
		m.nodes[idx].entry = nodeEntry(pass, n, isAsync)
	}
	return m
}

func (m *PackageMeta) declaredAt(pos token.Pos) string {
	if m == nil {
		return ""
	}
	for _, d := range m.decls {
		if d.start <= pos && pos < d.end {
			return d.fullName
		}
	}
	return ""
}

// helpsTests reports whether file uses a type for tests. Other code can also use package testing: it calls testing.Testing, or it measures a
// function with testing.Benchmark, which needs the type testing.B.
func helpsTests(file *ast.File, info *types.Info) bool {
	if !slices.ContainsFunc(file.Imports, func(i *ast.ImportSpec) bool { return i.Path.Value == `"testing"` }) {
		return false
	}
	used := make(map[string]bool)
	for n := range ast.Preorder(file) {
		if id, ok := n.(*ast.Ident); ok && info.Uses[id] != nil && info.Uses[id].Pkg() != nil && info.Uses[id].Pkg().Path() == "testing" {
			used[id.Name] = true
		}
	}
	return used["T"] || used["TB"] || used["F"] || used["M"] || !used["Benchmark"] && (used["B"] || used["PB"])
}

func (m *PackageMeta) isTestCode(pos token.Pos) bool {
	if m == nil {
		return false
	}
	for _, f := range m.files {
		if f.start <= pos && pos <= f.end {
			return f.testCode
		}
	}
	return false
}

func (m *PackageMeta) enclosing(pos token.Pos) int {
	best := -1
	for i := range m.nodes {
		n := &m.nodes[i]
		if n.start <= pos && pos < n.end && (best < 0 || m.nodes[best].start <= n.start) {
			best = i
		}
	}
	return best
}

func (m *PackageMeta) exposure(positions []token.Pos) string {
	if m == nil || len(m.files) == 0 || len(positions) == 0 {
		return ""
	}
	if m.isTestCode(positions[0]) {
		return ExposureTest
	}
	var work []int
	seen := make(map[int]bool)
	// own holds the function literals that contain the evidence. A go
	// statement in the defective code does not tell where that code runs.
	own := make(map[int]bool)
	visit := func(idx int) {
		if idx >= 0 && !seen[idx] {
			seen[idx] = true
			work = append(work, idx)
		}
	}
	for _, pos := range positions {
		idx := m.enclosing(pos)
		if idx >= 0 && m.nodes[idx].isLit {
			own[idx] = true
		}
		visit(idx)
	}
	found := make(map[string]bool)
	for len(work) > 0 {
		idx := work[0]
		work = work[1:]
		if e := m.nodes[idx].entry; e != "" && !(e == ExposureBackground && own[idx]) {
			found[e] = true
		}
		for _, user := range m.nodes[idx].users {
			visit(user)
		}
	}
	// This order selects one entry if several lead to the code. It is not the order of the output: see Exposures.
	for _, e := range []string{ExposureRequest, ExposureBackground, ExposureCommand, ExposureStartup} {
		if found[e] {
			return e
		}
	}
	return ExposureLibrary
}

func nodeEntry(pass *analysis.Pass, n ast.Node, isAsync bool) string {
	var typ *ast.FuncType
	switch x := n.(type) {
	case *ast.FuncLit:
		typ = x.Type
	case *ast.FuncDecl:
		typ = x.Type
		if x.Recv == nil && x.Name.Name == "main" && pass.Pkg.Name() == "main" {
			return ExposureCommand
		}
		if x.Recv == nil && x.Name.Name == "init" {
			return ExposureStartup
		}
	}
	if decl, ok := n.(*ast.FuncDecl); isHandlerType(pass, typ) || ok && isRPCDecl(pass, decl) {
		return ExposureRequest
	}
	if isAsync {
		return ExposureBackground
	}
	return ""
}

func isHandlerType(pass *analysis.Pass, typ *ast.FuncType) bool {
	var params []types.Type
	for _, field := range typ.Params.List {
		for range max(len(field.Names), 1) {
			params = append(params, pass.TypesInfo.TypeOf(field.Type))
		}
	}
	if len(params) == 2 && engine.TypeIs(params[0], "net/http.ResponseWriter") && engine.TypeIs(params[1], "*net/http.Request") {
		return true
	}
	return slices.ContainsFunc(params, func(t types.Type) bool {
		return slices.ContainsFunc(requestTypes, func(name string) bool { return engine.TypeIs(t, name) })
	})
}

func isRPCDecl(pass *analysis.Pass, decl *ast.FuncDecl) bool {
	method, ok := pass.TypesInfo.Defs[decl.Name].(*types.Func)
	if !ok || !method.Exported() || method.Signature().Recv() == nil {
		return false
	}
	t := method.Signature().Recv().Type()
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for f := range st.Fields() {
		if f.Embedded() && strings.HasPrefix(f.Name(), "Unimplemented") && strings.HasSuffix(f.Name(), "Server") {
			if m, _, _ := types.LookupFieldOrMethod(f.Type(), true, method.Pkg(), method.Name()); m != nil {
				return true
			}
		}
	}
	return false
}
