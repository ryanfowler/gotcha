package races

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/token"
	"go/types"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// syntaxAnalyzer precomputes the small, AST-free metadata that the races
// analyzer needs from syntax trees (file names for --explain-race, return
// statement ranges, only-go named functions, and atomic suggested-fix
// candidates). Requiring syntaxAnalyzer instead of engine.Syntax lets the
// driver release ASTs and types.Info before the races analyzer runs.
var syntaxAnalyzer = &analysis.Analyzer{
	Name:       "gotcharacessyntax",
	Doc:        "precomputes AST-free metadata for the races analyzer",
	Requires:   []*analysis.Analyzer{engine.Syntax},
	ResultType: reflect.TypeFor[*syntaxMeta](),
	Run: func(pass *analysis.Pass) (any, error) {
		return buildSyntaxMeta(pass), nil
	},
}

type posRange struct {
	start, end token.Pos
}

type atomicFixCandidate struct {
	start, end token.Pos
	obj        types.Object
	write      bool
	fixes      []analysis.SuggestedFix
}

// syntaxMeta holds compact, AST-free data extracted from pass.Files and
// pass.TypesInfo. It retains no *ast.File, ast.Node, or *types.Info references.
type syntaxMeta struct {
	fileNames      []string
	returns        []posRange
	onlyGoFuncs    map[*types.Func]bool
	makeSliceNames map[token.Pos]string
	atomicFixes    map[types.Object][]atomicFixCandidate
}

func buildSyntaxMeta(pass *analysis.Pass) *syntaxMeta {
	m := &syntaxMeta{
		fileNames: make([]string, 0, len(pass.Files)),
	}
	if len(pass.Files) == 0 || pass.TypesInfo == nil {
		return m
	}

	goCalleeIdents := make(map[*ast.Ident]bool)
	directiveNames := make(map[string]bool)

	for _, file := range pass.Files {
		m.fileNames = append(m.fileNames, pass.Fset.Position(file.Pos()).Filename)
		for _, cg := range file.Comments {
			for _, cm := range cg.List {
				text := cm.Text
				if strings.HasPrefix(text, "//go:linkname ") || strings.HasPrefix(text, "//export ") {
					fields := strings.Fields(text)
					if len(fields) >= 2 {
						directiveNames[fields[1]] = true
					}
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ReturnStmt:
				m.returns = append(m.returns, posRange{start: x.Pos(), end: x.End()})
			case *ast.GoStmt:
				switch fun := ast.Unparen(x.Call.Fun).(type) {
				case *ast.Ident:
					goCalleeIdents[fun] = true
				case *ast.SelectorExpr:
					goCalleeIdents[fun.Sel] = true
				}
			case *ast.AssignStmt:
				if len(x.Lhs) == len(x.Rhs) {
					for i, rhs := range x.Rhs {
						if call, ok := rhs.(*ast.CallExpr); ok && isMakeCall(call) {
							if id, ok := x.Lhs[i].(*ast.Ident); ok {
								if m.makeSliceNames == nil {
									m.makeSliceNames = make(map[token.Pos]string)
								}
								m.makeSliceNames[call.Lparen] = id.Name
							}
						}
					}
				}
			case *ast.ValueSpec:
				if len(x.Names) == len(x.Values) {
					for i, rhs := range x.Values {
						if call, ok := rhs.(*ast.CallExpr); ok && isMakeCall(call) {
							if m.makeSliceNames == nil {
								m.makeSliceNames = make(map[token.Pos]string)
							}
							m.makeSliceNames[call.Lparen] = x.Names[i].Name
						}
					}
				}
			}
			return true
		})
		if !ast.IsGenerated(file) {
			if pkgName := atomicImportName(file); pkgName != "" {
				if m.atomicFixes == nil {
					m.atomicFixes = make(map[types.Object][]atomicFixCandidate)
				}
				collectAtomicFixes(pass, file, pkgName, m.atomicFixes)
			}
		}
	}

	ifaceMethods := make(map[string]bool)
	recordIface := func(t types.Type) {
		if t == nil {
			return
		}
		if iface, ok := t.Underlying().(*types.Interface); ok {
			for i := range iface.NumMethods() {
				ifaceMethods[iface.Method(i).Name()] = true
			}
		}
	}
	for _, tv := range pass.TypesInfo.Types {
		recordIface(tv.Type)
	}
	for _, obj := range pass.TypesInfo.Defs {
		if tn, ok := obj.(*types.TypeName); ok {
			recordIface(tn.Type())
		}
	}

	goUsed := make(map[*types.Func]bool)
	nonGoUsed := make(map[*types.Func]bool)
	for id, obj := range pass.TypesInfo.Uses {
		fnObj, ok := obj.(*types.Func)
		if !ok || fnObj.Pkg() != pass.Pkg {
			continue
		}
		orig := fnObj.Origin()
		if orig.Exported() {
			continue
		}
		if goCalleeIdents[id] {
			goUsed[orig] = true
		} else {
			nonGoUsed[orig] = true
		}
	}
	if len(goUsed) > 0 {
		m.onlyGoFuncs = make(map[*types.Func]bool, len(goUsed))
		for orig := range goUsed {
			if nonGoUsed[orig] || directiveNames[orig.Name()] {
				continue
			}
			if orig.Signature().Recv() != nil && ifaceMethods[orig.Name()] {
				continue
			}
			m.onlyGoFuncs[orig] = true
		}
	}
	return m
}

func isMakeCall(call *ast.CallExpr) bool {
	id, ok := call.Fun.(*ast.Ident)
	return ok && id.Name == "make"
}

func (m *syntaxMeta) makeSliceName(pos token.Pos) string {
	if m == nil {
		return ""
	}
	return m.makeSliceNames[pos]
}

func (m *syntaxMeta) sameReturn(a, b token.Pos) bool {
	if m == nil {
		return false
	}
	for _, r := range m.returns {
		if r.start <= a && a < r.end && r.start <= b && b < r.end {
			return true
		}
	}
	return false
}

func (m *syntaxMeta) mixedAtomicFix(pos token.Pos, obj types.Object, typ types.Type, write bool) []analysis.SuggestedFix {
	if m == nil || len(m.atomicFixes) == 0 {
		return nil
	}
	if _, ok := types.Unalias(typ).(*types.Basic); !ok || wordAtomicType(typ) == "" {
		return nil
	}
	for _, cand := range m.atomicFixes[obj] {
		if cand.write == write && cand.start <= pos && pos <= cand.end {
			return cand.fixes
		}
	}
	return nil
}

// collectAtomicFixes precomputes conservative sync/atomic SuggestedFixes for
// plain reads and writes of word-sized struct fields and package variables in
// a file that imports sync/atomic, using a single DFS pass with an ancestor
// stack (avoiding repeated astutil.PathEnclosingInterval walks).
func collectAtomicFixes(pass *analysis.Pass, file *ast.File, pkgName string, out map[types.Object][]atomicFixCandidate) {
	wordObj := func(expr ast.Expr) (types.Object, string, bool) {
		var obj types.Object
		switch e := expr.(type) {
		case *ast.SelectorExpr:
			obj = pass.TypesInfo.Uses[e.Sel]
		case *ast.Ident:
			obj = pass.TypesInfo.Uses[e]
		default:
			return nil, "", false
		}
		v, ok := obj.(*types.Var)
		if !ok || (!v.IsField() && (v.Pkg() == nil || v.Parent() != v.Pkg().Scope())) {
			return nil, "", false
		}
		basic, ok := types.Unalias(v.Type()).(*types.Basic)
		suffix := wordAtomicType(v.Type())
		if !ok || suffix == "" {
			return nil, "", false
		}
		return v, suffix, basic.Info()&types.IsUnsigned == 0
	}

	isAddressable := func(expr ast.Expr) bool {
		tv, ok := pass.TypesInfo.Types[expr]
		return ok && tv.Addressable()
	}

	formatExpr := func(expr ast.Expr) (string, bool) {
		var buf bytes.Buffer
		if err := format.Node(&buf, pass.Fset, expr); err != nil {
			return "", false
		}
		return buf.String(), true
	}

	// stack holds ancestors from root (index 0) down to the current node (last).
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		curIdx := len(stack) - 1
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x.Tok != token.ASSIGN || len(x.Lhs) != 1 || len(x.Rhs) != 1 {
				return true
			}
			obj, suffix, _ := wordObj(x.Lhs[0])
			if obj == nil || !isAddressable(x.Lhs[0]) || hasCommentInRange(file, x.Pos(), x.End()) || exprUsesObj(pass.TypesInfo, x.Rhs[0], obj) {
				return true
			}
			if !isStmtListAncestor(stack, curIdx) || !atomicNameResolvesStack(pass.TypesInfo, stack, x.Pos(), pkgName) {
				return true
			}
			lhsSrc, ok1 := formatExpr(x.Lhs[0])
			rhsSrc, ok2 := formatExpr(x.Rhs[0])
			if !ok1 || !ok2 {
				return true
			}
			call := fmt.Sprintf("%s.Store%s(&%s, %s)", pkgName, suffix, lhsSrc, rhsSrc)
			out[obj] = append(out[obj], atomicFixCandidate{
				start: x.Pos(),
				end:   x.End(),
				obj:   obj,
				write: true,
				fixes: []analysis.SuggestedFix{{
					Message: fmt.Sprintf("Replace plain write with %s.Store%s", pkgName, suffix),
					TextEdits: []analysis.TextEdit{{
						Pos:     x.Pos(),
						End:     x.End(),
						NewText: []byte(call),
					}},
				}},
			})
		case *ast.IncDecStmt:
			obj, suffix, signed := wordObj(x.X)
			if obj == nil || !isAddressable(x.X) || hasCommentInRange(file, x.Pos(), x.End()) {
				return true
			}
			delta := ""
			switch x.Tok {
			case token.INC:
				delta = "1"
			case token.DEC:
				if !signed {
					return true
				}
				delta = "-1"
			default:
				return true
			}
			if !isStmtListAncestor(stack, curIdx) || !atomicNameResolvesStack(pass.TypesInfo, stack, x.Pos(), pkgName) {
				return true
			}
			xSrc, ok := formatExpr(x.X)
			if !ok {
				return true
			}
			call := fmt.Sprintf("%s.Add%s(&%s, %s)", pkgName, suffix, xSrc, delta)
			out[obj] = append(out[obj], atomicFixCandidate{
				start: x.Pos(),
				end:   x.End(),
				obj:   obj,
				write: true,
				fixes: []analysis.SuggestedFix{{
					Message: fmt.Sprintf("Replace %s with %s.Add%s", x.Tok, pkgName, suffix),
					TextEdits: []analysis.TextEdit{{
						Pos:     x.Pos(),
						End:     x.End(),
						NewText: []byte(call),
					}},
				}},
			})
		case *ast.SelectorExpr, *ast.Ident:
			expr := x.(ast.Expr)
			obj, suffix, _ := wordObj(expr)
			if obj == nil || !isAddressable(expr) || hasCommentInRange(file, expr.Pos(), expr.End()) {
				return true
			}
			// Skip bare field Ident inside a SelectorExpr (handled by the SelectorExpr itself).
			if id, isIdent := expr.(*ast.Ident); isIdent && curIdx > 0 {
				if sel, ok := stack[curIdx-1].(*ast.SelectorExpr); ok && sel.Sel == id {
					return true
				}
			}
			if !atomicNameResolvesStack(pass.TypesInfo, stack, expr.Pos(), pkgName) {
				return true
			}
			if !isPlainReadContextStack(pass.TypesInfo, stack, curIdx, expr, obj) {
				return true
			}
			exprSrc, ok := formatExpr(expr)
			if !ok {
				return true
			}
			call := fmt.Sprintf("%s.Load%s(&%s)", pkgName, suffix, exprSrc)
			out[obj] = append(out[obj], atomicFixCandidate{
				start: expr.Pos(),
				end:   expr.End(),
				obj:   obj,
				write: false,
				fixes: []analysis.SuggestedFix{{
					Message: fmt.Sprintf("Replace plain read with %s.Load%s", pkgName, suffix),
					TextEdits: []analysis.TextEdit{{
						Pos:     expr.Pos(),
						End:     expr.End(),
						NewText: []byte(call),
					}},
				}},
			})
		}
		return true
	})
}

func isPlainReadContextStack(info *types.Info, stack []ast.Node, curIdx int, target ast.Expr, obj types.Object) bool {
	if curIdx > 0 {
		switch parent := stack[curIdx-1].(type) {
		case *ast.AssignStmt:
			for _, lhs := range parent.Lhs {
				if lhs == target {
					return false
				}
			}
		case *ast.IncDecStmt:
			if parent.X == target {
				return false
			}
		case *ast.UnaryExpr:
			if parent.Op == token.AND && parent.X == target {
				return false
			}
		case *ast.RangeStmt:
			if parent.Key == target || parent.Value == target {
				return false
			}
		}
	}
	for i := curIdx - 1; i >= 0; i-- {
		if assign, ok := stack[i].(*ast.AssignStmt); ok {
			for _, lhs := range assign.Lhs {
				if matchesObj(info, lhs, obj) {
					return false
				}
			}
		}
	}
	return true
}

func atomicImportName(file *ast.File) string {
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || p != "sync/atomic" {
			continue
		}
		if imp.Name == nil {
			return "atomic"
		}
		if imp.Name.Name == "_" || imp.Name.Name == "." {
			return ""
		}
		return imp.Name.Name
	}
	return ""
}

func atomicNameResolvesStack(info *types.Info, stack []ast.Node, pos token.Pos, pkgName string) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		n := stack[i]
		var sc *types.Scope
		switch fn := n.(type) {
		case *ast.FuncDecl:
			sc = info.Scopes[fn.Type]
		case *ast.FuncLit:
			sc = info.Scopes[fn.Type]
		default:
			sc = info.Scopes[n]
		}
		if sc != nil {
			_, obj := sc.LookupParent(pkgName, pos)
			pn, ok := obj.(*types.PkgName)
			return ok && pn.Imported() != nil && pn.Imported().Path() == "sync/atomic"
		}
	}
	return false
}

func matchesObj(info *types.Info, expr ast.Expr, obj types.Object) bool {
	switch e := expr.(type) {
	case *ast.SelectorExpr:
		return info.Uses[e.Sel] == obj
	case *ast.Ident:
		return info.Uses[e] == obj
	}
	return false
}

func hasCommentInRange(file *ast.File, start, end token.Pos) bool {
	for _, cg := range file.Comments {
		if cg.Pos() < end && cg.End() > start {
			return true
		}
	}
	return false
}

func exprUsesObj(info *types.Info, expr ast.Expr, obj types.Object) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && info.Uses[id] == obj {
			found = true
			return false
		}
		return true
	})
	return found
}

func isStmtListAncestor(stack []ast.Node, curIdx int) bool {
	if curIdx <= 0 {
		return false
	}
	switch stack[curIdx-1].(type) {
	case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause:
		return true
	}
	return false
}
