package races

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/token"
	"go/types"
	"strconv"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ast/astutil"
)

// mixedAtomicFix builds a conservative SuggestedFix for a plain read or
// write of a word-sized struct field or package variable that is also
// accessed with sync/atomic. It returns nil unless sync/atomic is
// already imported (and unshadowed at pos), the variable has an exact
// basic type supported by sync/atomic, and the AST form is a simple
// addressable read, single assignment, or increment/decrement.
func (c *checker) mixedAtomicFix(pos token.Pos, obj types.Object, typ types.Type, write bool) []analysis.SuggestedFix {
	if !pos.IsValid() || obj == nil || typ == nil || c.pass.TypesInfo == nil {
		return nil
	}
	suffix, signed, isPtr := exactAtomicSuffix(typ)
	if suffix == "" {
		return nil
	}
	file := c.fileContaining(pos)
	if file == nil || ast.IsGenerated(file) {
		return nil
	}
	pkgName := atomicImportName(file)
	if pkgName == "" {
		return nil
	}
	path, _ := astutil.PathEnclosingInterval(file, pos, pos)
	if len(path) == 0 {
		return nil
	}
	if !c.atomicNameResolves(path, pos, pkgName) {
		return nil
	}

	if write {
		return c.atomicWriteFix(file, path, obj, pkgName, suffix, signed, isPtr)
	}
	return c.atomicReadFix(file, path, obj, pkgName, suffix)
}

func exactAtomicSuffix(typ types.Type) (suffix string, signed, isPtr bool) {
	b, ok := types.Unalias(typ).(*types.Basic)
	if !ok {
		return "", false, false
	}
	switch b.Kind() {
	case types.Int32:
		return "Int32", true, false
	case types.Int64:
		return "Int64", true, false
	case types.Uint32:
		return "Uint32", false, false
	case types.Uint64:
		return "Uint64", false, false
	case types.Uintptr:
		return "Uintptr", false, false
	case types.UnsafePointer:
		return "Pointer", false, true
	}
	return "", false, false
}

func (c *checker) fileContaining(pos token.Pos) *ast.File {
	tf := c.pass.Fset.File(pos)
	if tf == nil {
		return nil
	}
	for _, f := range c.pass.Files {
		if c.pass.Fset.File(f.Pos()) == tf {
			return f
		}
	}
	return nil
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

// atomicNameResolves checks that pkgName resolves to the sync/atomic
// package in the innermost lexical scope enclosing pos.
func (c *checker) atomicNameResolves(path []ast.Node, pos token.Pos, pkgName string) bool {
	for _, n := range path {
		var sc *types.Scope
		switch fn := n.(type) {
		case *ast.FuncDecl:
			sc = c.pass.TypesInfo.Scopes[fn.Type]
		case *ast.FuncLit:
			sc = c.pass.TypesInfo.Scopes[fn.Type]
		default:
			sc = c.pass.TypesInfo.Scopes[n]
		}
		if sc != nil {
			_, obj := sc.LookupParent(pkgName, pos)
			pn, ok := obj.(*types.PkgName)
			return ok && pn.Imported() != nil && pn.Imported().Path() == "sync/atomic"
		}
	}
	return false
}

func (c *checker) matchesObj(expr ast.Expr, obj types.Object) bool {
	switch e := expr.(type) {
	case *ast.SelectorExpr:
		return c.pass.TypesInfo.Uses[e.Sel] == obj
	case *ast.Ident:
		return c.pass.TypesInfo.Uses[e] == obj
	}
	return false
}

func (c *checker) isAddressable(expr ast.Expr) bool {
	tv, ok := c.pass.TypesInfo.Types[expr]
	return ok && tv.Addressable()
}

func (c *checker) formatExpr(expr ast.Expr) (string, bool) {
	var buf bytes.Buffer
	if err := format.Node(&buf, c.pass.Fset, expr); err != nil {
		return "", false
	}
	return buf.String(), true
}

func (c *checker) atomicReadFix(file *ast.File, path []ast.Node, obj types.Object, pkgName, suffix string) []analysis.SuggestedFix {
	// Find the matching SelectorExpr or Ident in path. If pos lands on
	// the Sel identifier of a SelectorExpr (e.g. s.hits), prefer the
	// enclosing SelectorExpr rather than the bare field Ident.
	var target ast.Expr
	var targetIdx int
	for i, n := range path {
		expr, ok := n.(ast.Expr)
		if !ok {
			continue
		}
		if id, isIdent := expr.(*ast.Ident); isIdent && i+1 < len(path) {
			if sel, ok := path[i+1].(*ast.SelectorExpr); ok && sel.Sel == id {
				continue
			}
		}
		if c.matchesObj(expr, obj) {
			target = expr
			targetIdx = i
			break
		}
	}
	if target == nil || !c.isAddressable(target) {
		return nil
	}
	// Ensure target is in a read context, not LHS of assignment, ++/--, or &x.
	if targetIdx+1 < len(path) {
		switch parent := path[targetIdx+1].(type) {
		case *ast.AssignStmt:
			for _, lhs := range parent.Lhs {
				if lhs == target {
					return nil
				}
			}
		case *ast.IncDecStmt:
			if parent.X == target {
				return nil
			}
		case *ast.UnaryExpr:
			if parent.Op == token.AND && parent.X == target {
				return nil
			}
		case *ast.RangeStmt:
			if parent.Key == target || parent.Value == target {
				return nil
			}
		}
	}
	// Skip reads inside an assignment to the same object (e.g. s.n = s.n + 1),
	// so read-modify-write patterns are left for manual review.
	for _, n := range path[targetIdx+1:] {
		if assign, ok := n.(*ast.AssignStmt); ok {
			for _, lhs := range assign.Lhs {
				if c.matchesObj(lhs, obj) {
					return nil
				}
			}
		}
	}
	if hasCommentInRange(file, target.Pos(), target.End()) {
		return nil
	}
	exprSrc, ok := c.formatExpr(target)
	if !ok {
		return nil
	}
	call := fmt.Sprintf("%s.Load%s(&%s)", pkgName, suffix, exprSrc)
	return []analysis.SuggestedFix{{
		Message: fmt.Sprintf("Replace plain read with %s.Load%s", pkgName, suffix),
		TextEdits: []analysis.TextEdit{{
			Pos:     target.Pos(),
			End:     target.End(),
			NewText: []byte(call),
		}},
	}}
}

func (c *checker) atomicWriteFix(file *ast.File, path []ast.Node, obj types.Object, pkgName, suffix string, signed, isPtr bool) []analysis.SuggestedFix {
	for i, n := range path {
		switch stmt := n.(type) {
		case *ast.AssignStmt:
			if stmt.Tok != token.ASSIGN || len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 {
				return nil
			}
			if !isStmtListParent(path, i) {
				return nil
			}
			lhs := stmt.Lhs[0]
			if !c.matchesObj(lhs, obj) || !c.isAddressable(lhs) {
				return nil
			}
			if hasCommentInRange(file, stmt.Pos(), stmt.End()) {
				return nil
			}
			// Do not rewrite a read-modify-write such as s.n = s.n + 1 into
			// Store(s.n + 1), which would hide a lost-update race.
			if c.exprUsesObj(stmt.Rhs[0], obj) {
				return nil
			}
			lhsSrc, ok1 := c.formatExpr(lhs)
			rhsSrc, ok2 := c.formatExpr(stmt.Rhs[0])
			if !ok1 || !ok2 {
				return nil
			}
			call := fmt.Sprintf("%s.Store%s(&%s, %s)", pkgName, suffix, lhsSrc, rhsSrc)
			return []analysis.SuggestedFix{{
				Message: fmt.Sprintf("Replace plain write with %s.Store%s", pkgName, suffix),
				TextEdits: []analysis.TextEdit{{
					Pos:     stmt.Pos(),
					End:     stmt.End(),
					NewText: []byte(call),
				}},
			}}
		case *ast.IncDecStmt:
			if isPtr || !isStmtListParent(path, i) {
				return nil
			}
			if !c.matchesObj(stmt.X, obj) || !c.isAddressable(stmt.X) {
				return nil
			}
			if hasCommentInRange(file, stmt.Pos(), stmt.End()) {
				return nil
			}
			delta := ""
			switch stmt.Tok {
			case token.INC:
				delta = "1"
			case token.DEC:
				if !signed {
					return nil
				}
				delta = "-1"
			default:
				return nil
			}
			xSrc, ok := c.formatExpr(stmt.X)
			if !ok {
				return nil
			}
			call := fmt.Sprintf("%s.Add%s(&%s, %s)", pkgName, suffix, xSrc, delta)
			return []analysis.SuggestedFix{{
				Message: fmt.Sprintf("Replace %s with %s.Add%s", stmt.Tok, pkgName, suffix),
				TextEdits: []analysis.TextEdit{{
					Pos:     stmt.Pos(),
					End:     stmt.End(),
					NewText: []byte(call),
				}},
			}}
		}
	}
	return nil
}

func hasCommentInRange(file *ast.File, start, end token.Pos) bool {
	for _, cg := range file.Comments {
		if cg.Pos() < end && cg.End() > start {
			return true
		}
	}
	return false
}

func (c *checker) exprUsesObj(expr ast.Expr, obj types.Object) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && c.pass.TypesInfo.Uses[id] == obj {
			found = true
			return false
		}
		return true
	})
	return found
}

func isStmtListParent(path []ast.Node, idx int) bool {
	if idx+1 >= len(path) {
		return false
	}
	switch path[idx+1].(type) {
	case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause:
		return true
	}
	return false
}
