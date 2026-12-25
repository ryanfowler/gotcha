package leaks

import (
	"go/ast"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// indexSorts holds the functions that sort a slice, and whose function argument gets two indexes.
var indexSorts = map[string]bool{"sort.Slice": true, "sort.SliceStable": true, "sort.SliceIsSorted": true}

// checkOtherSliceSorts reports the calls of sort.Slice whose function compares the elements of a different
// slice:
//
//	sorted := slices.Clone(users)
//	sort.Slice(sorted, func(i, j int) bool { return users[i].Age < users[j].Age })
func (c *checker) checkOtherSliceSorts() {
	for _, fn := range c.prog.Funcs {
		syntax := fn.Syntax()
		if c.skip(fn.Pos()) || syntax == nil {
			continue
		}
		ast.Inspect(syntax, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				return x == syntax // the literal is a different function
			case *ast.CallExpr:
				if used := c.comparesOtherSlice(x); used != nil && !related(outermost(fn).Syntax(), x.Args[0], used.X) {
					c.reportOtherSliceSort(fn, x, used)
				}
			}
			return true
		})
	}
}

// comparesOtherSlice returns an element of a different slice that the function argument of the sort compares.
// It returns nil if call is not a sort, or if the function uses the slice that the call sorts.
func (c *checker) comparesOtherSlice(call *ast.CallExpr) *ast.IndexExpr {
	callee, ok := c.objectOf(call.Fun).(*types.Func)
	if !ok || !indexSorts[callee.FullName()] || len(call.Args) != 2 || !isPlain(call.Args[0]) {
		return nil
	}
	less, ok := ast.Unparen(call.Args[1]).(*ast.FuncLit)
	if !ok {
		return nil
	}
	indexes := map[types.Object]bool{}
	for _, field := range less.Type.Params.List {
		for _, name := range field.Names {
			indexes[c.pass.TypesInfo.Defs[name]] = true
		}
	}
	sorted := types.ExprString(call.Args[0])
	var other *ast.IndexExpr
	usesSorted := false
	ast.Inspect(less.Body, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok && types.ExprString(e) == sorted {
			usesSorted = true
		}
		x, ok := n.(*ast.IndexExpr)
		if !ok || other != nil {
			return true
		}
		index, ok := ast.Unparen(x.Index).(*ast.Ident)
		if !ok || !indexes[c.pass.TypesInfo.Uses[index]] || !isPlain(x.X) {
			return true
		}
		// Code sorts by random bytes to get a random order.
		if slice, ok := c.pass.TypesInfo.TypeOf(x.X).Underlying().(*types.Slice); ok && !isBasicKind(slice.Elem(), types.Uint8) {
			other = x
		}
		return true
	})
	if usesSorted {
		return nil
	}
	return other
}

func isBasicKind(t types.Type, kind types.BasicKind) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Kind() == kind
}

// objectOf returns the object that a name, or a name after a dot, refers to.
func (c *checker) objectOf(e ast.Expr) types.Object {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		return c.pass.TypesInfo.Uses[x]
	case *ast.SelectorExpr:
		return c.pass.TypesInfo.Uses[x.Sel]
	}
	return nil
}

// isPlain reports whether e is a variable, or a field of a variable.
func isPlain(e ast.Expr) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		return true
	case *ast.SelectorExpr:
		return isPlain(x.X)
	}
	return false
}

// outermost returns the outermost function with syntax that contains fn.
func outermost(fn *ssa.Function) *ssa.Function {
	for fn.Parent() != nil && fn.Parent().Syntax() != nil {
		fn = fn.Parent()
	}
	return fn
}

// related reports whether the function body can give the slices a and b one array: an assignment without a
// call sets one of them, or a part of it, from the other.
func related(body ast.Node, a, b ast.Expr) bool {
	if body == nil {
		return false
	}
	x, y := types.ExprString(a), types.ExprString(b)
	found := false
	shares := func(target, value ast.Expr) {
		to := types.ExprString(target)
		for {
			part, ok := ast.Unparen(value).(*ast.SliceExpr)
			if !ok {
				break
			}
			value = part.X
		}
		from := types.ExprString(ast.Unparen(value))
		found = found || to == x && from == y || to == y && from == x
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Lhs) == len(s.Rhs) {
				for i, target := range s.Lhs {
					shares(target, s.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			if len(s.Names) == len(s.Values) {
				for i, target := range s.Names {
					shares(target, s.Values[i])
				}
			}
		}
		return !found
	})
	return found
}

func (c *checker) reportOtherSliceSort(fn *ssa.Function, call *ast.CallExpr, used *ast.IndexExpr) {
	sorted, other := types.ExprString(call.Args[0]), types.ExprString(used.X)
	c.emit(fn, report.RuleOtherSliceSort, used.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"a sort of "+sorted+" compares elements of "+other,
		"the sort moves the elements of "+sorted+", but this function compares the elements of "+other+", which do not move, so the order is wrong; compare the elements of "+sorted,
		[]report.Evidence{
			{Pos: call.Pos(), Label: "the code sorts " + sorted + " here"},
			{Pos: used.Pos(), Label: "the function reads an element of " + other + " here", Kind: report.StepConflict},
		})
}
