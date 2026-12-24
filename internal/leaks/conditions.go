package leaks

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds two mistakes in a condition with && or ||. In both, one of the two operators is probably
// wrong.

// checkConditions reports the conditions that are always true or false, and the conditions that use a value
// only if it is nil or empty.
func (c *checker) checkConditions(rule string) {
	for _, fn := range c.prog.Funcs {
		syntax := fn.Syntax()
		if c.skip(fn.Pos()) || syntax == nil {
			continue
		}
		inner := map[ast.Expr]bool{} // the parts of a chain of one operator that are also such a chain
		ast.Inspect(syntax, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				return x == syntax // the literal is a different function
			case *ast.BinaryExpr:
				if x.Op != token.LAND && x.Op != token.LOR {
					return true
				}
				for _, side := range []ast.Expr{x.X, x.Y} {
					if y, ok := ast.Unparen(side).(*ast.BinaryExpr); ok && y.Op == x.Op {
						inner[y] = true
					}
				}
				if inner[x] {
					return true
				}
				parts := operands(x, x.Op)
				if rule == report.RuleAlwaysTrueCheck {
					c.checkContradiction(fn, x, parts)
				} else {
					c.checkInvertedGuard(fn, x, parts)
				}
			}
			return true
		})
	}
}

// operands returns the operands of a chain of one operator, such as a, b, and c of a || b || c.
func operands(e ast.Expr, op token.Token) []ast.Expr {
	if x, ok := ast.Unparen(e).(*ast.BinaryExpr); ok && x.Op == op {
		return append(operands(x.X, op), operands(x.Y, op)...)
	}
	return []ast.Expr{ast.Unparen(e)}
}

// comparison is a comparison of an expression with a fixed value.
type comparison struct {
	of    string // the source text of the expression
	with  any    // the types.Object, the constant.Value, or nil
	name  string // the source text of the fixed value
	equal bool   // the comparison is true for this value
	// inTree is true for errors.Is, which also examines the errors that the error contains.
	inTree bool
}

// comparisonOf returns the comparison that e makes, if one side is fixed and the other is a plain variable.
func (c *checker) comparisonOf(e ast.Expr) (comparison, bool) {
	switch x := ast.Unparen(e).(type) {
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			inner, ok := c.comparisonOf(x.X)
			inner.equal = !inner.equal
			return inner, ok
		}
	case *ast.CallExpr: // errors.Is
		callee, ok := c.objectOf(x.Fun).(*types.Func)
		if !ok || len(x.Args) != 2 || !comparesErrors.MatchString(callee.FullName()) || !isPlain(x.Args[0]) {
			return comparison{}, false
		}
		with, ok := c.fixedValue(x.Args[1])
		return comparison{types.ExprString(x.Args[0]), with, types.ExprString(x.Args[1]), true, true}, ok
	case *ast.BinaryExpr:
		if x.Op != token.EQL && x.Op != token.NEQ || !isPlain(x.X) {
			return comparison{}, false
		}
		if _, fixed := c.fixedValue(x.X); fixed {
			return comparison{}, false
		}
		with, ok := c.fixedValue(x.Y)
		return comparison{types.ExprString(x.X), with, types.ExprString(x.Y), x.Op == token.EQL, false}, ok
	}
	return comparison{}, false
}

// fixedValue returns the value of a constant, the object of a package variable of type error, or nil for nil.
func (c *checker) fixedValue(e ast.Expr) (value any, ok bool) {
	tv := c.pass.TypesInfo.Types[e]
	if tv.IsNil() {
		return nil, true
	}
	if tv.Value != nil {
		return tv.Value, true
	}
	v, ok := c.objectOf(e).(*types.Var)
	if !ok || v.Pkg() == nil || v.Parent() != v.Pkg().Scope() || !isError(v.Type()) {
		return nil, false
	}
	return v, true
}

func sameFixed(a, b any) bool {
	x, ok := a.(constant.Value)
	y, ok2 := b.(constant.Value)
	if ok && ok2 {
		return x.Kind() != y.Kind() || constant.Compare(x, token.EQL, y)
	}
	return a == b
}

// checkContradiction reports two comparisons of one variable with different values, if one of them is always
// true or false:
//
//	if err != io.EOF || err != io.ErrUnexpectedEOF { // always true
func (c *checker) checkContradiction(fn *ssa.Function, whole *ast.BinaryExpr, parts []ast.Expr) {
	var found []comparison
	for _, part := range parts {
		next, ok := c.comparisonOf(part)
		if !ok || next.equal != (whole.Op == token.LAND) {
			continue
		}
		for _, first := range found {
			if first.of != next.of || sameFixed(first.with, next.with) || first.inTree && next.inTree && next.equal {
				continue // an error can contain two other errors
			}
			result, fix := "true", "&&"
			if whole.Op == token.LAND {
				result, fix = "false", "||"
			}
			c.emit(fn, report.RuleAlwaysTrueCheck, whole.OpPos, engine.Frame(fn).RelString(c.pass.Pkg),
				"the condition is always "+result,
				first.of+" cannot be equal to "+first.name+" and to "+next.name+" at the same time, so this condition is always "+result+"; use "+fix,
				[]report.Evidence{{Pos: whole.OpPos, Label: "this operator is probably wrong", Kind: report.StepConflict}})
			return
		}
		found = append(found, next)
	}
}

// checkInvertedGuard reports a condition that uses a value only if it is nil or empty:
//
//	if user == nil && user.Name == "" { // panics for each nil user
func (c *checker) checkInvertedGuard(fn *ssa.Function, whole *ast.BinaryExpr, parts []ast.Expr) {
	for i, part := range parts {
		of, empty := c.emptyIf(part, whole.Op == token.LAND)
		if of == nil {
			continue
		}
		text := types.ExprString(of)
		for _, later := range parts[i+1:] {
			use, examined := c.unguardedUse(later, text, empty)
			if examined {
				break
			}
			if use == nil {
				continue
			}
			state, fix := "nil", "||"
			if empty {
				state = "empty"
			}
			if whole.Op == token.LOR {
				fix = "&&"
			}
			c.emit(fn, report.RuleInvertedGuard, use.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
				"the condition uses "+text+" only if it is "+state,
				"Go evaluates this part of the condition only if "+text+" is "+state+", and then it panics; use "+fix+" instead of "+whole.Op.String(),
				[]report.Evidence{
					{Pos: part.Pos(), Label: "the condition continues only if " + text + " is " + state},
					{Pos: use.Pos(), Label: "this use panics", Kind: report.StepConflict},
				})
			return
		}
	}
}

// emptyIf returns the variable that is nil or empty if the condition e has the given result.
func (c *checker) emptyIf(e ast.Expr, result bool) (of ast.Expr, empty bool) {
	x, ok := e.(*ast.BinaryExpr)
	if !ok {
		return nil, false
	}
	if c.pass.TypesInfo.Types[x.Y].IsNil() && isPlain(x.X) {
		if (x.Op == token.EQL) == result && (x.Op == token.EQL || x.Op == token.NEQ) {
			return x.X, false
		}
		return nil, false
	}
	call, ok := ast.Unparen(x.X).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || !isPlain(call.Args[0]) {
		return nil, false
	}
	if builtin, ok := c.objectOf(call.Fun).(*types.Builtin); !ok || builtin.Name() != "len" {
		return nil, false
	}
	limit := c.pass.TypesInfo.Types[x.Y].Value
	if limit == nil {
		return nil, false
	}
	n, _ := constant.Int64Val(constant.ToInt(limit))
	op := x.Op
	isEmpty := op == token.EQL && n == 0 && result || op == token.LSS && n == 1 && result || op == token.LEQ && n == 0 && result ||
		op == token.NEQ && n == 0 && !result || op == token.GTR && n == 0 && !result || op == token.GEQ && n == 1 && !result
	if !isEmpty {
		return nil, false
	}
	return call.Args[0], true
}

// unguardedUse returns a use of the variable of in e that panics if the variable is nil or empty. examined
// reports that e examines the variable itself.
func (c *checker) unguardedUse(e ast.Expr, of string, empty bool) (use ast.Node, examined bool) {
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.BinaryExpr:
			if types.ExprString(x.X) == of || types.ExprString(x.X) == "len("+of+")" {
				examined = true
			}
		case *ast.IndexExpr:
			if t := c.pass.TypesInfo.TypeOf(x.X); empty && use == nil && t != nil && types.ExprString(x.X) == of {
				switch t.Underlying().(type) {
				case *types.Slice, *types.Basic: // a map gives a zero value
					use = x
				}
			}
		case *ast.SelectorExpr:
			if !empty && use == nil && types.ExprString(x.X) == of && c.dereferences(x) {
				use = x
			}
		case *ast.StarExpr:
			if !empty && use == nil && types.ExprString(x.X) == of {
				use = x
			}
		}
		return true
	})
	return use, examined
}

// dereferences reports whether x reads a field through a pointer, or calls a method of an interface.
func (c *checker) dereferences(x *ast.SelectorExpr) bool {
	selection := c.pass.TypesInfo.Selections[x]
	if selection == nil {
		return false
	}
	switch selection.Recv().Underlying().(type) {
	case *types.Pointer:
		return selection.Kind() == types.FieldVal
	case *types.Interface:
		return selection.Kind() == types.MethodVal
	}
	return false
}

func (c *checker) checkContradictions() { c.checkConditions(report.RuleAlwaysTrueCheck) }

func (c *checker) checkInvertedGuards() { c.checkConditions(report.RuleInvertedGuard) }
