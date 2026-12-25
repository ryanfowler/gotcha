package misuse

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckRangeChanges reports a change of a variable of a range loop that no code reads. Each iteration sets the
// variable again, so the change has no effect on the next iteration or on the slice:
//
//	for i := range args {
//		if args[i] == "-o" {
//			output = args[i+1]
//			i++ // does not skip the next argument
//		}
//	}
func CheckRangeChanges(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		syntax := fn.Syntax()
		if c.Skip(fn.Pos()) || syntax == nil {
			continue
		}
		ast.Inspect(syntax, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				return x == syntax // the literal is a different function
			case *ast.RangeStmt:
				if x.Tok != token.DEFINE {
					break
				}
				for _, e := range []ast.Expr{x.Key, x.Value} {
					if name, ok := e.(*ast.Ident); ok {
						if v := c.Pass.TypesInfo.Defs[name]; v != nil {
							checkRangeChange(c, fn, x, v)
						}
					}
				}
			}
			return true
		})
	}
}

// checkRangeChange reports the changes of the variable v of the loop, if no code can read the new value: the iteration
// has no later use of v, or it ends directly after the change.
func checkRangeChange(c *inspect.Checker, fn *ssa.Function, loop *ast.RangeStmt, v types.Object) {
	var found []ast.Stmt
	var last token.Pos // the last use of v
	continues := make(map[ast.Stmt]bool)
	var inner []ast.Node // the loops in the body
	captured := false
	addChanges := func(list []ast.Stmt) {
		for i, stmt := range list {
			if !changes(c, stmt, v) || i+1 < len(list) && endsLoop(list[i+1]) {
				continue
			}
			found = append(found, stmt)
			if i+1 < len(list) {
				next, ok := list[i+1].(*ast.BranchStmt)
				continues[stmt] = ok && next.Tok == token.CONTINUE && next.Label == nil
			}
		}
	}
	ast.Inspect(loop.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			inner = append(inner, x)
		case *ast.FuncLit:
			captured = captured || mentions(c, x, v)
		case *ast.LabeledStmt:
			captured = true // a goto statement can go back to a read
		case *ast.UnaryExpr:
			captured = captured || x.Op == token.AND && mentions(c, x.X, v)
		case *ast.BlockStmt:
			addChanges(x.List)
		case *ast.CaseClause:
			addChanges(x.Body)
		case *ast.CommClause:
			addChanges(x.Body)
		case *ast.Ident:
			if c.Pass.TypesInfo.Uses[x] == v {
				last = max(last, x.Pos())
			}
		}
		return true
	})
	for _, change := range found {
		if captured || last > change.End() && !continues[change] {
			continue
		}
		if _, counts := change.(*ast.IncDecStmt); counts && slices.Contains(loop.Body.List, change) {
			continue // each iteration counts, and the loop also does this
		}
		if slices.ContainsFunc(inner, func(other ast.Node) bool { return other.Pos() < change.Pos() && change.End() <= other.End() }) {
			continue // the next iteration of the inner loop can read the new value
		}
		c.Emit(fn, report.RuleRangeVariableChange, change.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the change of "+v.Name()+" has no effect",
			"no code reads this new value of "+v.Name()+", because the loop at "+c.At(loop.Pos())+
				" sets "+v.Name()+" again for each iteration; use a for loop with a counter, or change the element of the slice",
			[]report.Evidence{
				{Pos: loop.Pos(), Label: "each iteration sets the variable again"},
				{Pos: change.Pos(), Label: "no code reads this value", Kind: report.StepConflict},
			})
	}
}

// inspect.Changes reports whether the statement does nothing but give a new value to v.
func changes(c *inspect.Checker, stmt ast.Stmt, v types.Object) bool {
	var target ast.Expr
	switch x := stmt.(type) {
	case *ast.IncDecStmt:
		target = x.X
	case *ast.AssignStmt:
		// The value nil lets the garbage collector remove the object.
		if len(x.Lhs) == 1 && x.Tok != token.DEFINE && !callsWithReference(c, x.Rhs[0], v) && !c.Pass.TypesInfo.Types[x.Rhs[0]].IsNil() {
			target = x.Lhs[0]
		}
	}
	name, ok := target.(*ast.Ident)
	return ok && c.Pass.TypesInfo.Uses[name] == v
}

// callsWithReference reports whether e calls a function that gets the reference v, or a struct with a reference. The function can change
// the object of v, so the statement can have an effect although no code reads its result:
//
//	cert = mask(cert) // sets cert.Secret
func callsWithReference(c *inspect.Checker, e ast.Expr, v types.Object) bool {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	return ok && holdsReference(v.Type()) && mentions(c, call, v)
}

// holdsReference reports whether a copy of a value of the type t can change data that the original value also has.
func holdsReference(t types.Type) bool {
	switch x := t.Underlying().(type) {
	case *types.Basic:
		return false
	case *types.Array:
		return holdsReference(x.Elem())
	case *types.Struct: // a struct can contain itself only through a reference
		for i := range x.NumFields() {
			if holdsReference(x.Field(i).Type()) {
				return true
			}
		}
		return false
	}
	return true
}

// mentions reports whether n contains a use of v.
func mentions(c *inspect.Checker, n ast.Node, v types.Object) bool {
	found := false
	ast.Inspect(n, func(n ast.Node) bool {
		name, ok := n.(*ast.Ident)
		found = found || ok && c.Pass.TypesInfo.Uses[name] == v
		return !found
	})
	return found
}

// endsLoop reports whether stmt ends the loop or the function, so a value for the next iteration has no purpose.
func endsLoop(stmt ast.Stmt) bool {
	switch x := stmt.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BranchStmt:
		return x.Tok == token.BREAK
	}
	return false
}
