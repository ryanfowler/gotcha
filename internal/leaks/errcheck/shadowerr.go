package errcheck

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// The statement := in an inner block makes a new variable. A return statement after the block
// then returns the outer variable with the same name, and this one is nil:
//
//	var err error
//	for range 3 {
//		_, err := client.Update(node)
//		if err == nil {
//			break
//		}
//	}
//	return err // always nil, also if each update failed
//
// The rule needs the source text, because the name shows which error the author wants to return.

// lostError is an error in an inner variable that no code handles.
type lostError struct {
	variable *types.Var
	call     *ast.CallExpr // the call that gives the error
	test     *ast.IfStmt   // the only check of the error
	optional bool          // the code can continue on purpose without the result of the call
}

// CheckShadowedErrors reports the returns of an error that is always nil, if an inner variable
// with the same name had an error that no code handles.
func CheckShadowedErrors(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		results := fn.Signature.Results()
		if c.Skip(fn.Pos()) || results.Len() == 0 || !inspect.IsError(results.At(results.Len()-1).Type()) {
			continue
		}
		var namedErr *types.Var
		if last := results.At(results.Len() - 1); last.Name() != "" && last.Name() != "_" {
			namedErr = last
		}
		lost, returned := lostErrors(c, fn.Syntax(), namedErr)
		if len(lost) == 0 {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) || len(b.Instrs) == 0 {
				continue
			}
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || returned[ret.Pos()] == nil || changesAfterReturn(ret) {
				continue
			}
			err := engine.ReturnedValue(ret, len(ret.Results)-1)
			if !engine.IsNilConst(err) && inspect.NilSince(err, b) == nil {
				continue
			}
			outer := returned[ret.Pos()]
			i := slices.IndexFunc(lost, func(l lostError) bool {
				// If the function declares the outer variable but never assigns it, the author
				// thinks that the inner statement does this.
				return l.hides(outer) && l.reaches(ret) && (!l.optional || engine.IsNilConst(err) && !isResult(fn, outer))
			})
			if i >= 0 {
				reportShadowed(c, fn, ret, outer, lost[i])
			}
		}
	}
}

// isResult reports whether v is a named result of fn.
func isResult(fn *ssa.Function, v *types.Var) bool {
	results := fn.Signature.Results()
	for i := range results.Len() {
		if results.At(i) == v {
			return true
		}
	}
	return false
}

// hides reports whether the variable of l has the name of outer, and is in a block inside the
// scope of outer.
func (l lostError) hides(outer *types.Var) bool {
	return l.variable != outer && l.variable.Name() == outer.Name() && outer.Pos() < l.variable.Pos() &&
		outer.Parent() != nil && outer.Parent().Contains(l.variable.Pos())
}

// reaches reports whether ret can run after the check of l found an error.
func (l lostError) reaches(ret *ssa.Return) bool {
	for _, from := range ret.Parent().Blocks {
		for _, to := range from.Succs {
			f, ok := inspect.FactAfter(from, to)
			if !ok || !f.IsNilCheck() || f.Holds || acquiredBy(f.X) != l.call.Lparen {
				continue
			}
			if to == ret.Block() || engine.Reaches(to.Instrs[0], ret, inspect.Never, nil) {
				return true
			}
		}
	}
	return false
}

// acquiredBy returns the position of the call that gives v.
func acquiredBy(v ssa.Value) token.Pos {
	if result, ok := v.(*ssa.Extract); ok {
		v = result.Tuple
	}
	if call, ok := v.(*ssa.Call); ok {
		return call.Pos()
	}
	return token.NoPos
}

// lostErrors returns the errors in a function that no code handles, and the variable that each
// return statement returns as its last result.
func lostErrors(c *inspect.Checker, fn ast.Node, namedErr *types.Var) (lost []lostError, returned map[token.Pos]*types.Var) {
	var body *ast.BlockStmt
	switch fn := fn.(type) {
	case *ast.FuncDecl:
		body = fn.Body
	case *ast.FuncLit:
		body = fn.Body
	}
	if body == nil {
		return nil, nil
	}
	returned = make(map[token.Pos]*types.Var)
	var loops []ast.Stmt // the loops around the statement
	var visit func(n ast.Node) bool
	visit = func(n ast.Node) bool {
		var list []ast.Stmt
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			if len(n.Results) > 0 {
				if id, ok := n.Results[len(n.Results)-1].(*ast.Ident); ok {
					if v, ok := c.Pass.TypesInfo.Uses[id].(*types.Var); ok {
						returned[n.Return] = v
					}
				}
			} else if namedErr != nil {
				returned[n.Return] = namedErr
			}
		case *ast.ForStmt, *ast.RangeStmt:
			loops = append(loops, n.(ast.Stmt))
			inner := loopBody(n)
			ast.Inspect(inner, visit)
			loops = loops[:len(loops)-1]
			return false
		case *ast.BlockStmt:
			list = n.List
		case *ast.CaseClause:
			list = n.Body
		case *ast.CommClause:
			list = n.Body
		}
		for i, stmt := range list {
			if test, ok := stmt.(*ast.IfStmt); ok {
				if l, ok := lostIn(c, test.Init, test, nil, loops); ok {
					lost = append(lost, l)
				}
			} else if i+1 < len(list) {
				if test, ok := list[i+1].(*ast.IfStmt); ok && test.Init == nil {
					if l, ok := lostIn(c, stmt, test, list[i+2:], loops); ok {
						lost = append(lost, l)
					}
				}
			}
		}
		return true
	}
	ast.Inspect(body, visit)
	return lost, returned
}

// readName matches the names of functions that read the next part of some data. They give an
// error such as io.EOF at the end.
var readName = inspect.NameWords{MatchCase: true, Starts: inspect.Words("Read Recv Receive Next Decode Token Scan scan FScan Fscan")}

// readsAllName matches the names of functions that read a complete object. Their errors are failures.
var readsAllName = inspect.NameWords{MatchCase: true, Ends: inspect.Words("File All Dir Config Request Response")}

// readsNext reports whether call reads the next part of some data.
func readsNext(call *ast.CallExpr) bool {
	fun, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	return ok && readName.Matches(fun.Sel.Name) && !readsAllName.Matches(fun.Sel.Name)
}

func loopBody(loop ast.Node) *ast.BlockStmt {
	if loop, ok := loop.(*ast.ForStmt); ok {
		return loop.Body
	}
	return loop.(*ast.RangeStmt).Body
}

// lostIn reports whether the code loses the error that the statement assign stores in a variable.
// test is the statement that follows, and rest is the code after it in the same block. The code
// loses the error in two cases:
//
//   - test finds an error, and does no more than leave the loop. An error of a function that reads
//     the next part of the data is different: it is usually the end of the data;
//   - test finds no error, and the code after it continues without a use of the error. If this is
//     in a loop over a list, the code ignores one element on purpose. Outside a loop, the result
//     of the call can be optional.
func lostIn(c *inspect.Checker, assign ast.Stmt, test *ast.IfStmt, rest []ast.Stmt, loops []ast.Stmt) (lostError, bool) {
	set, ok := assign.(*ast.AssignStmt)
	if !ok || len(set.Rhs) != 1 {
		return lostError{}, false
	}
	call, ok := ast.Unparen(set.Rhs[0]).(*ast.CallExpr)
	id, ok2 := set.Lhs[len(set.Lhs)-1].(*ast.Ident)
	if !ok || !ok2 {
		return lostError{}, false
	}
	variable, ok := c.Pass.TypesInfo.ObjectOf(id).(*types.Var)
	if !ok || !inspect.IsError(variable.Type()) || variable.Parent() == nil {
		return lostError{}, false
	}
	l := lostError{variable, call, test, false}
	if compares(c, test.Cond, variable, token.LOR, token.NEQ) {
		return l, test.Else == nil && len(loops) > 0 && !readsNext(call) && leavesLoop(test.Body) && loopBody(loops[len(loops)-1]).Pos() <= variable.Parent().Pos()
	}
	if len(loops) > 0 {
		if r, list := loops[len(loops)-1].(*ast.RangeStmt); list {
			if t := c.Pass.TypesInfo.TypeOf(r.X); t == nil || !inspect.IsBasic(t, types.IsInteger) {
				return lostError{}, false
			}
		}
	}
	l.optional = len(loops) == 0
	return l, assign != test.Init && test.Else == nil && compares(c, test.Cond, variable, token.LAND, token.EQL) &&
		!slices.ContainsFunc(rest, func(stmt ast.Stmt) bool { return handles(c, stmt, variable) })
}

// compares reports whether cond compares variable with nil by the operator op, alone or in a list
// of conditions that the operator join connects.
func compares(c *inspect.Checker, cond ast.Expr, variable *types.Var, join, op token.Token) bool {
	cmp, ok := ast.Unparen(cond).(*ast.BinaryExpr)
	if !ok {
		return false
	}
	if cmp.Op == join {
		return compares(c, cmp.X, variable, join, op) || compares(c, cmp.Y, variable, join, op)
	}
	return cmp.Op == op && uses(c, cmp.X, variable) && c.Pass.TypesInfo.Types[cmp.Y].IsNil()
}

func uses(c *inspect.Checker, n ast.Node, variable *types.Var) bool {
	found := false
	ast.Inspect(n, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && c.Pass.TypesInfo.Uses[id] == variable {
			found = true
		}
		return !found
	})
	return found
}

// leavesLoop reports whether a block has only a break statement.
func leavesLoop(body *ast.BlockStmt) bool {
	if len(body.List) != 1 {
		return false
	}
	leave, ok := body.List[0].(*ast.BranchStmt)
	return ok && leave.Tok == token.BREAK && leave.Label == nil
}

// handles reports whether stmt uses the variable for more than the choice of the next iteration,
// as in "if isConflict(err) { continue }".
func handles(c *inspect.Checker, stmt ast.Stmt, variable *types.Var) bool {
	test, ok := stmt.(*ast.IfStmt)
	if !ok || test.Init != nil || test.Else != nil {
		return uses(c, stmt, variable)
	}
	return uses(c, test, variable) && slices.ContainsFunc(test.Body.List, func(inner ast.Stmt) bool {
		_, control := inner.(*ast.BranchStmt)
		return !control
	})
}

func reportShadowed(c *inspect.Checker, fn *ssa.Function, ret *ssa.Return, outer *types.Var, l lostError) {
	c.Emit(fn, report.RuleShadowedError, ret.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the function returns a nil error in place of the error of an inner variable",
		fmt.Sprintf("%s is always nil here, because the inner variable %s at %s has the same name and keeps the error of the call; the caller sees a success after a failure; assign the error to the outer variable, or return it at once",
			outer.Name(), l.variable.Name(), c.At(l.variable.Pos())),
		[]report.Evidence{
			{Pos: l.call.Pos(), Label: "this call can fail"},
			{Pos: l.test.Pos(), Label: "no code handles the error after this check"},
			{Pos: ret.Pos(), Label: "the function returns the outer variable, which is nil", Kind: report.StepConflict},
		})
}
