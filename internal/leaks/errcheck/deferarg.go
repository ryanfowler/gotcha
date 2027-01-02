package errcheck

import (
	"cmp"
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

// A defer statement computes the arguments of the call immediately:
//
//	func save(db *sql.DB) (err error) {
//		tx, err := db.Begin()
//		if err != nil {
//			return err
//		}
//		defer finish(tx, err) // err is always nil here, so finish always commits
//		_, err = tx.Exec(insert)
//		return err
//	}
//
// A return statement such as "return e" also assigns the error, because err is the result of the function.

// CheckDeferredArguments reports the deferred calls that get an error which is always nil at the defer
// statement, if the function can get an error later.
func CheckDeferredArguments(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || c.Prog.SyntaxOf(fn) == nil {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if deferred, ok := instr.(*ssa.Defer); ok && !inspect.UnreachableBlock(b) {
					checkDeferredArgument(c, fn, deferred)
				}
			}
		}
	}
}

func checkDeferredArgument(c *inspect.Checker, fn *ssa.Function, deferred *ssa.Defer) {
	statement := deferStatement(c.Prog.SyntaxOf(fn), deferred.Pos())
	if statement == nil {
		return
	}
	receivers := sourceReceivers(c, statement.Call, &deferred.Call)
	for i, arg := range statement.Call.Args[receivers:] {
		id, ok := ast.Unparen(arg).(*ast.Ident)
		if !ok {
			continue
		}
		variable, ok := c.Pass.TypesInfo.Uses[id].(*types.Var)
		if !ok || !inspect.IsError(variable.Type()) {
			continue
		}
		value := sourceArgument(&deferred.Call, i)
		if value == nil || !isNilAt(value, deferred) {
			continue
		}
		if later := laterError(c, deferred, statement, variable); later != nil {
			reportDeferredArgument(c, fn, deferred, id, later, failingReturn(c, deferred, i, variable))
			return
		}
	}
}

// deferStatement returns the defer statement of function that starts at pos.
func deferStatement(function ast.Node, pos token.Pos) (found *ast.DeferStmt) {
	ast.Inspect(function, func(n ast.Node) bool {
		if statement, ok := n.(*ast.DeferStmt); ok && statement.Defer == pos {
			found = statement
		}
		return found == nil
	})
	return found
}

// sourceReceivers returns the number of arguments in source, a call, that are the receiver of its method: one for a method expression
// such as logger.done(l, err), if call has the method itself as its callee, and none for l.done(err).
func sourceReceivers(c *inspect.Checker, source *ast.CallExpr, call *ssa.CallCommon) int {
	if call.IsInvoke() || call.Signature().Recv() == nil {
		return 0
	}
	if selector, ok := ast.Unparen(source.Fun).(*ast.SelectorExpr); ok {
		if selection := c.Pass.TypesInfo.Selections[selector]; selection != nil && selection.Kind() == types.MethodVal {
			return 0
		}
	}
	return 1 // also for a variable with the method expression
}

// sourceArgument returns the value of the argument with the index i in the source of a call, or nil. The index does not count the
// receiver. The source can have many arguments for the last parameter.
func sourceArgument(call *ssa.CallCommon, i int) ssa.Value {
	args, params := call.Args, call.Signature().Params().Len()
	if len(args) > params {
		args = args[len(args)-params:]
	}
	if i < params-1 || i < params && !call.Signature().Variadic() {
		return unboxed(args[i])
	}
	list, ok := args[params-1].(*ssa.Slice)
	if !ok {
		return nil
	}
	array, ok := list.X.(*ssa.Alloc)
	if !ok {
		return nil
	}
	for _, ref := range *array.Referrers() {
		element, ok := ref.(*ssa.IndexAddr)
		if !ok {
			continue
		}
		if index, ok := element.Index.(*ssa.Const); !ok || index.Int64() != int64(i-params+1) {
			continue
		}
		for _, use := range *element.Referrers() {
			if store, ok := use.(*ssa.Store); ok && store.Addr == element {
				return unboxed(store.Val)
			}
		}
	}
	return nil
}

// unboxed returns the error that v has as a value of a different interface type.
func unboxed(v ssa.Value) ssa.Value {
	if change, ok := v.(*ssa.ChangeInterface); ok {
		return change.X
	}
	return v
}

// isNilAt reports whether the error v is always nil at instr: the code did not assign it yet, or examined
// it before.
func isNilAt(v ssa.Value, instr ssa.Instruction) bool {
	if engine.IsNilConst(v) || inspect.NilSince(v, instr.Block()) != nil {
		return true
	}
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	variable, ok := load.X.(*ssa.Alloc)
	if !ok {
		return false
	}
	changes := engine.ChangesOf(variable)
	return !slices.ContainsFunc(load.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			return changes(instr) && engine.MayPrecede(instr, load, nil)
		})
	})
}

// laterError returns the first statement after a defer statement that gives variable a new value, which is not nil. A return statement does
// this too if variable is a named result: it sets the result before the deferred calls run. laterError prefers an assignment, and it returns
// nil if there is no such statement. It ignores the code of function literals, because it is not certain that they run.
func laterError(c *inspect.Checker, deferred *ssa.Defer, statement *ast.DeferStmt, variable *types.Var) ast.Stmt {
	info := c.Pass.TypesInfo
	function := c.Prog.SyntaxOf(deferred.Parent())
	results := deferred.Parent().Signature.Results()
	// gives reports whether statement n, which gives values to count variables, gives the one with the index i an error.
	gives := func(n ast.Stmt, values []ast.Expr, count, i int) bool {
		if len(values) == count {
			id, isVariable := ast.Unparen(values[i]).(*ast.Ident)
			if info.Types[values[i]].IsNil() || isVariable && info.Uses[id] == variable {
				return false
			}
		}
		return runsAfter(n, deferred)
	}
	var assigned, returned ast.Stmt
	ast.Inspect(function, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok && n != function || assigned != nil {
			return false
		}
		switch n := n.(type) {
		case *ast.AssignStmt:
			if n.Pos() < statement.End() {
				break
			}
			for i, left := range n.Lhs {
				if id, ok := left.(*ast.Ident); ok && info.ObjectOf(id) == variable && gives(n, n.Rhs, len(n.Lhs), i) {
					assigned = n
				}
			}
		case *ast.ReturnStmt:
			if n.Pos() < statement.End() || returned != nil || len(n.Results) == 0 {
				break
			}
			for i := range results.Len() {
				if results.At(i) == variable && gives(n, n.Results, results.Len(), i) {
					returned = n
				}
			}
		}
		return true
	})
	if assigned != nil {
		return assigned
	}
	return returned
}

// runsAfter reports whether code of the statement n can run after instr in the same call of the function.
func runsAfter(n ast.Node, instr ssa.Instruction) bool {
	return slices.ContainsFunc(instr.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(other ssa.Instruction) bool {
			return n.Pos() <= other.Pos() && other.Pos() < n.End() && engine.Reaches(instr, other, inspect.Never, nil)
		})
	})
}

func reportDeferredArgument(c *inspect.Checker, fn *ssa.Function, deferred *ssa.Defer, id *ast.Ident, later ast.Stmt, failure *ssa.Return) {
	title, label := "a deferred call gets the error before the code assigns it", "the code assigns the error here"
	if _, returns := later.(*ast.ReturnStmt); returns {
		title, label = "a deferred call gets the error before the function returns it", "the return statement gives "+id.Name+" the error here, and the deferred call does not see it"
	}
	evidence := []report.Evidence{
		{Pos: id.Pos(), Label: "the code reads " + id.Name + " here, and it is always nil", Kind: report.StepConflict},
		{Pos: later.Pos(), Label: label},
	}
	if failure != nil && failure.Pos() != later.Pos() {
		evidence = append(evidence, report.Evidence{Pos: failure.Pos(), Label: "the function gives an error at a return statement such as this one, and the deferred call does not see it"})
	}
	f := c.Emit(fn, report.RuleDeferredNilError, deferred.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		title,
		fmt.Sprintf("the defer statement gives the call the value that %s has now, which is always nil, so the call does not see the error from %s; put the call in a function literal, as in defer func() { ... }()", id.Name, c.At(later.Pos())),
		evidence)
	if f != nil && failure != nil {
		f.Confirm()
	}
}

// failingReturn returns the first return statement that gives variable to the caller as an error that is not nil, if a run surely
// gets to such a statement after the defer statement. It returns nil if this is not certain, if the deferred function does not
// use its argument i, or if other code of the function possibly tells about an error or changes the variable.
func failingReturn(c *inspect.Checker, deferred *ssa.Defer, i int, variable *types.Var) *ssa.Return {
	fn := deferred.Parent()
	results := fn.Signature.Results()
	last := results.Len() - 1
	if last < 0 || !inspect.IsError(results.At(last).Type()) || !usesArgument(c, &deferred.Call, i) || isUsedElsewhere(fn, variable) {
		return nil
	}
	var failures []ssa.Instruction
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != fn.Recover &&
			(results.At(last) == variable || returnedVariable(c, ret, last) == variable) && isFailure(c, engine.ReturnedValue(ret, last), ret) {
			failures = append(failures, ret)
		}
		for _, instr := range b.Instrs {
			if other, ok := instr.(*ssa.Defer); ok && other != deferred && tellsError(other) {
				return nil
			}
		}
	}
	if !c.Outcomes().GetsToOne(deferred, failures, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return tellsError(instr) || ok && engine.Origin(call.Call.Value) == engine.Origin(deferred.Call.Value)
	}) {
		return nil
	}
	return slices.MinFunc(failures, func(a, b ssa.Instruction) int { return cmp.Compare(a.Pos(), b.Pos()) }).(*ssa.Return)
}

// isUsedElsewhere reports whether other code than the one of fn can use variable: a function literal, or code that gets its address.
func isUsedElsewhere(fn *ssa.Function, variable *types.Var) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		cell, ok := instr.(*ssa.Alloc)
		return ok && cell.Pos() == variable.Pos() && slices.ContainsFunc(*cell.Referrers(), func(ref ssa.Instruction) bool {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.UnOp:
				return false
			case *ssa.Store:
				return x.Val == cell
			}
			return true
		})
	})
}

// tellsError reports whether instr gives an error, or a value that comes from one, such as its text, to code or memory outside
// of the variables for errors. A function that only makes a new error does not count.
func tellsError(instr ssa.Instruction) bool {
	comesFromError := func(v ssa.Value) bool {
		return inspect.DependsOn(v, func(part ssa.Value) bool { return inspect.IsError(part.Type()) && !engine.IsNilConst(part) })
	}
	switch x := instr.(type) {
	case ssa.CallInstruction:
		common := x.Common()
		return !onlyMakesError(common) && slices.ContainsFunc(append(inspect.ArgsOf(common), common.Value), comesFromError)
	case *ssa.Store:
		if element, ok := x.Addr.(*ssa.IndexAddr); ok {
			if list, ok := element.X.(*ssa.Alloc); ok && list.Comment == "varargs" {
				return false // the call tells
			}
		}
		_, isVariable := x.Addr.(*ssa.Alloc)
		return comesFromError(x.Val) && !(isVariable && inspect.IsError(x.Val.Type()))
	case *ssa.MapUpdate:
		return comesFromError(x.Key) || comesFromError(x.Value)
	case *ssa.Send:
		return comesFromError(x.X)
	case *ssa.Select:
		return slices.ContainsFunc(x.States, func(st *ssa.SelectState) bool { return st.Send != nil && comesFromError(st.Send) })
	case *ssa.Panic:
		return true
	case *ssa.MakeClosure:
		return slices.ContainsFunc(x.Bindings, func(v ssa.Value) bool {
			pointer, ok := v.Type().Underlying().(*types.Pointer)
			return ok && inspect.IsError(pointer.Elem()) || comesFromError(v)
		})
	}
	return false
}

// onlyMakesError reports whether call only makes a new error, or examines one. errors.As also gives the error to a variable.
func onlyMakesError(call *ssa.CallCommon) bool {
	callee := engine.CalleeOf(call)
	return callee != nil && (engine.FuncIs(callee, "fmt.Errorf", "errors.New", "errors.Join", "errors.Is", "errors.Unwrap",
		"os.IsNotExist", "os.IsExist", "os.IsPermission", "os.IsTimeout") || call.IsInvoke() && callee.Name() == "Error" && len(call.Args) == 0)
}

// maxForwards is the largest number of functions that give a parameter to each other before usesArgument stops.
const maxForwards = 4

// usesArgument reports whether a run of the function of call surely does something that depends on its parameter for the argument i of the
// source. A function whose code is not known has a use for it.
func usesArgument(c *inspect.Checker, call *ssa.CallCommon, i int) bool {
	callee := inspect.LiteralOf(call.Value)
	if call.IsInvoke() || callee == nil || len(callee.Blocks) == 0 {
		return true
	}
	params := call.Signature().Params().Len()
	return dependsOnArgument(c, callee.Params[min(i, params-1)+len(callee.Params)-params], maxForwards)
}

// dependsOnArgument reports whether a run of the function of v surely has an effect that depends on v, a parameter or a captured variable:
// the effect uses v, or it runs only for some values of v. Code that does not surely run gives no proof, as in if verbose { log(err) }.
func dependsOnArgument(c *inspect.Checker, v ssa.Value, depth int) bool {
	if depth == 0 {
		return false
	}
	from := func(x ssa.Value) bool { return x != nil && comesFrom(x, v) }
	return engine.AnyInstr(v.Parent(), func(instr ssa.Instruction) bool {
		selected := false // by a condition about v
		engine.Conditions(instr, func(branch *ssa.If, _ bool) { selected = selected || from(branch.Cond) })
		if !hasUse(c, instr, from, selected, depth) {
			return false
		}
		open, found := c.Outcomes().WayTo(nil, instr, nil, func(branch *ssa.If, _ bool) bool { return isNilTest(branch.Cond, from) })
		return found && open == nil
	})
}

// hasUse reports whether instr has an effect that depends on a value for which from is true, or any effect if selected is true.
func hasUse(c *inspect.Checker, instr ssa.Instruction, from func(ssa.Value) bool, selected bool, depth int) bool {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		if _, ok := instr.(*ssa.MakeClosure); ok || !hasEffect(instr) || setsOwnVariable(instr) {
			return false
		}
		return selected || slices.ContainsFunc(instr.Operands(nil), func(op *ssa.Value) bool { return from(*op) })
	}
	common := call.Common()
	if closure, ok := common.Value.(*ssa.MakeClosure); ok {
		literal := closure.Fn.(*ssa.Function)
		for i, bound := range closure.Bindings {
			if from(bound) && dependsOnArgument(c, literal.FreeVars[i], depth-1) {
				return true
			}
		}
	}
	args := common.Args
	if common.IsInvoke() {
		args = append([]ssa.Value{common.Value}, args...)
	}
	callee := inspect.LiteralOf(common.Value)
	if common.IsInvoke() || callee == nil || len(callee.Blocks) == 0 {
		return !onlyComputes(common) && (selected || slices.ContainsFunc(args, from))
	}
	return selected && actsSurely(c, callee, depth-1) || slices.ContainsFunc(callee.Params, func(p *ssa.Parameter) bool {
		return from(args[slices.Index(callee.Params, p)]) && dependsOnArgument(c, p, depth-1)
	})
}

// setsOwnVariable reports whether a function literal stores to a captured variable that does not belong to the function with the defer
// statement. The variable then ends with the deferred call.
func setsOwnVariable(instr ssa.Instruction) bool {
	store, ok := instr.(*ssa.Store)
	if !ok {
		return false
	}
	captured, ok := store.Addr.(*ssa.FreeVar)
	if !ok {
		return false
	}
	variable, ok := engine.Origin(captured).(*ssa.Alloc)
	return !ok || !engine.AnyInstr(variable.Parent(), func(instr ssa.Instruction) bool {
		deferred, ok := instr.(*ssa.Defer)
		if !ok {
			return false
		}
		for fn := store.Parent(); fn != nil; fn = fn.Parent() {
			if fn == inspect.LiteralOf(deferred.Call.Value) {
				return true
			}
		}
		return false
	})
}

// actsSurely reports whether a run of fn surely has an effect.
func actsSurely(c *inspect.Checker, fn *ssa.Function, depth int) bool {
	return depth > 0 && engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if !hasUse(c, instr, func(ssa.Value) bool { return false }, true, depth) {
			return false
		}
		open, found := c.Outcomes().WayTo(nil, instr, nil, nil)
		return found && open == nil
	})
}

// comesFrom reports whether the function calculates x from v, also through a variable that a store fills.
func comesFrom(x, v ssa.Value) bool {
	seen := make(map[ssa.Value]bool)
	var visit func(part ssa.Value) bool
	visit = func(part ssa.Value) bool {
		return inspect.DependsOn(part, func(part ssa.Value) bool {
			if part == v {
				return true
			}
			variable, ok := part.(*ssa.Alloc)
			if !ok || seen[part] {
				return false
			}
			seen[part] = true
			return slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
				switch ref := ref.(type) {
				case *ssa.Store:
					return ref.Addr == part && visit(ref.Val)
				case *ssa.IndexAddr: // an element of the list for a variadic parameter
					return slices.ContainsFunc(*ref.Referrers(), func(use ssa.Instruction) bool {
						store, ok := use.(*ssa.Store)
						return ok && store.Addr == ref && visit(store.Val)
					})
				}
				return false
			})
		})
	}
	return visit(x)
}

// isNilTest reports whether cond compares a value for which from is true with nil. The deferred call always gets nil, and it must get the
// error, so each result shows the defect.
func isNilTest(cond ssa.Value, from func(ssa.Value) bool) bool {
	cond, _ = engine.PeelNot(cond, true)
	test, ok := cond.(*ssa.BinOp)
	return ok && (test.Op == token.EQL || test.Op == token.NEQ) && engine.IsNilConst(test.Y) && inspect.IsError(test.X.Type()) && from(test.X)
}

// returnedVariable returns the variable that a return statement gives as the result i, or nil.
func returnedVariable(c *inspect.Checker, ret *ssa.Return, i int) (variable types.Object) {
	ast.Inspect(c.Prog.SyntaxOf(ret.Parent()), func(n ast.Node) bool {
		if statement, ok := n.(*ast.ReturnStmt); ok && statement.Return == ret.Pos() && i < len(statement.Results) {
			if id, ok := ast.Unparen(statement.Results[i]).(*ast.Ident); ok {
				variable = c.Pass.TypesInfo.Uses[id]
			}
		}
		return variable == nil
	})
	return variable
}

// isFailure reports whether the error v is surely not nil at ret: the code makes it there, or examined it before.
func isFailure(c *inspect.Checker, v ssa.Value, ret *ssa.Return) bool {
	if isMadeError(v) || isFixedError(c, v) {
		return true
	}
	failed := false
	engine.Conditions(ret, func(branch *ssa.If, holds bool) {
		if test, ok := branch.Cond.(*ssa.BinOp); ok && (test.Op == token.NEQ) == holds && (test.Op == token.NEQ || test.Op == token.EQL) &&
			engine.IsNilConst(test.Y) && inspect.SameError(test.X, v) {
			failed = true
		}
	})
	return failed
}

// isMadeError reports whether v is an error that the code makes, so it is not nil.
func isMadeError(v ssa.Value) bool { return inspect.IsNewError(v) || inspect.IsDefinitelyNonNil(v) }

// isFixedError reports whether v is a package variable that always has an error, such as var errClosed = errors.New("closed"). By
// convention, other packages do not change a variable with a name such as ErrClosed.
func isFixedError(c *inspect.Checker, v ssa.Value) bool {
	global := engine.ErrorGlobal(v)
	if global == nil {
		return false
	}
	isSentinel := engine.SentinelError(v) != nil
	if global.Pkg != v.Parent().Pkg {
		return isSentinel
	}
	values, known := c.Prog.ValuesOf(v)
	return (known || isSentinel) && !slices.ContainsFunc(values, func(value ssa.Value) bool { return !isMadeError(value) })
}
