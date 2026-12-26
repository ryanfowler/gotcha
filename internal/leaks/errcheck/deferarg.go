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

// CheckDeferredArguments reports the deferred calls that get an error which is always nil at the defer
// statement, if the function can get an error later.
func CheckDeferredArguments(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || fn.Syntax() == nil {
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
	statement := deferStatement(fn.Syntax(), deferred.Pos())
	if statement == nil {
		return
	}
	for i, arg := range statement.Call.Args {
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
		if later := laterError(c, deferred, statement, variable); later.IsValid() {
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

// sourceArgument returns the value of the argument with the index i in the source of a call, or nil. The
// source does not have the receiver, and it can have many arguments for the last parameter.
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
	changes := inspect.ChangesOf(variable)
	return !slices.ContainsFunc(load.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			return changes(instr) && engine.MayPrecede(instr, load, nil)
		})
	})
}

// laterError returns the position of the first code after a defer statement that gives variable a new
// value, which is not nil. It returns token.NoPos if there is no such code. It ignores the code of function
// literals, because it is not certain that they run.
func laterError(c *inspect.Checker, deferred *ssa.Defer, statement *ast.DeferStmt, variable *types.Var) token.Pos {
	function, later := deferred.Parent().Syntax(), token.NoPos
	ast.Inspect(function, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok && n != function {
			return false
		}
		assign, ok := n.(*ast.AssignStmt)
		if !ok || assign.Pos() < statement.End() || later.IsValid() {
			return !later.IsValid()
		}
		for i, left := range assign.Lhs {
			id, ok := left.(*ast.Ident)
			if !ok || c.Pass.TypesInfo.ObjectOf(id) != variable {
				continue
			}
			if (len(assign.Rhs) != len(assign.Lhs) || !c.Pass.TypesInfo.Types[assign.Rhs[i]].IsNil()) && runsAfter(assign, deferred) {
				later = assign.Pos()
			}
		}
		return true
	})
	return later
}

// runsAfter reports whether code of the statement n can run after instr in the same call of the function.
func runsAfter(n ast.Node, instr ssa.Instruction) bool {
	return slices.ContainsFunc(instr.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(other ssa.Instruction) bool {
			return n.Pos() <= other.Pos() && other.Pos() < n.End() && engine.Reaches(instr, other, inspect.Never, nil)
		})
	})
}

func reportDeferredArgument(c *inspect.Checker, fn *ssa.Function, deferred *ssa.Defer, id *ast.Ident, later token.Pos, failure *ssa.Return) {
	evidence := []report.Evidence{
		{Pos: id.Pos(), Label: "the code reads " + id.Name + " here, and it is always nil", Kind: report.StepConflict},
		{Pos: later, Label: "the code assigns the error here"},
	}
	if failure != nil {
		evidence = append(evidence, report.Evidence{Pos: failure.Pos(), Label: "the function gives an error at a return statement such as this one, and the deferred call does not see it"})
	}
	f := c.Emit(fn, report.RuleDeferredNilError, deferred.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a deferred call gets the error before the code assigns it",
		fmt.Sprintf("the defer statement gives the call the value that %s has now, which is always nil, so the call does not see the error from %s; put the call in a function literal, as in defer func() { ... }()", id.Name, c.At(later)),
		evidence)
	if f != nil && failure != nil {
		f.Confirm()
	}
}

// failingReturn returns the first return statement that gives variable to the caller as an error that is not nil, if a run surely
// gets to such a statement after the defer statement. It returns nil if this is not certain, or if the deferred function does not
// use its argument i.
func failingReturn(c *inspect.Checker, deferred *ssa.Defer, i int, variable *types.Var) *ssa.Return {
	fn := deferred.Parent()
	results := fn.Signature.Results()
	last := results.Len() - 1
	if last < 0 || !inspect.IsError(results.At(last).Type()) || !usesParameter(&deferred.Call, i) {
		return nil
	}
	// The code can also call the function itself before it returns the error.
	again := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && engine.Origin(call.Call.Value) == engine.Origin(deferred.Call.Value)
	}
	var failures []ssa.Instruction
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover || results.At(last) != variable && returnedVariable(c, ret, last) != variable {
			continue
		}
		if isFailure(engine.ReturnedValue(ret, last), ret) {
			failures = append(failures, ret)
		}
	}
	if !c.Outcomes().GetsToOne(deferred, failures, again) {
		return nil
	}
	return slices.MinFunc(failures, func(a, b ssa.Instruction) int { return cmp.Compare(a.Pos(), b.Pos()) }).(*ssa.Return)
}

// usesParameter reports whether the function of call uses its parameter for the argument i of the source. A function whose
// code is not known has a use for it.
func usesParameter(call *ssa.CallCommon, i int) bool {
	callee := call.StaticCallee()
	if callee == nil || len(callee.Blocks) == 0 {
		return true
	}
	i = min(i, call.Signature().Params().Len()-1) + len(callee.Params) - call.Signature().Params().Len()
	return slices.ContainsFunc(*callee.Params[i].Referrers(), func(ref ssa.Instruction) bool { _, ok := ref.(*ssa.DebugRef); return !ok })
}

// returnedVariable returns the variable that a return statement gives as the result i, or nil.
func returnedVariable(c *inspect.Checker, ret *ssa.Return, i int) (variable types.Object) {
	ast.Inspect(ret.Parent().Syntax(), func(n ast.Node) bool {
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
func isFailure(v ssa.Value, ret *ssa.Return) bool {
	if inspect.IsNewError(v) || inspect.IsDefinitelyNonNil(v) {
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
