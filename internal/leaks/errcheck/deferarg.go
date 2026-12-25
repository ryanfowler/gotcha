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
			reportDeferredArgument(c, fn, deferred, id, later)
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

func reportDeferredArgument(c *inspect.Checker, fn *ssa.Function, deferred *ssa.Defer, id *ast.Ident, later token.Pos) {
	c.Emit(fn, report.RuleDeferredNilError, deferred.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a deferred call gets the error before the code assigns it",
		fmt.Sprintf("the defer statement gives the call the value that %s has now, which is always nil, so the call does not see the error from %s; put the call in a function literal, as in defer func() { ... }()", id.Name, c.At(later)),
		[]report.Evidence{
			{Pos: id.Pos(), Label: "the code reads " + id.Name + " here, and it is always nil", Kind: report.StepConflict},
			{Pos: later, Label: "the code assigns the error here"},
		})
}
