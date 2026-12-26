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
// gets to such a statement after the defer statement. It returns nil if this is not certain, if the deferred function does not
// use its argument i, or if other code of the function possibly tells about an error or changes the variable.
func failingReturn(c *inspect.Checker, deferred *ssa.Defer, i int, variable *types.Var) *ssa.Return {
	fn := deferred.Parent()
	results := fn.Signature.Results()
	last := results.Len() - 1
	if last < 0 || !inspect.IsError(results.At(last).Type()) || !usesArgument(&deferred.Call, i) || isUsedElsewhere(fn, variable) {
		return nil
	}
	var failures []ssa.Instruction
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != fn.Recover &&
			(results.At(last) == variable || returnedVariable(c, ret, last) == variable) && isFailure(engine.ReturnedValue(ret, last), ret) {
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

// usesArgument reports whether the function of call uses its parameter for the argument i of the source. A function whose
// code is not known has a use for it.
func usesArgument(call *ssa.CallCommon, i int) bool {
	callee := inspect.LiteralOf(call.Value)
	if call.IsInvoke() || callee == nil || len(callee.Blocks) == 0 {
		return true
	}
	params := call.Signature().Params().Len()
	uses := parameterUses{}
	return uses.value(callee.Params[min(i, params-1)+len(callee.Params)-params], maxForwards)
}

// parameterUses looks for code that does more with a parameter than to give it to a function that does not use it. It has the
// values and the variables that the search already examined. If the search does not find such code, there is no proof.
type parameterUses map[ssa.Value]bool

func (seen parameterUses) value(v ssa.Value, depth int) bool {
	if depth == 0 || seen[v] {
		return false
	}
	seen[v] = true
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.ChangeType:
			return seen.value(x, depth)
		case *ssa.ChangeInterface:
			return seen.value(x, depth)
		case *ssa.MakeInterface:
			return seen.value(x, depth)
		case *ssa.Store:
			switch x.Addr.(type) {
			case *ssa.Alloc, *ssa.FreeVar: // a function literal uses the parameter
				return seen.variable(x.Addr, depth)
			}
			return true
		case ssa.CallInstruction:
			callee := inspect.LiteralOf(x.Common().Value)
			if x.Common().IsInvoke() || callee == nil || len(callee.Blocks) == 0 {
				return true
			}
			for i, arg := range x.Common().Args {
				if arg == v && seen.value(callee.Params[i], depth-1) {
					return true
				}
			}
			return false
		}
		return true
	})
}

func (seen parameterUses) variable(addr ssa.Value, depth int) bool {
	if depth == 0 || seen[addr] {
		return false
	}
	seen[addr] = true
	return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.UnOp:
			return seen.value(x, depth)
		case *ssa.MakeClosure:
			return seen.variable(x.Fn.(*ssa.Function).FreeVars[slices.Index(x.Bindings, addr)], depth-1)
		}
		return false
	})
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
