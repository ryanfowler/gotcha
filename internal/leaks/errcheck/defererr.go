package errcheck

import (
	"fmt"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A return statement gives the results their values before the deferred calls run. A deferred
// call can then change only a named result. The caller does not get the new value of a different
// variable:
//
//	func load() error { // (err error) is correct
//		var err error
//		defer func() {
//			if r := recover(); r != nil {
//				err = fmt.Errorf("panic: %v", r) // lost: load returns nil after a panic
//			}
//		}()

// CheckDeferredErrors reports the assignments of an error, in a deferred function literal, to a
// variable that no code reads after the assignment.
func CheckDeferredErrors(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		results := fn.Signature.Results()
		if c.Skip(fn.Pos()) || results.Len() == 0 || !inspect.IsError(results.At(results.Len()-1).Type()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if deferred, ok := instr.(*ssa.Defer); ok {
					checkDeferredError(c, fn, deferred)
				}
			}
		}
	}
}

func checkDeferredError(c *inspect.Checker, fn *ssa.Function, deferred *ssa.Defer) {
	literal, ok := deferred.Call.Value.(*ssa.MakeClosure)
	if !ok {
		return
	}
	for i, bound := range literal.Bindings {
		variable, ok := bound.(*ssa.Alloc)
		if !ok || !inspect.IsError(variable.Type().(*types.Pointer).Elem()) || isNamedResult(fn, variable) || !onlyReadBy(variable, literal) {
			continue
		}
		again := engine.Reaches(deferred, deferred, inspect.Never, nil)
		if store := lostStore(variable, literal.Fn.(*ssa.Function).FreeVars[i], again); store != nil {
			reportDeferredError(c, fn, deferred, variable, store)
			return
		}
	}
}

// isNamedResult reports whether variable is a named result of fn.
func isNamedResult(fn *ssa.Function, variable *ssa.Alloc) bool {
	results := fn.Signature.Results()
	for i := range results.Len() {
		if results.At(i).Pos() == variable.Pos() {
			return true
		}
	}
	return false
}

// onlyReadBy reports whether no other code than the function that declares variable, and literal,
// can read it. The function itself does not read it after the deferred calls.
func onlyReadBy(variable *ssa.Alloc, literal *ssa.MakeClosure) bool {
	return !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
			return false
		case *ssa.Store:
			return x.Addr != variable
		case *ssa.MakeClosure:
			if x == literal {
				return false
			}
			i := slices.Index(x.Bindings, ssa.Value(variable))
			return !onlyStores(x.Fn.(*ssa.Function).FreeVars[i])
		}
		return true
	})
}

// onlyStores reports whether a function literal only assigns the variable fv.
func onlyStores(fv *ssa.FreeVar) bool {
	return !slices.ContainsFunc(*fv.Referrers(), func(ref ssa.Instruction) bool {
		store, ok := ref.(*ssa.Store)
		_, debug := ref.(*ssa.DebugRef)
		return !debug && (!ok || store.Addr != fv)
	})
}

// lostStore returns an assignment of an error to variable, by its name fv, that no code in the function literal reads,
// or nil. It ignores an assignment that always runs and does not depend on fv, such as
// err = file.Close(): often, the author ignores this error on purpose. again tells that a loop defers
// the literal more than one time, so that a later call can read the value.
func lostStore(variable *ssa.Alloc, fv *ssa.FreeVar, again bool) *ssa.Store {
	var stores []*ssa.Store
	var loads []ssa.Instruction
	for _, ref := range *fv.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			loads = append(loads, x)
		case *ssa.Store:
			if x.Addr != fv {
				return nil
			}
			stores = append(stores, x)
		default:
			return nil
		}
	}
	if again && len(loads) > 0 {
		return nil
	}
	i := slices.IndexFunc(stores, func(store *ssa.Store) bool {
		if engine.IsNilConst(store.Val) || extends(store.Val, fv) && returns(variable) || store.Block() == store.Parent().Blocks[0] && len(loads) == 0 {
			return false
		}
		return !slices.ContainsFunc(loads, func(load ssa.Instruction) bool { return engine.Reaches(store, load, inspect.Never, nil) })
	})
	if i < 0 {
		return nil
	}
	return stores[i]
}

// extends reports whether v is the result of multierror.Append for the variable fv. The function
// changes the error that the caller already has, if the code returned the variable:
//
//	return errs // later, the deferred function adds an error to the same object
func extends(v ssa.Value, fv *ssa.FreeVar) bool {
	if boxed, ok := v.(*ssa.MakeInterface); ok {
		v = boxed.X
	}
	call, ok := v.(*ssa.Call)
	if !ok || !engine.SSAFuncIs(call.Call.StaticCallee(), "github.com/hashicorp/go-multierror.Append") {
		return false
	}
	load, ok := call.Call.Args[0].(*ssa.UnOp)
	return ok && load.X == fv
}

// returns reports whether a return statement gives the value of variable.
func returns(variable *ssa.Alloc) bool {
	fn := variable.Parent()
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			return false
		}
		for i := range ret.Results {
			if load, ok := engine.ReturnedValue(ret, i).(*ssa.UnOp); ok && load.X == variable {
				return true
			}
		}
		return false
	})
}

func reportDeferredError(c *inspect.Checker, fn *ssa.Function, deferred *ssa.Defer, variable *ssa.Alloc, store *ssa.Store) {
	name := variable.Comment
	when := "after the function has set its results"
	if afterRecover(store) {
		when = "after a panic, and the function then returns a nil error"
	}
	fix := fmt.Sprintf("%s is not a named result, so the caller does not get this error; declare the result as (%s error)", name, name)
	results := fn.Signature.Results()
	if results.At(results.Len()-1).Name() == name {
		fix = fmt.Sprintf("this %s is an inner variable that hides the result with the same name, so the caller does not get this error; assign the result", name)
	}
	c.Emit(fn, report.RuleDeferredError, store.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the caller does not get the error that a deferred function assigns",
		fmt.Sprintf("this deferred function assigns %s %s; %s", name, when, fix),
		[]report.Evidence{
			{Pos: variable.Pos(), Label: name + " is a local variable, not a named result"},
			{Pos: deferred.Pos(), Label: "the deferred function runs after the return statement or the panic"},
			{Pos: store.Pos(), Label: "no code reads this value", Kind: report.StepConflict},
		})
}

// afterRecover reports whether store runs only if recover gave a value.
func afterRecover(store *ssa.Store) bool {
	found := false
	engine.Conditions(store, func(branch *ssa.If, _ bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if !ok {
			return
		}
		if call, ok := compare.X.(*ssa.Call); ok {
			builtin, ok := call.Call.Value.(*ssa.Builtin)
			found = found || ok && builtin.Name() == "recover"
		}
	})
	return found
}
