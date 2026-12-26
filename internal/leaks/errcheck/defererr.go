package errcheck

import (
	"fmt"
	"go/token"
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
		again := c.Prog.InLoop(deferred)
		stores := lostStores(variable, literal.Fn.(*ssa.Function).FreeVars[i], again)
		if len(stores) == 0 {
			continue
		}
		sure := slices.IndexFunc(stores, func(store *ssa.Store) bool { return !again && isSurelyLost(c, deferred, variable, store) })
		reportDeferredError(c, fn, deferred, variable, stores[max(sure, 0)], sure >= 0)
		return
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

// lostStores returns the assignments of an error to variable, by its name fv, that no code in the function literal reads. It ignores an assignment that always runs and does not depend on fv, such as
// err = file.Close(): often, the author ignores this error on purpose. again tells that a loop defers
// the literal more than one time, so that a later call can read the value.
func lostStores(variable *ssa.Alloc, fv *ssa.FreeVar, again bool) []*ssa.Store {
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
	return slices.DeleteFunc(stores, func(store *ssa.Store) bool {
		return engine.IsNilConst(store.Val) || extends(store.Val, fv) && returns(variable) || store.Block() == store.Parent().Blocks[0] && len(loads) == 0 ||
			slices.ContainsFunc(loads, func(load ssa.Instruction) bool { return engine.Reaches(store, load, inspect.Never, nil) })
	})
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

func reportDeferredError(c *inspect.Checker, fn *ssa.Function, deferred *ssa.Defer, variable *ssa.Alloc, store *ssa.Store, sure bool) {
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
	f := c.Emit(fn, report.RuleDeferredError, store.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the caller does not get the error that a deferred function assigns",
		fmt.Sprintf("this deferred function assigns %s %s; %s", name, when, fix),
		[]report.Evidence{
			{Pos: variable.Pos(), Label: name + " is a local variable, not a named result"},
			{Pos: deferred.Pos(), Label: "the deferred function runs after the return statement or the panic"},
			{Pos: store.Pos(), Label: "no code reads this value", Kind: report.StepConflict},
		})
	if f != nil && sure {
		f.Confirm()
	}
}

// isSurelyLost reports whether a run exists in which the function gives its caller a nil error, then a call in the deferred
// function fails, and store is the only use of this failure. The caller cannot learn about it in a different way: the function
// itself made the object of the call, and the deferred function does nothing else after the failure.
func isSurelyLost(c *inspect.Checker, deferred *ssa.Defer, variable *ssa.Alloc, store *ssa.Store) bool {
	cause := causeOf(c, store.Val)
	if cause == nil || !cause.Block().Dominates(store.Block()) || !isOwn(cause, deferred.Parent()) || !onlySets(store, cause) {
		return false
	}
	if inspect.NilSince(errorOf(cause), store.Block()) != nil {
		return false
	}
	needsNil := false
	open, found := c.Outcomes().WayTo(nil, store, nil, func(branch *ssa.If, holds bool) bool {
		cond, holds := engine.PeelNot(branch.Cond, holds)
		test, ok := cond.(*ssa.BinOp)
		if !ok || !engine.IsNilConst(test.Y) || holds != (test.Op == token.EQL) {
			return false
		}
		load, ok := test.X.(*ssa.UnOp)
		if !ok || load.X != store.Addr || engine.MayPrecede(store, load, nil) {
			return false
		}
		needsNil = true
		return true
	})
	if !found || open != nil {
		return false
	}
	var successes []ssa.Instruction
	for _, b := range deferred.Parent().Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != deferred.Parent().Recover && givesOnlySuccess(ret) &&
			(!needsNil || isNilVariable(variable, deferred.Call.Value, ret)) {
			successes = append(successes, ret)
		}
	}
	return c.Outcomes().GetsToOne(deferred, successes, inspect.Never)
}

// causeOf returns the call that gives the error v, or an error that v contains, if the call can fail for a reason outside of the
// program. It returns nil if there is none.
func causeOf(c *inspect.Checker, v ssa.Value) *ssa.Call {
	v = engine.LastValue(v)
	if result, ok := v.(*ssa.Extract); ok {
		v = result.Tuple
	}
	switch x := v.(type) {
	case *ssa.ChangeInterface:
		return causeOf(c, x.X)
	case *ssa.Call:
		if c.Outcomes().CanFail(&x.Call) {
			return x
		}
		if !engine.SSAFuncIs(x.Call.StaticCallee(), "fmt.Errorf", "errors.Join") {
			return nil
		}
		for _, arg := range inspect.ArgsOf(&x.Call) {
			if cause := causeOf(c, arg); cause != nil {
				return cause
			}
		}
	}
	return nil
}

// errorOf returns the error that call gives: its last result.
func errorOf(call *ssa.Call) ssa.Value {
	if call.Call.Signature().Results().Len() == 1 {
		return call
	}
	for _, ref := range *call.Referrers() {
		if result, ok := ref.(*ssa.Extract); ok && inspect.IsError(result.Type()) {
			return result
		}
	}
	return call
}

// isOwn reports whether call uses only objects that a call in fn gave, and values that are no objects, such as the name of a
// file. The caller of fn can examine a different object after the failure.
func isOwn(call *ssa.Call, fn *ssa.Function) bool {
	args := call.Call.Args
	if call.Call.IsInvoke() {
		args = append([]ssa.Value{call.Call.Value}, args...)
	} else if call.Call.StaticCallee() == nil {
		return false
	}
	return !slices.ContainsFunc(args, func(arg ssa.Value) bool {
		if _, ok := arg.Type().Underlying().(*types.Basic); ok {
			return false
		}
		value := engine.Origin(arg)
		if result, ok := value.(*ssa.Extract); ok {
			value = result.Tuple
		}
		source, ok := value.(*ssa.Call)
		return !ok || source.Parent() != fn
	})
}

// onlySets reports whether the function does nothing after cause that other code can see, apart from store. It can make a
// different error.
func onlySets(store *ssa.Store, cause *ssa.Call) bool {
	return !engine.AnyInstr(store.Parent(), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Defer:
			return true
		case *ssa.Call:
			return engine.MayPrecede(cause, x, nil) && !onlyMakesError(&x.Call)
		case *ssa.Store:
			addr := x.Addr
			if element, ok := addr.(*ssa.IndexAddr); ok {
				addr = element.X
			}
			_, local := addr.(*ssa.Alloc)
			return x != store && !local && engine.MayPrecede(cause, x, nil)
		case *ssa.Go, *ssa.Panic, *ssa.Send, *ssa.Select, *ssa.MapUpdate, *ssa.MakeClosure:
			return engine.MayPrecede(cause, x, nil)
		}
		return false
	})
}

// givesOnlySuccess reports whether ret gives a nil error, and no object that the caller can examine to learn about a failure.
func givesOnlySuccess(ret *ssa.Return) bool {
	last := len(ret.Results) - 1
	for i, result := range ret.Results {
		if engine.IsNilConst(engine.ReturnedValue(ret, i)) && !changesLater(result) {
			continue
		}
		t := result.Type().Underlying()
		if list, ok := t.(*types.Slice); ok {
			t = list.Elem().Underlying()
		}
		if _, ok := t.(*types.Basic); !ok || i == last {
			return false
		}
	}
	return true
}

// isNilVariable reports whether variable, which only fn and literal use, is surely nil when ret runs: the function did not assign
// it before, or a condition shows this and the function does not assign it between the condition and ret.
func isNilVariable(variable *ssa.Alloc, literal ssa.Value, ret *ssa.Return) bool {
	var stores []ssa.Instruction // those that can run before ret
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if engine.MayPrecede(x, ret, nil) {
				stores = append(stores, x)
			}
		case *ssa.MakeClosure:
			if x != literal {
				return false
			}
		}
	}
	return len(stores) == 0 || slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		load, ok := ref.(*ssa.UnOp)
		return ok && engine.Dominates(load, ret) && inspect.NilSince(load, ret.Block()) != nil &&
			!slices.ContainsFunc(stores, func(store ssa.Instruction) bool { return engine.MayPrecede(load, store, nil) })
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
