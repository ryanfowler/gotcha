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

// lostStores returns the assignments of an error to variable, by its name fv, that no code in the function literal reads. It ignores
// an assignment that always runs and does not depend on fv, such as err = file.Close(): often, the author ignores this error on
// purpose. again tells that a loop defers the literal more than one time, so that a later call can read the value.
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
			onlyEndsReads(store.Val) || slices.ContainsFunc(loads, func(load ssa.Instruction) bool { return engine.Reaches(store, load, inspect.Never, nil) })
	})
}

// onlyEndsReads reports whether the error v only comes from the end of reads. The function already has the data, so this error changes nothing.
func onlyEndsReads(v ssa.Value) bool {
	ends := false
	for _, part := range partsOf(v) {
		call, ok := part.(*ssa.Call)
		if ok && endsRead(call) {
			ends = true
		} else if types.Implements(part.Type(), errorInterface) {
			return false
		}
	}
	return ends
}

// endsRead reports whether call closes something that the code can only read: a file of os.Open or of an fs.FS, or the body of a response.
func endsRead(call *ssa.Call) bool {
	method, on := inspect.MethodCall(&call.Call)
	if method != "Close" {
		return false
	}
	if load, ok := engine.Origin(on).(*ssa.UnOp); ok && inspect.IsResponseBody(load.X) {
		return true
	}
	opened := sourceOf(on)
	return engine.TypeIs(on.Type(), "io/fs.File") || opened != nil && engine.SSAFuncIs(opened.Call.StaticCallee(), "os.Open")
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
	if recoverBefore(store) != nil {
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
	if stopped := recoverBefore(store); stopped != nil {
		return losesPanic(c, deferred, store, stopped)
	}
	cause := causeOf(c, store.Val)
	if cause == nil || !cause.Block().Dominates(store.Block()) || !isOwn(cause, deferred.Parent()) || !onlySets(store, cause) ||
		isKnownElsewhere(cause, deferred) {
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
	if !selectsFailure(store.Parent()) {
		return c.Outcomes().GetsToOne(deferred, successes, inspect.Never)
	}
	return !engine.AnyInstr(deferred.Parent(), func(instr ssa.Instruction) bool {
		return releases(instr, cause) && isMethodOf(instr, cause) && engine.MayPrecede(instr, deferred, nil)
	}) && c.Outcomes().GetsToOne(deferred, successes, func(instr ssa.Instruction) bool { return releases(instr, cause) })
}

// selectsFailure reports whether the deferred function treats some failures in a different way. A function that already released the object
// then possibly knows which failure occurs:
//
//	if e := tx.Rollback(); e != nil && !errors.Is(e, sql.ErrTxDone) { ... } // after a Commit, the failure is always ErrTxDone
func selectsFailure(literal *ssa.Function) bool {
	return engine.AnyInstr(literal, func(instr ssa.Instruction) bool {
		branch, ok := instr.(*ssa.If)
		return ok && !isNilTest(branch.Cond, func(ssa.Value) bool { return true })
	})
}

// releases reports whether instr is a call that possibly releases an object, or removes a name, that cause uses.
func releases(instr ssa.Instruction, cause *ssa.Call) bool {
	call, ok := instr.(*ssa.Call)
	if !ok || !concerns(call, cause) {
		return false
	}
	callee := engine.CalleeOf(&call.Call)
	return !isStandard(callee) || callee.Signature().Recv() == nil || !slices.Contains(keepsOpen, callee.Name())
}

// isMethodOf reports whether instr calls a method of an object that cause uses.
func isMethodOf(instr ssa.Instruction, cause *ssa.Call) bool {
	call, ok := instr.(*ssa.Call)
	return ok && engine.CalleeOf(&call.Call) != nil && engine.CalleeOf(&call.Call).Signature().Recv() != nil &&
		slices.Contains(objectsOf(cause), objectsOf(call)[0])
}

// causeOf returns the call that gives the error v, or an error that v contains, if the call can fail for a reason outside of the
// program. It returns nil if there is none.
func causeOf(c *inspect.Checker, v ssa.Value) *ssa.Call {
	for _, part := range partsOf(v) {
		if call, ok := part.(*ssa.Call); ok && c.Outcomes().CanFail(&call.Call) {
			return call
		}
	}
	return nil
}

// partsOf returns the values that the error v consists of: the arguments of fmt.Errorf and errors.Join, or v. The part for a result of a call is the call.
func partsOf(v ssa.Value) []ssa.Value { return partsOfSeen(v, make(map[ssa.Value]bool)) }

// partsOfSeen is partsOf without the parts of the values in seen, which the search already followed.
func partsOfSeen(v ssa.Value, seen map[ssa.Value]bool) (parts []ssa.Value) {
	v = engine.LastValue(v)
	if result, ok := v.(*ssa.Extract); ok {
		v = result.Tuple
	}
	if change, ok := v.(*ssa.ChangeInterface); ok {
		return partsOfSeen(change.X, seen)
	}
	if seen[v] {
		return nil
	}
	seen[v] = true
	call, ok := v.(*ssa.Call)
	if !ok || !engine.SSAFuncIs(call.Call.StaticCallee(), "fmt.Errorf", "errors.Join") {
		return []ssa.Value{v}
	}
	for _, arg := range inspect.ArgsOf(&call.Call) {
		parts = append(parts, partsOfSeen(arg, seen)...)
	}
	return parts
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

// losesPanic reports whether the function gives a nil error after each panic of a function that its caller supplies, and has no
// other effect that tells about the panic. stopped is the call of recover, and store is the only use of its result. The author
// expects a panic, so a run of store exists. The error is the only result, and it has no name, so it is nil after a panic.
func losesPanic(c *inspect.Checker, deferred *ssa.Defer, store *ssa.Store, stopped *ssa.Call) bool {
	fn := deferred.Parent()
	results := fn.Signature.Results()
	if results.Len() != 1 || results.At(0).Name() != "" ||
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool { _, ok := instr.(*ssa.Defer); return ok && instr != deferred }) ||
		engine.AnyInstr(store.Parent(), func(instr ssa.Instruction) bool { return instr != stopped && instr != store && hasEffect(instr) }) {
		return false
	}
	open, found := c.Outcomes().WayTo(nil, store, nil, func(branch *ssa.If, holds bool) bool {
		test, panicked := testOfRecover(branch, holds)
		return test == stopped && panicked
	})
	if !found || open != nil {
		return false
	}
	var supplied []ssa.Instruction
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || call.Call.IsInvoke() || engine.CalleeOf(&call.Call) != nil || c.Prog.KnowsCallees(call) {
			return false
		}
		// An effect after the call does not occur after a panic, so its absence tells about the panic.
		if !engine.AnyInstr(fn, func(later ssa.Instruction) bool { return hasEffect(later) && engine.MayPrecede(call, later, nil) }) {
			supplied = append(supplied, call)
		}
		return false
	})
	return len(supplied) > 0 && c.Outcomes().GetsToOne(deferred, supplied, inspect.Never)
}

// isOwn reports whether call uses only objects that a call in fn gave, and values that are no objects, such as the name of a
// file. The caller of fn can examine a different object after the failure. The same is true for the call that gave an object: a
// function such as newWriter(status) can keep an object of the caller.
func isOwn(call *ssa.Call, fn *ssa.Function) bool {
	return isOwnSeen(call, fn, make(map[*ssa.Call]bool))
}

// isOwnSeen is isOwn. seen has the calls that the search already followed. They have only such objects, because the first different object
// ends the search.
func isOwnSeen(call *ssa.Call, fn *ssa.Function, seen map[*ssa.Call]bool) bool {
	if seen[call] {
		return true
	}
	seen[call] = true
	args := call.Call.Args
	if call.Call.IsInvoke() {
		args = append([]ssa.Value{call.Call.Value}, args...)
	} else if call.Call.StaticCallee() == nil {
		return false
	}
	return !slices.ContainsFunc(args, func(arg ssa.Value) bool {
		if _, ok := arg.Type().Underlying().(*types.Basic); ok || engine.IsNilConst(arg) {
			return false
		}
		source := sourceOf(arg)
		return source == nil || source.Parent() != fn || call.Parent() == fn && !engine.Dominates(source, call) || !isOwnSeen(source, fn, seen)
	})
}

// sourceOf returns the call that gives the value v, or nil.
func sourceOf(v ssa.Value) *ssa.Call {
	v = engine.Origin(v)
	if result, ok := v.(*ssa.Extract); ok {
		v = result.Tuple
	}
	call, _ := v.(*ssa.Call)
	return call
}

// isKnownElsewhere reports whether other code than the deferred function can learn about the failure of cause from an object that
// cause uses, or whether the function already examined the result of an earlier call of the same method. The failure of the second
// call of Close is then not important:
//
//	defer func() { err = errors.Join(err, f.Close()) }()
//	...
//	return f.Close()
func isKnownElsewhere(cause *ssa.Call, deferred *ssa.Defer) bool {
	args := cause.Call.Args
	if cause.Call.IsInvoke() {
		args = append([]ssa.Value{cause.Call.Value}, args...)
	}
	return slices.ContainsFunc(args, func(arg ssa.Value) bool {
		if _, ok := arg.Type().Underlying().(*types.Basic); ok || engine.IsNilConst(arg) {
			return false
		}
		uses := objectUses{engine.CalleeOf(&cause.Call), deferred.Call.Value, make(map[ssa.Value]bool)}
		return !uses.stayIn(engine.Origin(arg))
	})
}

// objectUses examines the uses of an object that the function literal gets, and whose method the literal calls. seen has the values
// that the search already examined.
type objectUses struct {
	method  *types.Func
	literal ssa.Value
	seen    map[ssa.Value]bool
}

// stayIn reports whether each use of the object v is a call that does not keep it, or the literal.
func (u objectUses) stayIn(v ssa.Value) bool {
	if u.seen[v] {
		return true
	}
	u.seen[v] = true
	return !slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
			return false
		case *ssa.MakeInterface:
			return !u.stayIn(x)
		case *ssa.ChangeInterface:
			return !u.stayIn(x)
		case *ssa.UnOp:
			_, variable := v.(*ssa.Alloc)
			return !variable || !u.stayIn(x)
		case *ssa.MakeClosure:
			return x != u.literal
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Alloc)
			return !ok || x.Val == v && !u.stayIn(variable)
		case *ssa.Call:
			return !u.returns(x, v)
		}
		return true
	})
}

// returns reports whether call does not keep the object v, and does not tell the function the result of the method. The methods of the
// program can keep their object, and so can many functions of the standard library, such as log.SetOutput and atomic.Pointer.Store.
func (u objectUses) returns(call *ssa.Call, v ssa.Value) bool {
	callee := engine.CalleeOf(&call.Call)
	if !isStandard(callee) {
		return false
	}
	if call.Call.IsInvoke() && call.Call.Value == v || !call.Call.IsInvoke() && callee.Signature().Recv() != nil && call.Call.Args[0] == v {
		return callee != u.method || len(*call.Referrers()) == 0
	}
	return callee.Signature().Recv() == nil && slices.Contains([]string{"io", "fmt"}, callee.Pkg().Path()) && givesNoObject(call.Call.Signature().Results())
}

// givesNoObject reports whether each of the results is an error, or a value such as a number.
func givesNoObject(results *types.Tuple) bool {
	for i := range results.Len() {
		if _, ok := results.At(i).Type().Underlying().(*types.Basic); !ok && !inspect.IsError(results.At(i).Type()) {
			return false
		}
	}
	return true
}

// onlySets reports whether the function does nothing after cause that other code can see, apart from store. It can make a
// different error.
func onlySets(store *ssa.Store, cause *ssa.Call) bool {
	return !engine.AnyInstr(store.Parent(), func(instr ssa.Instruction) bool {
		if _, ok := instr.(*ssa.Defer); ok {
			return true
		}
		return instr != store && hasEffect(instr) && engine.MayPrecede(cause, instr, nil)
	})
}

// hasEffect reports whether other code can see that instr ran. A call that only makes an error has no effect.
func hasEffect(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Call:
		return !onlyMakesError(&x.Call) && !engine.SSAFuncIs(x.Call.StaticCallee(), "runtime/debug.Stack")
	case *ssa.Store:
		addr := x.Addr
		if element, ok := addr.(*ssa.IndexAddr); ok {
			addr = element.X
		}
		_, local := addr.(*ssa.Alloc)
		return !local
	case *ssa.Defer, *ssa.Go, *ssa.Panic, *ssa.Send, *ssa.Select, *ssa.MapUpdate, *ssa.MakeClosure:
		return true
	}
	return false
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

// recoverBefore returns the call of recover that gave a value if store runs, or nil if there is none.
func recoverBefore(store *ssa.Store) *ssa.Call {
	var stopped *ssa.Call
	engine.Conditions(store, func(branch *ssa.If, holds bool) {
		if call, panicked := testOfRecover(branch, holds); panicked {
			stopped = call
		}
	})
	return stopped
}

// testOfRecover returns the call of recover whose result branch compares with nil, or nil. panicked tells that there was a panic if
// the condition has the result holds.
func testOfRecover(branch *ssa.If, holds bool) (call *ssa.Call, panicked bool) {
	cond, holds := engine.PeelNot(branch.Cond, holds)
	compare, ok := cond.(*ssa.BinOp)
	if !ok || !engine.IsNilConst(compare.Y) {
		return nil, false
	}
	call, ok = compare.X.(*ssa.Call)
	if !ok || !inspect.IsBuiltin(&call.Call, "recover") {
		return nil, false
	}
	return call, holds == (compare.Op == token.NEQ)
}
