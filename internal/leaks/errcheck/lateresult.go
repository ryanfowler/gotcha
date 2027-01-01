package errcheck

import (
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// A deferred call can change a named result after the return statement sets it:
//
//	func load(name string) (c *config, err error) {
//		defer func() {
//			if c == nil && err == nil {
//				err = errMissing
//			}
//		}()
//		...
//		return nil, nil // the caller gets errMissing
//
// The search follows the two results, from the return statement back to the start of the function. In this direction, it finds the defer
// statements of a run in the order in which the deferred calls run.

// A deferred call that panics stops before its next change. The other deferred calls then run, and the function returns if one of them
// recovers. Thus the search also follows the panics.

// lateStates is a set of states. Each state has the bits below, and the set has the bit s if the state s is possible.
type lateStates uint16

const (
	valueNil  = iota // the value of the function is nil
	errorNil         // the error of the function is nil
	panicking        // a panic is in progress
	recovered        // the last call of recover gave a value
	stateBits
)

// where returns the states in which the given bit is on, or is off.
func (s lateStates) where(bit int, on bool) lateStates {
	out := lateStates(0)
	for state := range 1 << stateBits {
		if s&(1<<state) != 0 && (state>>bit&1 == 1) == on {
			out |= 1 << state
		}
	}
	return out
}

// set returns the states after the given bit changes to on or off.
func (s lateStates) set(bit int, on bool) lateStates {
	out := lateStates(0)
	for state := range 1 << stateBits {
		if s&(1<<state) == 0 {
			continue
		}
		if on {
			out |= 1 << (state | 1<<bit)
		} else {
			out |= 1 << (state &^ (1 << bit))
		}
	}
	return out
}

// unknown returns the states after the given bit possibly changes.
func (s lateStates) unknown(bit int) lateStates { return s.set(bit, true) | s.set(bit, false) }

const (
	// maxLateCalls is the largest number of calls, each inside of the one before, that the search follows.
	maxLateCalls = 4
	// maxLateBodies is the largest number of functions that one search examines. It counts a function again for each call.
	maxLateBodies = 100
)

// lateResults examines the changes of the results of a function after a return statement.
type lateResults struct {
	outcomes *outcome.Results
	// variables has the variable of the value and the one of the error. It has nil for a result that no deferred call can change.
	variables [2]*ssa.Alloc
	// shared tells that code which the search does not follow can have the address of the variable.
	shared [2]bool
	bodies int // the number of functions that the search examined
}

// staysNil reports whether a run possibly gives nil and no error at ret, although ret sets both results to nil before the deferred calls.
// If the search does not know a change, the answer is true.
func staysNil(outcomes *outcome.Results, ret *ssa.Return) bool {
	l := &lateResults{outcomes: outcomes}
	for i, result := range []ssa.Value{ret.Results[0], ret.Results[len(ret.Results)-1]} {
		if load, ok := result.(*ssa.UnOp); ok && load.Op == token.MUL {
			if variable, ok := load.X.(*ssa.Alloc); ok {
				l.variables[i], l.shared[i] = variable, hasOtherUser(variable, make(map[ssa.Value]bool))
			}
		}
	}
	if l.variables == [2]*ssa.Alloc{} {
		return true
	}
	start := lateStates(1 << (1<<valueNil | 1<<errorNil))
	after := l.afterDeferred(ret, nil, start, 0)
	return after.where(panicking, false).where(valueNil, true).where(errorNil, true) != 0
}

// hasOtherUser reports whether code that lateResults does not follow possibly has the address addr: the code keeps it, or gives it to a function
// that is not known.
func hasOtherUser(addr ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[addr] {
		return false
	}
	seen[addr] = true
	return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.UnOp:
			return false
		case *ssa.Store:
			return x.Val == addr
		case *ssa.MakeClosure:
			isCalled := !slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
				if _, ok := use.(*ssa.DebugRef); ok {
					return false
				}
				common := followedCall(use)
				return common == nil || common.Value != x || slices.Contains(common.Args, ssa.Value(x))
			})
			return !isCalled || hasOtherUser(x.Fn.(*ssa.Function).FreeVars[slices.Index(x.Bindings, addr)], seen)
		}
		common := followedCall(ref)
		if common == nil {
			return true
		}
		fn := common.StaticCallee()
		if fn == nil || len(fn.Blocks) == 0 {
			return true
		}
		for i, arg := range common.Args {
			if arg == addr && hasOtherUser(fn.Params[i], seen) {
				return true
			}
		}
		return false
	})
}

// followedCall returns the call of a call or defer statement, or nil. The call of a go statement runs at an unknown time.
func followedCall(instr ssa.Instruction) *ssa.CallCommon {
	switch x := instr.(type) {
	case *ssa.Call:
		return &x.Call
	case *ssa.Defer:
		return &x.Call
	}
	return nil
}

// lateArgs has the index of the result whose address a parameter has.
type lateArgs map[*ssa.Parameter]int

// resultAt returns the index of the result with the address addr. ok is false if addr is a different address, or is not known.
func (l *lateResults) resultAt(addr ssa.Value, args lateArgs) (i int, ok bool) {
	switch x := engine.Origin(addr).(type) {
	case *ssa.Parameter:
		i, ok = args[x]
		return i, ok
	case *ssa.Alloc:
		i = slices.Index(l.variables[:], x)
		return i, i >= 0
	}
	return 0, false
}

// afterDeferred returns the states after the deferred calls of a function that ends at the instruction end: a return statement, or a panic.
// A run with a panic in progress after them does not return.
func (l *lateResults) afterDeferred(end ssa.Instruction, args lateArgs, before lateStates, depth int) (after lateStates) {
	start := end.Parent().Blocks[0]
	seen := make(map[*ssa.BasicBlock]lateStates)
	var visit func(b *ssa.BasicBlock, instrs []ssa.Instruction, states lateStates)
	visit = func(b *ssa.BasicBlock, instrs []ssa.Instruction, states lateStates) {
		engine.Work(b.Parent(), len(instrs))
		for _, instr := range slices.Backward(instrs) {
			if deferred, ok := instr.(*ssa.Defer); ok {
				returns, panics := l.afterCall(deferred, args, states, depth)
				states = returns | panics.set(panicking, true)
			}
		}
		if b == start {
			after |= states
		}
		for _, pred := range b.Preds {
			if next := states &^ seen[pred]; next != 0 {
				seen[pred] |= next
				visit(pred, pred.Instrs, next)
			}
		}
	}
	b := end.Block()
	visit(b, b.Instrs[:slices.Index(b.Instrs, end)], before)
	return after
}

// afterCall returns the states after a call or a deferred call that returns, and those of a call that panics.
func (l *lateResults) afterCall(instr ssa.CallInstruction, args lateArgs, before lateStates, depth int) (returns, panics lateStates) {
	call := instr.Common()
	_, isDeferred := instr.(*ssa.Defer)
	var fn *ssa.Function
	captures := false
	switch x := engine.Origin(call.Value).(type) {
	case *ssa.Builtin:
		switch x.Name() {
		case "recover":
			if isDeferred {
				return before, 0 // a defer statement of recover itself does not stop a panic
			}
			return before.set(recovered, false), 0 // see afterBody for a call that recovers
		case "panic":
			return 0, before // only a defer statement has such a call; see canPanic for the other ones
		case "append", "cap", "clear", "complex", "copy", "imag", "len", "max", "min", "print", "println", "real":
			return before, 0
		}
		return before, before // such as close for a closed channel, and delete for a key without a comparison
	case *ssa.Function:
		fn = x
	case *ssa.MakeClosure:
		fn, captures = x.Fn.(*ssa.Function), true
	}
	isKnown := fn != nil && len(fn.Blocks) > 0 && len(fn.Params) == len(call.Args) && depth < maxLateCalls && l.bodies < maxLateBodies
	// A function literal can use the parameters of the function around it.
	inner := make(lateArgs)
	if captures {
		maps.Copy(inner, args)
	}
	after, gets := before, false
	for i, arg := range call.Args {
		if result, ok := l.resultAt(arg, args); ok {
			gets = true
			after = after.unknown(result)
			if isKnown {
				inner[fn.Params[i]] = result
			}
		} else if isKnown {
			delete(inner, fn.Params[i])
		}
	}
	// A deferred function can recover.
	if isKnown && (gets || captures || isDeferred) {
		return l.afterBody(fn, inner, before, depth+1, isDeferred)
	}
	after = l.afterUnknown(after)
	if captures {
		for i, variable := range l.variables {
			if variable != nil {
				after = after.unknown(i) // the function literal possibly has the variable
			}
		}
	}
	isStandard := fn != nil && fn.Pkg != nil && engine.IsStdlibPkg(fn.Pkg.Pkg.Path())
	if isDeferred {
		if !isStandard {
			after |= after.where(panicking, true).set(panicking, false)
		}
		return after, after
	}
	if isStandard && !l.outcomes.Unwinds(instr) {
		return after, 0
	}
	return after, after
}

// afterUnknown returns the states after code that the search does not follow.
func (l *lateResults) afterUnknown(states lateStates) lateStates {
	for i, variable := range l.variables {
		if variable != nil && l.shared[i] {
			states = states.unknown(i)
		}
	}
	return states
}

// afterBody returns the states when fn returns, if it starts with one of the given states, and the states when it panics. A run that does
// neither has no state. Only a deferred function can recover.
func (l *lateResults) afterBody(fn *ssa.Function, args lateArgs, before lateStates, depth int, isDeferred bool) (returns, panics lateStates) {
	l.bodies++
	// end adds the states after the deferred calls of fn. These calls do not see a panic that was in progress before fn.
	end := func(at ssa.Instruction, states lateStates, isPanic bool) {
		for _, outer := range []bool{true, false} {
			if from := states.where(panicking, outer); from != 0 {
				after := l.afterDeferred(at, args, from.set(panicking, isPanic), depth)
				returns |= after.where(panicking, false).set(panicking, outer)
				panics |= after.where(panicking, true)
			}
		}
	}
	seen := make(map[*ssa.BasicBlock]lateStates)
	var visit func(b *ssa.BasicBlock, states lateStates)
	visit = func(b *ssa.BasicBlock, states lateStates) {
		if states &^= seen[b]; states == 0 {
			return
		}
		seen[b] |= states
		engine.Work(fn, len(b.Instrs))
		for _, instr := range b.Instrs {
			if l.canPanic(instr, args) {
				end(instr, states, true)
			}
			switch x := instr.(type) {
			case *ssa.Store:
				states = l.afterStore(x, args, states)
			case *ssa.Call:
				if isDeferred && isRecover(x) {
					states = states.where(panicking, true).set(panicking, false).set(recovered, true) |
						states.where(panicking, false).set(recovered, false)
					continue
				}
				after, aborted := l.afterCall(x, args, states, depth)
				if states = after; aborted != 0 {
					end(x, aborted, true)
				}
			case *ssa.Return:
				end(x, states, false)
			case *ssa.If:
				if bit, step, ok := l.test(x, args); ok {
					visit(b.Succs[step], states.where(bit, true))
					visit(b.Succs[1-step], states.where(bit, false))
					return
				}
			}
		}
		for _, next := range b.Succs {
			visit(next, states)
		}
	}
	visit(fn.Blocks[0], before)
	return returns, panics
}

// isRecover reports whether call is a call of the function recover.
func isRecover(call *ssa.Call) bool {
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	return ok && builtin.Name() == "recover"
}

// canPanic reports whether instr possibly panics. It is false for a call; see afterCall.
func (l *lateResults) canPanic(instr ssa.Instruction, args lateArgs) bool {
	// isObject reports whether the pointer v is surely not nil.
	isObject := func(v ssa.Value) bool {
		if _, ok := l.resultAt(v, args); ok {
			return true
		}
		for _, v := range []ssa.Value{v, engine.Origin(v)} {
			switch v.(type) {
			case *ssa.Alloc, *ssa.Global, *ssa.FreeVar, *ssa.FieldAddr, *ssa.IndexAddr:
				return true
			}
		}
		return false
	}
	switch x := instr.(type) {
	case *ssa.Panic:
		return l.outcomes.Unwinds(x)
	case *ssa.UnOp:
		return x.Op == token.MUL && !isObject(x.X)
	case *ssa.Store:
		return !isObject(x.Addr)
	case *ssa.FieldAddr:
		return !isObject(x.X)
	case *ssa.TypeAssert:
		return !x.CommaOk
	case *ssa.BinOp:
		// A comparison of two interfaces can also panic, but not one with nil.
		switch x.Op {
		case token.QUO, token.REM:
			return inspect.IsBasic(x.Type(), types.IsInteger)
		case token.EQL, token.NEQ:
			return types.IsInterface(x.X.Type()) && !engine.IsNilConst(x.X) && !engine.IsNilConst(x.Y)
		}
		return false
	case *ssa.IndexAddr:
		_, isConst := x.Index.(*ssa.Const)
		_, isNew := x.X.(*ssa.Alloc) // the list of arguments of a call
		return !isConst || !isNew
	case *ssa.Slice:
		_, isNew := x.X.(*ssa.Alloc)
		return !isNew || x.Low != nil || x.High != nil
	case *ssa.Index, *ssa.MapUpdate, *ssa.Send, *ssa.MakeSlice, *ssa.SliceToArrayPointer, *ssa.Select:
		return true
	case *ssa.Lookup:
		return true // a key can have a type without a comparison
	}
	return false
}

func (l *lateResults) afterStore(store *ssa.Store, args lateArgs, states lateStates) lateStates {
	i, ok := l.resultAt(store.Addr, args)
	if !ok {
		switch engine.Origin(store.Addr).(type) {
		case *ssa.Alloc, *ssa.Global, *ssa.FieldAddr, *ssa.IndexAddr:
			return states // a different variable
		}
		return l.afterUnknown(states)
	}
	if from, ok := l.loaded(store.Val, store, args); ok {
		return states.where(from, true).set(i, true) | states.where(from, false).set(i, false)
	}
	switch {
	case engine.IsNilConst(store.Val):
		return states.set(i, true)
	case inspect.IsDefinitelyNonNil(store.Val), inspect.IsError(store.Val.Type()) && l.outcomes.NeverNil(store.Val, store):
		return states.set(i, false)
	}
	return states.unknown(i)
}

// test returns the bit of the states that branch examines, and the step of the function if the bit is on: a comparison of a result, or of the
// value of recover, with nil.
func (l *lateResults) test(branch *ssa.If, args lateArgs) (bit, step int, ok bool) {
	cond, holds := engine.PeelNot(branch.Cond, true)
	test, ok := cond.(*ssa.BinOp)
	if !ok || test.Op != token.EQL && test.Op != token.NEQ {
		return 0, 0, false
	}
	v := test.X
	if engine.IsNilConst(v) {
		v = test.Y
	} else if !engine.IsNilConst(test.Y) {
		return 0, 0, false
	}
	isNilFirst := holds == (test.Op == token.EQL)
	if call, isCall := v.(*ssa.Call); isCall && isRecover(call) && isUnchanged(call, branch) {
		bit, ok, isNilFirst = recovered, true, !isNilFirst
	} else {
		bit, ok = l.loaded(v, branch, args)
	}
	if !isNilFirst {
		step = 1
	}
	return bit, step, ok
}

// loaded returns the index of the result that v has, if this result surely has the same value at the instruction at.
func (l *lateResults) loaded(v ssa.Value, at ssa.Instruction, args lateArgs) (i int, ok bool) {
	load, isLoad := v.(*ssa.UnOp)
	if !isLoad || load.Op != token.MUL || !isUnchanged(load, at) {
		return 0, false
	}
	return l.resultAt(load.X, args)
}

// isUnchanged reports whether the two instructions are in one block, and no store or call is between them.
func isUnchanged(from, to ssa.Instruction) bool {
	if from.Block() != to.Block() {
		return false
	}
	instrs := to.Block().Instrs
	return !slices.ContainsFunc(instrs[slices.Index(instrs, from)+1:slices.Index(instrs, to)], func(instr ssa.Instruction) bool {
		switch instr.(type) {
		case *ssa.Store, *ssa.Call:
			return true
		}
		return false
	})
}
