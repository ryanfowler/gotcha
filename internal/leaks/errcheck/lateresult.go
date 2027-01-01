package errcheck

import (
	"go/token"
	"go/types"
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

// nilStates is a set of states of the two results. The state has bit 0 if the value is nil, and bit 1 if the error is nil. The set has the
// bit s if the state s is possible.
type nilStates uint8

const (
	bothNil   nilStates = 1 << 3
	anyStates nilStates = 1<<4 - 1
)

// where returns the states in which the result i is nil, or is not nil.
func (s nilStates) where(i int, isNil bool) nilStates {
	out := nilStates(0)
	for state := range 4 {
		if s&(1<<state) != 0 && (state>>i&1 == 1) == isNil {
			out |= 1 << state
		}
	}
	return out
}

// set returns the states after the result i gets a value that is nil, or is not nil.
func (s nilStates) set(i int, isNil bool) nilStates {
	out := nilStates(0)
	for state := range 4 {
		if s&(1<<state) == 0 {
			continue
		}
		if isNil {
			out |= 1 << (state | 1<<i)
		} else {
			out |= 1 << (state &^ (1 << i))
		}
	}
	return out
}

// maxLateCalls is the largest number of calls, each inside of the one before, that the search follows.
const maxLateCalls = 4

// lateResults examines the changes of the results of a function after a return statement.
type lateResults struct {
	outcomes *outcome.Results
	// variables has the variable of the value and the one of the error. It has nil for a result that no deferred call can change.
	variables [2]*ssa.Alloc
	// shared tells that code which the search does not follow can have the address of the variable.
	shared [2]bool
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
	return l.variables == [2]*ssa.Alloc{} || l.afterDeferred(ret, nil, bothNil, 0)&bothNil != 0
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

// afterDeferred returns the states after the deferred calls of a run that gets to ret with one of the given states.
func (l *lateResults) afterDeferred(ret *ssa.Return, args lateArgs, before nilStates, depth int) (after nilStates) {
	start := ret.Parent().Blocks[0]
	seen := make(map[*ssa.BasicBlock]nilStates)
	var visit func(b *ssa.BasicBlock, states nilStates)
	visit = func(b *ssa.BasicBlock, states nilStates) {
		if states &^= seen[b]; states == 0 {
			return
		}
		seen[b] |= states
		engine.Work(b.Parent(), len(b.Instrs))
		for _, instr := range slices.Backward(b.Instrs) {
			if deferred, ok := instr.(*ssa.Defer); ok {
				states = l.afterCall(&deferred.Call, args, states, depth)
			}
		}
		if b == start {
			after |= states
		}
		for _, pred := range b.Preds {
			visit(pred, states)
		}
	}
	visit(ret.Block(), before)
	return after
}

// afterCall returns the states after call.
func (l *lateResults) afterCall(call *ssa.CallCommon, args lateArgs, before nilStates, depth int) nilStates {
	var fn *ssa.Function
	captures := false
	switch x := engine.Origin(call.Value).(type) {
	case *ssa.Builtin:
		return before
	case *ssa.Function:
		fn = x
	case *ssa.MakeClosure:
		fn, captures = x.Fn.(*ssa.Function), true
	}
	isKnown := fn != nil && len(fn.Blocks) > 0 && len(fn.Params) == len(call.Args) && depth < maxLateCalls
	// A function literal can use the parameters of the function around it.
	inner := make(lateArgs)
	if captures {
		for p, i := range args {
			inner[p] = i
		}
	}
	after, gets := before, false
	for i, arg := range call.Args {
		if result, ok := l.resultAt(arg, args); ok {
			gets = true
			if isKnown {
				inner[fn.Params[i]] = result
			} else {
				after = after.set(result, true) | after.set(result, false)
			}
		} else if isKnown {
			delete(inner, fn.Params[i])
		}
	}
	if isKnown && (gets || captures) {
		return l.afterBody(fn, inner, before, depth+1)
	}
	return l.afterUnknown(after, nil)
}

// afterUnknown returns the states after code that is not known. If typ is not nil, the code stores only to an address of this type.
func (l *lateResults) afterUnknown(states nilStates, typ types.Type) nilStates {
	for i, variable := range l.variables {
		if variable != nil && l.shared[i] && (typ == nil || types.Identical(typ, variable.Type())) {
			states |= states.set(i, true) | states.set(i, false)
		}
	}
	return states
}

// afterBody returns the states when fn returns, if it starts with one of the given states. A run that does not return has no state.
func (l *lateResults) afterBody(fn *ssa.Function, args lateArgs, before nilStates, depth int) (after nilStates) {
	seen := make(map[*ssa.BasicBlock]nilStates)
	var visit func(b *ssa.BasicBlock, states nilStates)
	visit = func(b *ssa.BasicBlock, states nilStates) {
		if states &^= seen[b]; states == 0 {
			return
		}
		seen[b] |= states
		engine.Work(fn, len(b.Instrs))
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				states = l.afterStore(x, args, states)
			case *ssa.Call:
				states = l.afterCall(&x.Call, args, states, depth)
			case *ssa.Return:
				after |= l.afterDeferred(x, args, states, depth)
			case *ssa.If:
				if i, nilStep, ok := l.nilTest(x, args); ok {
					visit(b.Succs[nilStep], states.where(i, true))
					visit(b.Succs[1-nilStep], states.where(i, false))
					return
				}
			}
		}
		for _, next := range b.Succs {
			visit(next, states)
		}
	}
	visit(fn.Blocks[0], before)
	return after
}

func (l *lateResults) afterStore(store *ssa.Store, args lateArgs, states nilStates) nilStates {
	i, ok := l.resultAt(store.Addr, args)
	if !ok {
		return l.afterUnknown(states, store.Addr.Type())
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
	return states.set(i, true) | states.set(i, false)
}

// nilTest returns the result that branch compares with nil, and the step of the function if the result is nil.
func (l *lateResults) nilTest(branch *ssa.If, args lateArgs) (i, nilStep int, ok bool) {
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
	if i, ok = l.loaded(v, branch, args); ok && holds != (test.Op == token.EQL) {
		nilStep = 1
	}
	return i, nilStep, ok
}

// loaded returns the index of the result that v has, if this result surely has the same value at the instruction at.
func (l *lateResults) loaded(v ssa.Value, at ssa.Instruction, args lateArgs) (i int, ok bool) {
	load, isLoad := v.(*ssa.UnOp)
	if !isLoad || load.Op != token.MUL || load.Block() != at.Block() {
		return 0, false
	}
	instrs := at.Block().Instrs
	between := instrs[slices.Index(instrs, ssa.Instruction(load)):slices.Index(instrs, at)]
	if slices.ContainsFunc(between, func(instr ssa.Instruction) bool {
		switch instr.(type) {
		case *ssa.Store, *ssa.Call:
			return true
		}
		return false
	}) {
		return 0, false
	}
	return l.resultAt(load.X, args)
}
