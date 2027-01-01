package engine

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// callMethodsDirectly gives each call of a method expression, such as
// (*S).Update(s), the same form as the ordinary call s.Update(). Thus no rule
// needs to know method expressions. For such a call, the SSA builder makes a
// function (a thunk) that calls the method.
//
// A call of a promoted method keeps its thunk, because the thunk also selects
// the embedded field. The same is true for a thunk that loads the receiver from
// a pointer, and for the method of an interface.
func callMethodsDirectly(fn *ssa.Function) {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok || call.Common().IsInvoke() {
				continue
			}
			common := call.Common()
			if thunk, ok := common.Value.(*ssa.Function); ok {
				if method := forwardedMethod(thunk); method != nil {
					common.Value = method
				}
			}
		}
	}
}

// forwardedMethod returns the method that gets exactly the arguments of thunk,
// or nil if fn is not such a thunk.
func forwardedMethod(fn *ssa.Function) *ssa.Function {
	if !strings.HasPrefix(fn.Synthetic, "thunk for ") || len(fn.Blocks) != 1 {
		return nil
	}
	// A thunk that changes its receiver does this before the call.
	call, ok := fn.Blocks[0].Instrs[0].(*ssa.Call)
	if !ok || call.Call.StaticCallee() == nil {
		return nil
	}
	sameArgs := slices.EqualFunc(call.Call.Args, fn.Params, func(arg ssa.Value, param *ssa.Parameter) bool { return arg == param })
	if !sameArgs {
		return nil
	}
	return call.Call.StaticCallee()
}
