package outcome

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file knows that an ended context stays ended, and that the end of a context also ends its children. After an error of Err or of
// context.Cause, a later call then gives an error too:
//
//	if ctx.Err() == nil {
//		return nil
//	}
//	...
//	if ctx.Err() != nil { // always true
//
// This code does not compare the two contexts. For two different ones, the later call can give nil, but gotcha does not take this as sure.

// comesAfterEnd reports whether the call asks a context for its error at a place that a run possibly gets to only after the end of a context.
func (f *failures) comesAfterEnd(call *ssa.CallCommon) bool {
	f.endedOnce.Do(func() {
		f.ended = make(map[*ssa.CallCommon]bool)
		for _, fn := range f.r.prog.Funcs {
			engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
				if call, ok := instr.(*ssa.Call); ok && asksContext(&call.Call) && isAfterEnd(call) {
					f.ended[&call.Call] = true
				}
				return false
			})
		}
	})
	return f.ended[call]
}

func isAfterEnd(call *ssa.Call) (is bool) {
	engine.Conditions(call, func(branch *ssa.If, holds bool) {
		cond, holds := engine.PeelNot(branch.Cond, holds)
		if test, ok := errorTestOf(cond); ok {
			// An error that is not nil, or that is equal to a different one, shows the end.
			asked := callOf(lastValue(test.err))
			is = is || asked != nil && asksContext(&asked.Call) && (holds == (test.op == token.EQL)) != test.isNil
		} else if helper, ok := cond.(*ssa.Call); ok {
			is = is || onlyAsksContext(helper.Call.StaticCallee())
		}
	})
	return is || isCanceledBefore(call)
}

// asksContext reports whether the call is one of Err or context.Cause.
func asksContext(call *ssa.CallCommon) bool {
	if call.IsInvoke() {
		return call.Method.Name() == "Err" && engine.TypeIs(call.Value.Type(), "context.Context")
	}
	return engine.SSAFuncIs(call.StaticCallee(), "context.Cause")
}

// onlyAsksContext reports whether fn asks a context if it ended, and calls no other code: its result then tells about the end.
func onlyAsksContext(fn *ssa.Function) bool {
	if fn == nil || len(fn.Blocks) == 0 {
		return false
	}
	asks := false
	return !engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			return false
		}
		isAsk := asksContext(call.Common()) || call.Common().IsInvoke() && call.Common().Method.Name() == "Done"
		asks = asks || isAsk
		return !isAsk && !engine.SSAFuncIs(call.Common().StaticCallee(), "errors.Is")
	}) && asks
}

// isCanceledBefore reports whether each run to the call ran the cancel function of the context before.
func isCanceledBefore(call *ssa.Call) bool {
	ctx := call.Call.Value
	if !call.Call.IsInvoke() {
		ctx = call.Call.Args[0]
	}
	made, ok := engine.Origin(ctx).(*ssa.Extract)
	return ok && slices.ContainsFunc(*made.Tuple.Referrers(), func(ref ssa.Instruction) bool {
		cancel, ok := ref.(*ssa.Extract)
		return ok && cancel.Index == 1 && engine.AnyInstr(call.Parent(), func(instr ssa.Instruction) bool {
			end, ok := instr.(*ssa.Call)
			return ok && engine.Origin(end.Call.Value) == ssa.Value(cancel) && engine.Dominates(end, call)
		})
	})
}
