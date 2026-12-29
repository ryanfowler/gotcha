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
//
// The later call can ask a different context. It then gives an error only if this context comes from the ended one.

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

func isAfterEnd(call *ssa.Call) bool {
	ctx := askedContext(&call.Call)
	return hasEnded(call, func(ended ssa.Value) bool { return endsWith(ctx, ended) }) || isCanceledBefore(call, ctx)
}

// hasEnded reports whether a run gets to instr only after the end of a context for which is reports true.
func hasEnded(instr ssa.Instruction, is func(ctx ssa.Value) bool) (ended bool) {
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		if from := branch.Block(); holds {
			if chosen := engine.SelectedCase(from, from.Succs[0]); chosen != nil {
				done, ok := engine.Origin(chosen.Chan).(*ssa.Call)
				ended = ended || ok && isDone(&done.Call) && is(done.Call.Value)
				return
			}
		}
		ended = ended || showsEnd(branch.Cond, holds, is)
	})
	return ended
}

// showsEnd reports whether a context for which is reports true has ended if cond has the given result.
func showsEnd(cond ssa.Value, holds bool, is func(ctx ssa.Value) bool) bool {
	cond, holds = engine.PeelNot(cond, holds)
	if test, ok := errorTestOf(cond); ok {
		// An error that is not nil, or that is equal to a different one, shows the end.
		asked := callOf(engine.LastValue(test.err))
		return asked != nil && asksContext(&asked.Call) && (holds == (test.op == token.EQL)) != test.isNil && is(askedContext(&asked.Call))
	}
	helper, ok := cond.(*ssa.Call)
	if !ok || !onlyAsksContext(helper.Call.StaticCallee()) || canGiveBefore(helper.Call.StaticCallee(), holds) {
		return false
	}
	_, isLiteral := helper.Call.Value.(*ssa.MakeClosure)
	return isLiteral || slices.ContainsFunc(helper.Call.Args, is)
}

// canGiveBefore reports whether fn, which asks a context if it ended, surely can return result without an end:
//
//	func isActive(ctx context.Context) bool { return ctx.Err() == nil } // true shows no end
func canGiveBefore(fn *ssa.Function, result bool) bool {
	anyContext := func(ssa.Value) bool { return true }
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || len(ret.Results) != 1 || hasEnded(ret, anyContext) {
			return false
		}
		given, holds := engine.PeelNot(engine.ReturnedValue(ret, 0), result)
		if fixed, ok := given.(*ssa.Const); ok {
			return engine.IsTrue(fixed) == holds
		}
		_, isTest := errorTestOf(given)
		return isTest && !showsEnd(given, holds, anyContext)
	})
}

// endsWith reports whether the context ctx is the context ended, or possibly comes from it, so that it ends at the same time or before.
func endsWith(ctx, ended ssa.Value) bool {
	ended = engine.Origin(ended)
	seen := make(map[ssa.Value]bool)
	var comes func(v ssa.Value) bool
	comes = func(v ssa.Value) bool {
		v = engine.Origin(v)
		if seen[v] {
			return false
		}
		seen[v] = true
		if sameExpression(v, ended) {
			return true
		}
		switch x := v.(type) {
		case *ssa.Alloc:
			return true // the code can give the variable each context
		case *ssa.Call:
			if engine.SSAFuncIs(x.Call.StaticCallee(), "context.WithoutCancel") {
				return false
			}
		}
		instr, ok := v.(ssa.Instruction)
		return ok && slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool { return *operand != nil && comes(*operand) })
	}
	return comes(ctx)
}

// asksContext reports whether the call is one of Err or context.Cause.
func asksContext(call *ssa.CallCommon) bool {
	if call.IsInvoke() {
		return call.Method.Name() == "Err" && engine.TypeIs(call.Value.Type(), "context.Context")
	}
	return engine.SSAFuncIs(call.StaticCallee(), "context.Cause")
}

// askedContext returns the context that a call for which asksContext reports true gets.
func askedContext(call *ssa.CallCommon) ssa.Value {
	if call.IsInvoke() {
		return call.Value
	}
	return call.Args[0]
}

func isDone(call *ssa.CallCommon) bool { return call.IsInvoke() && call.Method.Name() == "Done" }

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
		isAsk := asksContext(call.Common()) || isDone(call.Common())
		asks = asks || isAsk
		return !isAsk && !engine.SSAFuncIs(call.Common().StaticCallee(), "errors.Is")
	}) && asks
}

// isCanceledBefore reports whether each run to the call ran the cancel function of ctx before.
func isCanceledBefore(call *ssa.Call, ctx ssa.Value) bool {
	made, ok := engine.Origin(ctx).(*ssa.Extract)
	return ok && slices.ContainsFunc(*made.Tuple.Referrers(), func(ref ssa.Instruction) bool {
		cancel, ok := ref.(*ssa.Extract)
		return ok && cancel.Index == 1 && engine.AnyInstr(call.Parent(), func(instr ssa.Instruction) bool {
			end, ok := instr.(*ssa.Call)
			return ok && engine.Origin(end.Call.Value) == ssa.Value(cancel) && engine.Dominates(end, call)
		})
	})
}
