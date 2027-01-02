package races

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the steps of an access that no run gets to, because of what the calls before them gave or did:
//
//	cancel()
//	go func() {
//		if ctx.Err() == nil {
//			n++ // never runs
//		}
//	}()

// excludes reports whether each path to the instruction to needs a condition that the instructions before it exclude. These are the calls and
// starts that lead to the function of to, from the outermost one. Each path counts alone: in a || b, one of the two results is sufficient.
func (c *checker) excludes(before []ssa.Instruction, to ssa.Instruction) bool {
	if to.Block() == nil || to.Block().Index == 0 {
		return false
	}
	found := false
	blocked := func(from, next *ssa.BasicBlock) bool {
		branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
		if !ok || from.Succs[0] == from.Succs[1] {
			return false
		}
		g := guard{branch: branch}
		g.cond, g.holds = engine.PeelNot(branch.Cond, next == from.Succs[0])
		never := c.hasSignal(g, before) || c.refuses(g, before)
		found = found || never
		return never
	}
	first := to.Parent().Blocks[0].Instrs[0]
	return !engine.Reaches(first, to, func(ssa.Instruction) bool { return false }, blocked) && found
}

// refuses reports whether an argument or a callback of the calls before the function of g always gives the condition the other result.
func (c *checker) refuses(g guard, before []ssa.Instruction) bool {
	fn := g.branch.Parent()
	need, ok := needOf(fn, g)
	if !ok || isContext(fn.Params[need.Param].Type()) {
		return false
	}
	arg, _ := argumentFrom(fn.Params[need.Param], before)
	return arg != fn.Params[need.Param] && c.fulfils(arg, need) == asksNot
}

// hasSignal reports whether the condition g needs that a context or a channel has no signal yet, and the signal comes before each run to g:
//
//	if ctx.Err() == nil
//	select { case <-ctx.Done(): default: } // the default case
//	select { case <-ch: default: }         // ch is closed
func (c *checker) hasSignal(g guard, before []ssa.Instruction) bool {
	isBefore := func(isSignaled func(at ssa.Instruction) bool) bool {
		return isSignaled(g.branch) || slices.ContainsFunc(before, isSignaled)
	}
	isCanceled := func(ctx ssa.Value) bool {
		ctx, _ = argumentFrom(ctx, before)
		return isBefore(func(at ssa.Instruction) bool { return isCanceledBefore(ctx, at) })
	}
	if g.isSelect() {
		test := g.cond.(*ssa.BinOp)
		sel := test.X.(*ssa.Extract).Tuple.(*ssa.Select)
		last, ok := numberOf(test.Y)
		if sel.Blocking || !ok || last != int64(len(sel.States)-1) || g.holds == (test.Op == token.EQL) {
			return false // not the default case
		}
		return slices.ContainsFunc(sel.States, func(state *ssa.SelectState) bool {
			if isContextDone(state.Chan) {
				return isCanceled(state.Chan.(*ssa.Call).Call.Value)
			}
			ch, _ := argumentFrom(state.Chan, before)
			return state.Send == nil && isBefore(func(at ssa.Instruction) bool { return isClosedBefore(ch, at) })
		})
	}
	err, isNil, ok := engine.NilTest(g.cond, g.holds)
	if !ok || !isNil {
		return false
	}
	call, ok := engine.Origin(err).(*ssa.Call)
	return ok && call.Call.IsInvoke() && call.Call.Method.Name() == "Err" && isContext(call.Call.Value.Type()) && isCanceled(call.Call.Value)
}

// isClosedBefore reports whether each run to the instruction at closes the channel ch in the function of at.
func isClosedBefore(ch ssa.Value, at ssa.Instruction) bool {
	made := channelObject(ch)
	return made != nil && engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && isCloseCall(call) && channelObject(call.Call.Args[0]) == made && engine.Dominates(call, at)
	})
}
