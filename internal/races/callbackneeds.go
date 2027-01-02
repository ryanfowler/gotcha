package races

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// This file connects the conditions around a callback in a function of a different package with the arguments of a call:
//
//	func Run(enabled bool, fn func()) {
//		if enabled {
//			go fn()
//		}
//	}
//
//	lib.Run(false, func() { n = 1 }) // never runs the callback
//
// Only the package of the function knows the conditions, and only the caller knows the arguments. Thus the fact has each condition that
// compares a parameter with a constant. Each other condition that a caller can decide is a doubt.

// callbackNeeds returns the conditions with which fn gets through the instructions path to a callback. Each instruction of path is in the
// function that the one before it starts, and the first one is in fn. isCallback tells if a value is the callback, which is never nil.
// conditional is true if the caller can possibly decide a different condition.
func (c *checker) callbackNeeds(fn *ssa.Function, isCallback func(ssa.Value) bool, path ...ssa.Instruction) (needs []facts.RaceNeed, conditional bool) {
	for _, at := range path {
		visitDeciding(at, func(g guard, always bool) {
			if v, isNil, ok := engine.NilTest(g.cond, g.holds); ok && !isNil && isCallback(v) {
				return
			}
			if need, ok := needOf(fn, g); ok && always {
				if !slices.Contains(needs, need) {
					needs = append(needs, need)
				}
			} else if !g.loop && !g.isSelect() && !c.needsSuccess(g) {
				conditional = true
			}
		})
	}
	return needs, conditional
}

// visitDeciding calls visit for each condition that can keep a run from instr. always is false if a run can also get to instr without the
// condition, as for the two parts of a || b. The condition of a loop around instr does not count if it does not compare a number: as
// elsewhere, a container has elements.
func visitDeciding(instr ssa.Instruction, visit func(g guard, always bool)) {
	to := instr.Block()
	if to.Index == 0 {
		return
	}
	seen := make(map[*ssa.If]bool)
	visitGuards(instr, func(g guard) bool {
		seen[g.branch] = true
		if !g.after && (!g.loop || g.counts() && endsLoop(g)) {
			visit(g, true)
		}
		return true
	})
	// A branch decides if only one of its sides leads to instr. A branch after instr decides only about the next round of a loop.
	leads := make([]bool, len(instr.Parent().Blocks))
	leads[to.Index] = true
	for work := []*ssa.BasicBlock{to}; len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		for _, pred := range b.Preds {
			if !leads[pred.Index] {
				leads[pred.Index] = true
				work = append(work, pred)
			}
		}
	}
	for _, b := range instr.Parent().Blocks {
		if !leads[b.Index] || to.Dominates(b) || len(b.Succs) != 2 || leads[b.Succs[0].Index] == leads[b.Succs[1].Index] {
			continue
		}
		branch := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if seen[branch] {
			continue
		}
		g := guard{branch: branch}
		g.cond, g.holds = engine.PeelNot(branch.Cond, leads[b.Succs[0].Index])
		visit(g, b.Dominates(to))
	}
}

// endsLoop reports whether the loop ends if the condition g at its start has the other result. If not, a later round can still fulfil it.
func endsLoop(g guard) bool {
	start := g.branch.Block()
	isStart := func(instr ssa.Instruction) bool { return instr.Block() == start }
	return !slices.ContainsFunc(start.Preds, func(last *ssa.BasicBlock) bool {
		return start.Dominates(last) && engine.Reaches(g.branch, last.Instrs[len(last.Instrs)-1], isStart, func(from, to *ssa.BasicBlock) bool {
			return from == start && (from.Succs[0] == to) == g.taken
		})
	})
}

// needOf returns the condition g as one about a parameter of fn.
func needOf(fn *ssa.Function, g guard) (need facts.RaceNeed, ok bool) {
	x, limit := g.cond, int64(1)
	need.Op, need.Holds = token.EQL, g.holds
	if ctx := contextOfSelect(g); ctx != nil {
		x, limit, need.Called, need.Holds = ctx, 0, true, true
	} else if test, isTest := g.cond.(*ssa.BinOp); isTest {
		left, right := test.X, test.Y
		if g.loop {
			left, right = atFirst(left), atFirst(right)
		}
		x, need.Op = left, test.Op
		if limit, ok = numberOf(right); !ok {
			if limit, ok = numberOf(left); !ok {
				return need, false
			}
			x, need.Op = right, engine.FlipComparison(test.Op)
		}
	}
	need.Value = limit
	x = engine.Origin(x)
	if result, isResult := x.(*ssa.Extract); isResult {
		x, need.Result = result.Tuple, result.Index
	}
	if call, isCall := x.(*ssa.Call); isCall && (!call.Call.IsInvoke() || call.Call.Method.Name() == "Err" && isContext(call.Call.Value.Type())) {
		x, need.Called = engine.Origin(call.Call.Value), true
	}
	p, ok := x.(*ssa.Parameter)
	if !ok {
		return need, false
	}
	need.Param = slices.Index(fn.Params, p)
	return need, need.Param >= 0
}

// contextOfSelect returns the context that must not be canceled for g, the condition of a select statement with only the case <-ctx.Done()
// and a default case, or nil.
func contextOfSelect(g guard) ssa.Value {
	if !g.isSelect() {
		return nil
	}
	test := g.cond.(*ssa.BinOp)
	sel := test.X.(*ssa.Extract).Tuple.(*ssa.Select)
	if sel.Blocking || len(sel.States) != 1 || !isContextDone(sel.States[0].Chan) || g.holds == (test.Op == token.EQL) {
		return nil
	}
	return sel.States[0].Chan.(*ssa.Call).Call.Value
}

// atFirst returns the value of v in the first round of a loop that changes v, or v.
func atFirst(v ssa.Value) ssa.Value {
	counter, ok := v.(*ssa.Phi)
	if !ok {
		return v
	}
	var first ssa.Value
	for i, pred := range counter.Block().Preds {
		if counter.Block().Dominates(pred) {
			continue
		}
		if first != nil {
			return v
		}
		first = counter.Edges[i]
	}
	return first
}

// numberOf returns the value of a constant as the facts have it, see facts.RaceNeed.
func numberOf(v ssa.Value) (int64, bool) {
	k, ok := v.(*ssa.Const)
	switch {
	case !ok:
		return 0, false
	case k.Value == nil:
		return 0, engine.IsNilConst(k)
	case k.Value.Kind() == constant.Bool && constant.BoolVal(k.Value):
		return 1, true
	case k.Value.Kind() == constant.Bool:
		return 0, true
	case k.Value.Kind() == constant.Int:
		return constant.Int64Val(k.Value)
	}
	return 0, false
}

// needsSuccess reports whether the condition only asks for the success of a call that is possible for all arguments of a caller:
//
//	if err := os.MkdirAll(dir, 0o755); err != nil {
//		return err
//	}
//	go fn()
func (c *checker) needsSuccess(g guard) bool {
	v, isNil, ok := engine.NilTest(g.cond, g.holds)
	if !ok || !isNil {
		return false
	}
	if _, isError := engine.TellsSuccess(v.Type()); !isError {
		return false
	}
	call, _ := engine.ResultOf(engine.LastValue(v))
	return call != nil && c.outcomes.SucceedsForAll(call)
}

// asksFor tells whether the arguments of a call fulfil the conditions of a callback. The values in given must not be nil: a caller usually
// gives a value, but only a search tells if it is possible. See accessStep. A context has no doubt: a caller usually gives one that is not
// canceled.
func (c *checker) asksFor(needs []facts.RaceNeed, args []ssa.Value, call ssa.Instruction) (asked asking, given []ssa.Value) {
	asked = asksSurely
	for _, need := range needs {
		if need.Param >= len(args) {
			asked = asksMaybe
			continue
		}
		v := args[need.Param]
		if need.Called && isContext(v.Type()) {
			if need.Holds != (need.Op == token.EQL) {
				asked = asksMaybe
			} else if isCanceledBefore(v, call) {
				return asksNot, nil
			}
			continue
		}
		switch c.fulfils(v, need) {
		case asksNot:
			return asksNot, nil
		case asksMaybe:
			if !need.Called && constantFor(v.Type(), 0) == nil && need.Holds == (need.Op == token.NEQ) {
				given = append(given, pointerBehind(v))
			} else {
				asked = asksMaybe
			}
		}
	}
	return asked, given
}

// permits reports whether the arguments of the call of the target fulfil all conditions around the instruction at in the called function:
//
//	run(func() bool { return true }, func() { n++ })
//
// The answer is no if each way to at waits, also for a case of a select statement: nobody possibly gives the signal.
func (c *checker) permits(t target, call, at ssa.Instruction) bool {
	waits := func(instr ssa.Instruction) bool {
		if sel, ok := instr.(*ssa.Select); ok {
			// Each case is a way of its own. But a signal before the call possibly excludes the default case.
			return slices.ContainsFunc(sel.States, func(st *ssa.SelectState) bool { return c.hasSignalBefore(t, call, st.Chan) })
		}
		if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() == nil {
			return false // a callback, or ctx.Err()
		}
		return c.orders.of(instr).acquire&(bySignal|byCancel) != 0
	}
	waitsInCase := func(from, to *ssa.BasicBlock) bool { return acquiredBy(engine.SelectedCase(from, to)) != 0 }
	if first := t.fn.Blocks[0].Instrs[0]; first != at && (waits(first) || !engine.Reaches(first, at, waits, waitsInCase)) {
		return false
	}
	needs, conditional := c.callbackNeeds(t.fn, func(ssa.Value) bool { return false }, at)
	if conditional {
		return false
	}
	asked, given := c.asksFor(needs, t.args, call)
	return asked == asksSurely && len(given) == 0
}

// hasSignalBefore reports whether code possibly closes the channel ch of the target, or sends to it, before the call. The answer is no for a
// channel of a parameter, a field, or a package variable.
func (c *checker) hasSignalBefore(t target, call ssa.Instruction, ch ssa.Value) bool {
	if p, ok := engine.Origin(ch).(*ssa.Parameter); ok && p.Parent() == t.fn {
		ch = t.args[slices.Index(t.fn.Params, p)]
	}
	made := channelObject(ch)
	if made == nil {
		_, isResult := engine.Origin(ch).(*ssa.Call)
		return isResult && !isContextDone(ch) && !engine.IsTimerChannel(ch)
	}
	senders, known := c.senders(made)
	return !known || slices.ContainsFunc(senders, func(sender ssa.Instruction) bool {
		if _, atEnd := sender.(*ssa.Defer); atEnd && sender.Parent() == call.Parent() {
			return false
		}
		return sender.Parent() != call.Parent() || engine.MayPrecede(sender, call, nil)
	})
}

// fulfils tells whether v fulfils the condition need. Only a constant, a function that returns one, or a function that always gives an error or
// never returns has a clear answer.
func (c *checker) fulfils(v ssa.Value, need facts.RaceNeed) asking {
	if !need.Called {
		k, ok := v.(*ssa.Const)
		switch {
		case !ok:
			return asksMaybe
		case outcome.Compares(k, need.Op, constantFor(v.Type(), need.Value), need.Holds):
			return asksSurely
		}
		return asksNot
	}
	fn := engine.FuncValue(engine.Origin(v))
	if fn == nil || !c.isLocal(fn) || len(fn.Blocks) == 0 {
		return asksMaybe
	}
	if _, isError := engine.TellsSuccess(fn.Signature.Results().At(need.Result).Type()); isError && need.Result == fn.Signature.Results().Len()-1 && need.Holds == (need.Op == token.EQL) && c.outcomes.AlwaysFails(fn) {
		return asksNot
	}
	result, first := asksMaybe, true
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			continue
		}
		need.Called = false
		asked := c.fulfils(ret.Results[need.Result], need)
		if asked == asksMaybe || !first && asked != result {
			return asksMaybe
		}
		result, first = asked, false
	}
	if first && fn.Recover == nil {
		return asksNot // it always panics, for example
	}
	return result
}

// constantFor returns the constant of the type t that a fact has as the number n. It is nil for the constant nil.
func constantFor(t types.Type, n int64) constant.Value {
	basic, ok := t.Underlying().(*types.Basic)
	switch {
	case !ok, basic.Kind() == types.UnsafePointer:
		return nil
	case basic.Info()&types.IsBoolean != 0:
		return constant.MakeBool(n == 1)
	}
	return constant.MakeInt64(n)
}

// pointerBehind returns the pointer that the code converts to the unsafe.Pointer v, or v.
func pointerBehind(v ssa.Value) ssa.Value {
	if x, ok := v.(*ssa.Convert); ok {
		if _, isPointer := x.X.Type().Underlying().(*types.Pointer); isPointer {
			return x.X
		}
	}
	return v
}

func isContext(t types.Type) bool { return engine.IsNamed(t, "context", "Context") }

// isCanceledBefore reports whether each run to the instruction at cancels the context ctx, or one from which the code makes it, in the function
// of at.
func isCanceledBefore(ctx ssa.Value, at ssa.Instruction) bool {
	for range engine.MaxSteps {
		made, ok := engine.Origin(ctx).(*ssa.Extract)
		if !ok {
			call, isCall := engine.Origin(ctx).(*ssa.Call)
			if !isCall {
				return false
			}
			if ctx, ok = isWithValueCall(call); !ok {
				return false
			}
			continue
		}
		if engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok || !engine.Dominates(call, at) {
				return false
			}
			cancel, ok := engine.Origin(call.Call.Value).(*ssa.Extract)
			return ok && cancel.Tuple == made.Tuple && cancel.Index == 1
		}) {
			return true
		}
		if ctx, ok = contextParent(made, 0); !ok {
			return false
		}
	}
	return false
}
