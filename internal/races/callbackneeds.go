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
			} else if !g.loop && !c.needsSuccess(g) {
				conditional = true
			}
		})
	}
	return needs, conditional
}

// visitDeciding calls visit for each condition that can keep a run from instr. always is false if a run can also get to instr without the
// condition, as for the two parts of a || b. The condition of a loop around instr does not count if it does not compare a number: as
// elsewhere, a container has elements. The flow knows when a case of a select statement runs.
func visitDeciding(instr ssa.Instruction, visit func(g guard, always bool)) {
	to := instr.Block()
	if to.Index == 0 {
		return
	}
	seen := make(map[*ssa.If]bool)
	visitGuards(instr, func(g guard) bool {
		seen[g.branch] = true
		if !g.isSelect() && !g.after && (!g.loop || g.counts()) {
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
		if g.cond, g.holds = engine.PeelNot(branch.Cond, leads[b.Succs[0].Index]); !g.isSelect() {
			visit(g, b.Dominates(to))
		}
	}
}

// needOf returns the condition g as one about a parameter of fn.
func needOf(fn *ssa.Function, g guard) (need facts.RaceNeed, ok bool) {
	x, limit := g.cond, int64(1)
	need.Op, need.Holds = token.EQL, g.holds
	if test, isTest := g.cond.(*ssa.BinOp); isTest {
		x, need.Op = test.X, test.Op
		if limit, ok = numberAtFirst(test.Y); !ok {
			if limit, ok = numberAtFirst(test.X); !ok {
				return need, false
			}
			x, need.Op = test.Y, engine.FlipComparison(test.Op)
		}
	}
	need.Value = limit
	x = engine.Origin(x)
	if call, isCall := x.(*ssa.Call); isCall && !call.Call.IsInvoke() {
		x, need.Called = engine.Origin(call.Call.Value), true
	}
	p, ok := x.(*ssa.Parameter)
	if !ok {
		return need, false
	}
	need.Param = slices.Index(fn.Params, p)
	return need, need.Param >= 0
}

// numberAtFirst returns the value of a constant as the facts have it, see facts.RaceNeed. For the counter of a loop, it is the first one.
func numberAtFirst(v ssa.Value) (int64, bool) {
	if counter, ok := v.(*ssa.Phi); ok {
		first := -1
		for i, pred := range counter.Block().Preds {
			if counter.Block().Dominates(pred) {
				continue
			}
			if first >= 0 {
				return 0, false
			}
			first = i
		}
		if first < 0 || len(counter.Edges) == 1 {
			return 0, false
		}
		v = counter.Edges[first]
	}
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
// gives a value, but only a search tells if it is possible. See accessStep.
func (c *checker) asksFor(needs []facts.RaceNeed, args []ssa.Value) (asked asking, given []ssa.Value) {
	asked = asksSurely
	for _, need := range needs {
		if need.Param >= len(args) {
			asked = asksMaybe
			continue
		}
		v := args[need.Param]
		switch c.fulfils(v, need) {
		case asksNot:
			return asksNot, nil
		case asksMaybe:
			if _, isBasic := v.Type().Underlying().(*types.Basic); !isBasic && !need.Called && need.Holds == (need.Op == token.NEQ) {
				given = append(given, v)
			} else {
				asked = asksMaybe
			}
		}
	}
	return asked, given
}

// fulfils tells whether v fulfils the condition need. Only a constant, or a function that returns one, gives a clear answer.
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
	if fn == nil || !c.isLocal(fn) {
		return asksMaybe
	}
	result, first := asksMaybe, true
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			continue
		}
		if len(ret.Results) != 1 {
			return asksMaybe
		}
		need.Called = false
		asked := c.fulfils(ret.Results[0], need)
		if asked == asksMaybe || !first && asked != result {
			return asksMaybe
		}
		result, first = asked, false
	}
	return result
}

// constantFor returns the constant of the type t that a fact has as the number n. It is nil for the constant nil.
func constantFor(t types.Type, n int64) constant.Value {
	basic, ok := t.Underlying().(*types.Basic)
	switch {
	case !ok:
		return nil
	case basic.Info()&types.IsBoolean != 0:
		return constant.MakeBool(n == 1)
	}
	return constant.MakeInt64(n)
}
