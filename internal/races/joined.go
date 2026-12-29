package races

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// waitsOnEachRun reports whether each run from the start of the goroutine g to the instruction to of the same function waits until g made
// the access x. A path without the wait is not a run if its conditions exclude each other:
//
//	if on {
//		done = make(chan struct{})
//		go func() { defer close(done); n = 1 }()
//	}
//	if done != nil { // nil only if the goroutine does not start
//		<-done
//	}
//	use(n)
//
// The other checks of an order accept a wait that is possibly for a different goroutine. This one is a proof, so it knows only one form: a
// channel that the function makes for g, and on which only g signals, after x. A call can also panic before the wait, and HasRun does not know
// these runs. Thus there is no proof for code that runs after a panic too.
func (c *checker) waitsOnEachRun(g spawn, x access, to ssa.Instruction) bool {
	start, ok := g.at.(*ssa.Go)
	if !ok || c.outcomes == nil || x.bodyAt == nil || x.bodyAt.Parent() != g.body {
		return false
	}
	if calls, known := c.prog.CallsOf(g.body); !known || len(calls) != 1 || calls[0] != start {
		return false
	}
	if afterPanic(to, x.loc.Root) {
		return false
	}
	return engine.AnyInstr(start.Parent(), func(instr ssa.Instruction) bool {
		made, ok := instr.(*ssa.MakeChan)
		if !ok || !c.signalsOnceAfter(made, x.bodyAt) {
			return false
		}
		// A later goroutine of the same statement can signal on the channel of this one, or get its channel. Thus the wait must also come
		// before the next start and the next channel. Then g gave its only signal, and only the last goroutine can give an other one.
		return !c.outcomes.HasRun(start, []ssa.Instruction{to, made, start}, func(instr ssa.Instruction) bool {
			receive, ok := instr.(*ssa.UnOp)
			return ok && receive.Op == token.ARROW && holdsLast(receive.X, made, start, receive)
		}, func(from, to *ssa.BasicBlock) bool {
			sel, state := engine.Selected(from, to)
			return state != nil && state.Dir == types.RecvOnly && holdsLast(state.Chan, made, start, sel)
		})
	})
}

// afterPanic reports whether the function runs the instruction to after a panic too, as a part of a deferred call, or whether it returns the
// variable then as a result.
func afterPanic(to ssa.Instruction, variable ssa.Value) bool {
	switch to.(type) {
	case *ssa.Defer, *ssa.RunDefers:
		return true
	}
	recovered := to.Parent().Recover
	return recovered != nil && slices.ContainsFunc(recovered.Instrs, func(instr ssa.Instruction) bool {
		load, ok := instr.(*ssa.UnOp)
		return ok && load.X == variable
	})
}

// signalsOnceAfter reports whether all signals on the channel come from the function of the instruction x, after x, and whether one run of
// the function gives at most one of them.
func (c *checker) signalsOnceAfter(made *ssa.MakeChan, x ssa.Instruction) bool {
	switch x.(type) {
	case *ssa.Defer, *ssa.RunDefers:
		return false // the order of the deferred calls decides
	}
	signals, known := c.senders(made)
	return known && !slices.ContainsFunc(signals, func(signal ssa.Instruction) bool {
		_, atEnd := signal.(*ssa.Defer)
		return signal.Parent() != x.Parent() || !atEnd && engine.MayPrecede(signal, x, nil) ||
			slices.ContainsFunc(signals, func(other ssa.Instruction) bool {
				return engine.Reaches(signal, other, func(ssa.Instruction) bool { return false }, nil)
			})
	})
}

// holdsLast reports whether ch, the channel of the instruction wait, is nil or the last channel of made, if the statement start ran and made
// did not run again after it.
func holdsLast(ch ssa.Value, made *ssa.MakeChan, start, wait ssa.Instruction) bool {
	if load, ok := ch.(*ssa.UnOp); ok && load.Op == token.MUL {
		if store, ok := engine.StoreNotNil(load.X); ok && engine.Dominates(store, start) &&
			!engine.Reaches(start, wait, func(instr ssa.Instruction) bool { return instr == load }, nil) {
			ch = store.Val
		}
	}
	if converted, ok := ch.(*ssa.ChangeType); ok {
		ch = converted.X
	}
	return ch == made
}
