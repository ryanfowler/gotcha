package leaks

import (
	"go/token"
	"go/types"
	"regexp"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A context that ended stays ended, and its channel is ready each time. A loop that sees the
// end, and does not stop, then runs without a pause:
//
//	for {
//		select {
//		case <-ctx.Done():
//			break // stops only the select statement
//		case job := <-jobs:
//			run(job)
//		}
//	}

// The same is true for a closed channel, if the loop sees that it is closed:
//
//	case job, ok := <-jobs:
//		if !ok {
//			continue
//		}

// checkSpins reports the loops that continue after the end of a context, or after the close
// of a channel.
func (c *checker) checkSpins() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) || len(b.Instrs) == 0 {
				continue
			}
			for _, succ := range b.Succs {
				if e, ok := endSeen(b, succ); ok {
					c.checkSpin(fn, succ, e)
				}
			}
		}
	}
}

// seenEnd is a point where a loop sees that a channel will always be ready.
type seenEnd struct {
	receive ssa.Instruction // the select statement, or the receive operation
	source  ssa.Value       // the context, or the channel
	pos     token.Pos
	what    string
}

// endSeen returns the end that the function sees when it goes from one block to the next.
func endSeen(from, to *ssa.BasicBlock) (seenEnd, bool) {
	if st := engine.SelectedCase(from, to); st != nil && st.Dir == types.RecvOnly {
		ctx := contextOfDone(st.Chan)
		return seenEnd{selectOf(from), ctx, st.Pos, "the end of the context"}, ctx != nil
	}
	f, ok := factAfter(from, to)
	if !ok || f.y != nil || f.holds {
		return seenEnd{}, false
	}
	received, ok := f.x.(*ssa.Extract)
	if !ok || received.Index != 1 {
		return seenEnd{}, false
	}
	end := seenEnd{what: "the close of the channel"}
	switch x := received.Tuple.(type) {
	case *ssa.UnOp:
		if x.Op != token.ARROW {
			return seenEnd{}, false
		}
		end.receive, end.source, end.pos = x, contextValue(x.X), x.Pos()
		return end, true
	case *ssa.Select:
		for b := from; b.Idom() != nil; b = b.Idom() {
			if st := engine.SelectedCase(b.Idom(), b); st != nil && selectOf(b.Idom()) == ssa.Instruction(x) {
				end.receive, end.source, end.pos = x, contextValue(st.Chan), st.Pos
				return end, true
			}
		}
	}
	return seenEnd{}, false
}

// selectOf returns the select statement whose case the last instruction of b tests. See
// engine.SelectedCase.
func selectOf(b *ssa.BasicBlock) ssa.Instruction {
	return b.Instrs[len(b.Instrs)-1].(*ssa.If).Cond.(*ssa.BinOp).X.(*ssa.Extract).Tuple.(*ssa.Select)
}

// contextOfDone returns the context whose method Done gives ch, or nil.
func contextOfDone(ch ssa.Value) ssa.Value {
	call, ok := contextValue(ch).(*ssa.Call)
	if !ok || !call.Call.IsInvoke() || call.Call.Method.Name() != "Done" || types.TypeString(call.Call.Value.Type(), nil) != "context.Context" {
		return nil
	}
	return contextValue(call.Call.Value)
}

// checkSpin examines the paths from the block arm, which runs when the loop sees the end. It
// reports the loop if each path leads to the same receive again, and none of them waits.
func (c *checker) checkSpin(fn *ssa.Function, arm *ssa.BasicBlock, end seenEnd) {
	loop := end.receive.Block()
	seen := map[*ssa.BasicBlock]bool{arm: true}
	again := false
	for queue := []*ssa.BasicBlock{arm}; len(queue) > 0; queue = queue[1:] {
		b := queue[0]
		if b == loop {
			again = true
			continue
		}
		if len(b.Succs) == 0 || slices.ContainsFunc(b.Instrs, endsSpin) {
			return
		}
		for _, succ := range b.Succs {
			if !seen[succ] {
				seen[succ] = true
				queue = append(queue, succ)
			}
		}
	}
	before := loop.Instrs[:slices.Index(loop.Instrs, end.receive)]
	if !again || slices.ContainsFunc(before, endsSpin) || !sameInLoop(end.source, end.receive) {
		return
	}
	c.emit(fn, report.RuleSpinAfterDone, end.pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"the loop does not stop after "+end.what,
		"the loop sees "+end.what+", and then continues; the channel is ready each time, so the loop runs without a pause; return, or stop the loop with a label",
		[]report.Evidence{
			{Pos: end.pos, Label: "the loop sees " + end.what + " here, and all paths lead back to this receive", Kind: report.StepConflict},
		})
}

// pauses matches the names of functions that do not return, or that wait.
var pauses = regexp.MustCompile(`(?i)(fatal|exit|panic|sleep|wait|delay|backoff|pause)`)

// pausesOrStops reports whether instr can wait, or can stop the goroutine.
func pausesOrStops(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Select:
		return x.Blocking
	case *ssa.UnOp:
		return x.Op == token.ARROW
	case *ssa.Send:
		return true
	case *ssa.Call:
		callee := calleeOf(&x.Call)
		return callee != nil && pauses.MatchString(callee.Name()) || isNoReturnCall(x)
	}
	return false
}

// endsSpin reports whether the loop can wait or stop because of instr.
func endsSpin(instr ssa.Instruction) bool { return pausesOrStops(instr) || stopsOther(instr, 0) }

// stopsOther reports whether instr can end a different context, or can close a channel. A
// different case of the select statement can then stop the loop.
func stopsOther(instr ssa.Instruction, depth int) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	if b, ok := call.Call.Value.(*ssa.Builtin); ok {
		return b.Name() == "close"
	}
	switch types.TypeString(call.Call.Value.Type(), nil) {
	case "context.CancelFunc", "context.CancelCauseFunc":
		return true
	}
	fn := call.Call.StaticCallee()
	return fn != nil && depth < maxNeedsDepth && slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool { return stopsOther(instr, depth+1) })
	})
}

// sameInLoop reports whether each iteration of the loop that contains instr uses the same
// context or channel ctx.
func sameInLoop(ctx ssa.Value, instr ssa.Instruction) bool {
	def, ok := ctx.(ssa.Instruction)
	if !ok || def.Parent() != instr.Parent() {
		return true
	}
	if !engine.Reaches(instr, def, never, nil) {
		return true
	}
	switch x := ctx.(type) {
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		return ok && !setsField(instr.Parent(), field, 0) && sameInLoop(contextValue(field.X), instr)
	case *ssa.Call:
		callee := calleeOf(&x.Call)
		if callee == nil || callee.Name() != "Context" {
			return false
		}
		if x.Call.IsInvoke() {
			return sameInLoop(contextValue(x.Call.Value), instr)
		}
		return len(x.Call.Args) == 1 && sameInLoop(contextValue(x.Call.Args[0]), instr)
	}
	return false
}
