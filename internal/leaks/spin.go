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

// checkSpins reports the loops that continue after the end of a context.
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
				st := engine.SelectedCase(b, succ)
				if st == nil || st.Dir != types.RecvOnly {
					continue
				}
				if ctx := contextOfDone(st.Chan); ctx != nil {
					sel := b.Instrs[len(b.Instrs)-1].(*ssa.If).Cond.(*ssa.BinOp).X.(*ssa.Extract).Tuple.(*ssa.Select)
					c.checkSpin(fn, sel, succ, ctx, st.Pos)
				}
			}
		}
	}
}

// contextOfDone returns the context whose method Done gives ch, or nil.
func contextOfDone(ch ssa.Value) ssa.Value {
	call, ok := contextValue(ch).(*ssa.Call)
	if !ok || !call.Call.IsInvoke() || call.Call.Method.Name() != "Done" || types.TypeString(call.Call.Value.Type(), nil) != "context.Context" {
		return nil
	}
	return contextValue(call.Call.Value)
}

// checkSpin examines the paths from the block arm, which runs when sel sees the end of ctx.
// It reports the loop if each path leads to sel again, and none of them waits.
func (c *checker) checkSpin(fn *ssa.Function, sel *ssa.Select, arm *ssa.BasicBlock, ctx ssa.Value, pos token.Pos) {
	seen := map[*ssa.BasicBlock]bool{arm: true}
	again := false
	for queue := []*ssa.BasicBlock{arm}; len(queue) > 0; queue = queue[1:] {
		b := queue[0]
		if b == sel.Block() {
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
	before := sel.Block().Instrs[:slices.Index(sel.Block().Instrs, ssa.Instruction(sel))]
	if !again || slices.ContainsFunc(before, pausesOrStops) || !sameInLoop(ctx, sel) {
		return
	}
	c.emit(fn, report.RuleSpinAfterDone, pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"the loop does not stop at the end of the context",
		"the loop receives the end of the context, and then continues; the channel is ready each time, so the loop runs without a pause; return, or stop the loop with a label",
		[]report.Evidence{
			{Pos: pos, Label: "the loop sees the end of the context here, and all paths lead back to this select statement", Kind: report.StepConflict},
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
// context ctx.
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
