package resource

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckStoppedTickers reports the goroutines that wait for a ticker or a timer, if other code
// stops it. Stop does not close the channel, so the goroutine then blocks forever:
//
//	go func() {
//		for range t.C { // does not end after Stop
//			poll()
//		}
//	}()
//	<-done
//	t.Stop()
func CheckStoppedTickers(c *inspect.Checker) {
	var receives []*ssa.UnOp
	calls := make(map[string][]ssa.CallInstruction) // the calls of Stop and Reset
	for _, fn := range c.Prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if c.Skip(instr.Pos()) {
					continue
				}
				switch x := instr.(type) {
				case *ssa.UnOp:
					if x.Op == token.ARROW && isTime(x.X.Type()) {
						receives = append(receives, x)
					}
				case ssa.CallInstruction:
					callee := x.Common().StaticCallee()
					if callee != nil && callee.Signature.Recv() != nil && inspect.IsTicker(callee.Signature.Recv().Type()) {
						calls[callee.Name()] = append(calls[callee.Name()], x)
					}
				}
			}
		}
	}
	if len(receives) == 0 || len(calls["Stop"]) == 0 {
		return
	}
	u := c.FindCallers()
	for _, receive := range receives {
		ticker := u.TickerOf(receive.X)
		if ticker == nil {
			continue
		}
		object := u.Object(ticker)
		waiter := u.Goroutine(receive.Parent())
		start, ok := u.SoleUse(waiter).(*ssa.Go)
		if object == nil || !ok {
			continue
		}
		stops := func(call ssa.CallInstruction) bool { return u.Object(call.Common().Args[0]) == object }
		if slices.ContainsFunc(calls["Reset"], stops) {
			continue // Stop is only a pause
		}
		endless := leavesOnlyIfClosed(receive)
		i := slices.IndexFunc(calls["Stop"], func(call ssa.CallInstruction) bool {
			by := u.Goroutine(call.Parent())
			// A ticker of the main function usually stops when the program ends.
			return stops(call) && by != waiter && !isMain(engine.Frame(by)) && (endless || !waitsAnywhere(call.Parent()))
		})
		if i < 0 {
			continue
		}
		stop := calls["Stop"][i]
		kind := "ticker"
		if inspect.IsPointerTo(ticker.Type(), "time.Timer") {
			kind = "timer"
		}
		f := c.Emit(receive.Parent(), report.RuleGoroutineLeak, engine.PosOf(receive), "goroutine-leak",
			"the goroutine waits forever after the "+kind+" stops",
			fmt.Sprintf("Stop at %s stops the %s but does not close its channel, so the goroutine blocks here forever; also wait for a done channel or a context in a select statement",
				c.At(stop.Pos()), kind),
			[]report.Evidence{
				{Pos: start.Pos(), Label: "the goroutine starts here"},
				{Pos: stop.Pos(), Label: "the channel gets no more values after this"},
				{Pos: engine.PosOf(receive), Label: "the goroutine blocks here", Kind: report.StepConflict},
			})
		if f != nil {
			f.Trigger = "The code stops the " + kind + " while the goroutine runs."
		}
	}
}

// leavesOnlyIfClosed reports whether the receive is in a loop that ends only if the channel is
// closed.
func leavesOnlyIfClosed(receive *ssa.UnOp) bool {
	if !inspect.Repeats(receive) {
		return false
	}
	ifClosed := func(from, to *ssa.BasicBlock) bool {
		branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
		if !ok || to != from.Succs[1] {
			return false
		}
		more, ok := branch.Cond.(*ssa.Extract)
		return ok && more.Tuple == receive && more.Index == 1
	}
	for _, b := range receive.Parent().Blocks {
		last := b.Instrs[len(b.Instrs)-1]
		switch last.(type) {
		case *ssa.Return, *ssa.Panic:
			if engine.Reaches(receive, last, inspect.Never, ifClosed) {
				return false
			}
		}
	}
	return true
}

// waitsAnywhere reports whether fn has an instruction that can wait for another goroutine.
func waitsAnywhere(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool { return inspect.WaitsHere(instr, 0) })
	})
}

func isMain(fn *ssa.Function) bool {
	return fn.Name() == "main" && fn.Parent() == nil && fn.Pkg != nil && fn.Pkg.Pkg.Name() == "main"
}

// isTime reports whether t is a channel of time.Time values.
func isTime(t types.Type) bool {
	ch, ok := t.Underlying().(*types.Chan)
	return ok && engine.TypeIs(ch.Elem(), "time.Time")
}
