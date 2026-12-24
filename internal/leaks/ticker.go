package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkStoppedTickers reports the goroutines that wait for a ticker or a timer, if other code
// stops it. Stop does not close the channel, so the goroutine then blocks forever:
//
//	go func() {
//		for range t.C { // does not end after Stop
//			poll()
//		}
//	}()
//	<-done
//	t.Stop()
func (c *checker) checkStoppedTickers() {
	var receives []*ssa.UnOp
	calls := make(map[string][]ssa.CallInstruction) // the calls of Stop and Reset
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if c.skip(instr.Pos()) {
					continue
				}
				switch x := instr.(type) {
				case *ssa.UnOp:
					if x.Op == token.ARROW && isTime(x.X.Type()) {
						receives = append(receives, x)
					}
				case ssa.CallInstruction:
					callee := x.Common().StaticCallee()
					if callee != nil && callee.Signature.Recv() != nil && isTicker(callee.Signature.Recv().Type()) {
						calls[callee.Name()] = append(calls[callee.Name()], x)
					}
				}
			}
		}
	}
	if len(receives) == 0 || len(calls["Stop"]) == 0 {
		return
	}
	u := c.findCallers()
	for _, receive := range receives {
		ticker := u.tickerOf(receive.X)
		if ticker == nil {
			continue
		}
		object := u.object(ticker)
		waiter := u.goroutine(receive.Parent())
		start, ok := u.soleUse(waiter).(*ssa.Go)
		if object == nil || !ok {
			continue
		}
		stops := func(call ssa.CallInstruction) bool { return u.object(call.Common().Args[0]) == object }
		if slices.ContainsFunc(calls["Reset"], stops) {
			continue // Stop is only a pause
		}
		endless := leavesOnlyIfClosed(receive)
		i := slices.IndexFunc(calls["Stop"], func(call ssa.CallInstruction) bool {
			by := u.goroutine(call.Parent())
			// A ticker of the main function usually stops when the program ends.
			return stops(call) && by != waiter && !isMain(engine.Frame(by)) && (endless || !waitsAnywhere(call.Parent()))
		})
		if i < 0 {
			continue
		}
		stop := calls["Stop"][i]
		kind := "ticker"
		if isPointerTo(ticker.Type(), "time.Timer") {
			kind = "timer"
		}
		c.emit(receive.Parent(), report.RuleGoroutineLeak, engine.PosOf(receive), "goroutine-leak",
			"the goroutine waits forever after the "+kind+" stops",
			fmt.Sprintf("Stop at %s stops the %s but does not close its channel, so the goroutine blocks here forever; also wait for a done channel or a context in a select statement",
				c.at(stop.Pos()), kind),
			[]report.Evidence{
				{Pos: start.Pos(), Label: "the goroutine starts here"},
				{Pos: stop.Pos(), Label: "the channel gets no more values after this"},
				{Pos: engine.PosOf(receive), Label: "the goroutine blocks here", Kind: report.StepConflict},
			})
	}
}

// tickerOf returns the ticker or the timer whose channel is ch, or nil.
func (u callers) tickerOf(ch ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		ch = engine.Origin(ch)
		switch x := ch.(type) {
		case *ssa.Parameter:
			arg := u.argument(x)
			if arg == nil {
				return nil
			}
			ch = arg
			continue
		case *ssa.UnOp:
			if field, ok := x.X.(*ssa.FieldAddr); ok && isTicker(field.X.Type()) {
				return field.X
			}
		}
		break
	}
	return nil
}

// leavesOnlyIfClosed reports whether the receive is in a loop that ends only if the channel is
// closed.
func leavesOnlyIfClosed(receive *ssa.UnOp) bool {
	if !engine.Reaches(receive, receive, never, nil) {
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
			if engine.Reaches(receive, last, never, ifClosed) {
				return false
			}
		}
	}
	return true
}

// waitsAnywhere reports whether fn has an instruction that can wait for another goroutine.
func waitsAnywhere(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool { return waitsHere(instr, 0) })
	})
}

func isMain(fn *ssa.Function) bool {
	return fn.Name() == "main" && fn.Parent() == nil && fn.Pkg != nil && fn.Pkg.Pkg.Name() == "main"
}

// isTime reports whether t is a channel of time.Time values.
func isTime(t types.Type) bool {
	ch, ok := t.Underlying().(*types.Chan)
	return ok && types.TypeString(ch.Elem(), nil) == "time.Time"
}

func isTicker(t types.Type) bool {
	return isPointerTo(t, "time.Ticker") || isPointerTo(t, "time.Timer")
}

// isPointerTo reports whether t is a pointer to the type with the given name.
func isPointerTo(t types.Type, name string) bool { return types.TypeString(t, nil) == "*"+name }
