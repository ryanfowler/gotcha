package resource

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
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
		// The receive, and the calls that lead to it in the goroutine.
		waits := []ssa.Instruction{receive}
		for call := u.SoleUse(receive.Parent()); call != start; call = u.SoleUse(call.Parent()) {
			waits = append(waits, call)
		}
		w := waitingFor(c, start, waits...)
		var stop ssa.CallInstruction
		var doubts []string
		for _, call := range calls["Stop"] {
			by := u.Goroutine(call.Parent())
			// A ticker of the main function usually stops when the program ends.
			if !stops(call) || by == waiter || isMain(engine.Frame(by)) {
				continue
			}
			open, possible := stopsAfter(w, start, call, ticker, object, endless)
			if possible && (stop == nil || len(open) == 0) {
				stop, doubts = call, open
			}
			if stop != nil && len(doubts) == 0 {
				break
			}
		}
		if stop == nil {
			continue
		}
		open, runs := c.Outcomes().Together(receive)
		if !runs {
			continue
		}
		doubts = append(doubts, open...)
		if slices.ContainsFunc(waits, func(wait ssa.Instruction) bool { return mayEndBefore(c, wait) }) {
			doubts = append(doubts, doubtEnd)
		}
		if needsCaller(start.Parent(), start, waits[len(waits)-1]) {
			doubts = append(doubts, doubtStop)
		}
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
			for _, doubt := range doubts {
				f.Assume(doubt)
			}
		}
	}
}

const doubtStop = "The code stops the ticker or timer of this goroutine while the goroutine waits."

// stopsAfter tells if a run gets from start, which starts the goroutine that waits for object, to stop. doubts has the conditions that
// possibly exclude this run. w is what the function of start knows about the goroutine while it waits. If endless is false, the goroutine can end,
// and a wait before stop is possibly a wait for this end.
func stopsAfter(w waiting, start *ssa.Go, stop ssa.CallInstruction, ticker ssa.Value, object any, endless bool) (doubts []string, possible bool) {
	c := w.c
	u := c.FindCallers()
	starts, stops := u.Outward(start), u.Outward(stop)
	// The field has the ticker since the start of the goroutine.
	isSet := func(branch *ssa.If, holds bool) bool {
		compare, ok := branch.Cond.(*ssa.BinOp)
		return ok && engine.IsNilConst(compare.Y) && holds == (compare.Op == token.NEQ) && u.Object(compare.X) == object
	}
	for i, last := range stops {
		if !endless && waitsAnywhere(last.Parent()) {
			return nil, false
		}
		j := slices.IndexFunc(starts, func(call ssa.CallInstruction) bool { return call.Parent() == last.Parent() })
		if j < 0 {
			continue
		}
		_, isField := object.(*types.Var)
		// The search does not compare a condition in a called function with the way of the caller.
		if isField && !u.SameOwner(ticker, stop.Common().Args[0]) || slices.ContainsFunc(slices.Concat(starts[:j], stops[:i]), func(call ssa.CallInstruction) bool { return isConditional(call, isSet) }) {
			doubts = []string{doubtStop}
		}
		open, possible := follows(w, starts[j], last, object)
		return append(doubts, open...), possible
	}
	// Other code starts the goroutine with one call, and stops the ticker of the same object with a later call.
	i, isStart := u.FromOutside(starts, ticker)
	j, isStop := u.FromOutside(stops, stop.Common().Args[0])
	isUsual := func(branch *ssa.If, holds bool) bool {
		compare, ok := branch.Cond.(*ssa.BinOp)
		return isSet(branch, holds) || ok && inspect.IsError(compare.X.Type())
	}
	if !isStart || !isStop || slices.ContainsFunc(stops[:j+1], func(call ssa.CallInstruction) bool { return isConditional(call, isUsual) }) {
		return []string{doubtStop}, true
	}
	for _, call := range slices.Concat(starts[:i+1], stops[:j+1]) {
		open, _, found := c.Outcomes().WayInto(nil, call, nil, isSet)
		if !found {
			return nil, false
		}
		if open != nil {
			doubts = append(doubts, outcome.Doubt(c.Pass.Fset, open))
		}
	}
	return doubts, true
}

// follows tells if a run of one function gets from start to stop with the same object while the goroutine waits. A deferred stop runs at the end
// of the function.
func follows(w waiting, start, stop ssa.CallInstruction, object any) (doubts []string, possible bool) {
	outcomes := w.c.Outcomes()
	_, isDefer := stop.(*ssa.Defer)
	isOther := func(instr ssa.Instruction) bool {
		if store, ok := instr.(*ssa.Store); ok && !isDefer { // a new ticker in the same field
			if addr, ok := store.Addr.(*ssa.FieldAddr); ok {
				field, _ := engine.FieldVar(addr)
				return field == object
			}
		}
		return instr == object
	}
	var open *outcome.Open
	if isDefer {
		doubts, possible = outcomes.Together(start, stop)
	} else if open, _, possible = outcomes.WayInto(start, stop, isOther, nil); open != nil {
		doubts = []string{outcome.Doubt(w.c.Pass.Fset, open)}
	}
	if !possible || len(w.conditions) == 0 && len(w.signals) == 0 && len(w.signalEdges) == 0 {
		return doubts, possible
	}
	// The conditions of the function can tell that the goroutine does not wait.
	if step, found := w.wayThrough(start, stop, isOther, w.mayExclude); found {
		if step != nil && len(doubts) == 0 {
			doubts = []string{outcome.Doubt(w.c.Pass.Fset, step)}
		}
		return doubts, true
	}
	if _, found := w.wayThrough(start, stop, isOther, w.excludes); found {
		return append(doubts, doubtStop), true
	}
	return nil, false
}

// wayThrough looks for a run that gets from start to stop, and takes no step for which excludes is true. It also runs no instruction for which
// passes is true, and no receive that does not end while the goroutine waits. If stop is a defer statement, it can also come first, and the run must
// get to a return statement. open is a step that possibly no run takes, or nil.
func (w waiting) wayThrough(start, stop ssa.CallInstruction, passes func(ssa.Instruction) bool, excludes func(from, to *ssa.BasicBlock) bool) (open *outcome.Open, found bool) {
	excluded := false
	for _, call := range []ssa.CallInstruction{start, stop} {
		engine.Conditions(call, func(branch *ssa.If, holds bool) {
			to := branch.Block().Succs[0]
			if !holds {
				to = branch.Block().Succs[1]
			}
			excluded = excluded || excludes(branch.Block(), to)
		})
	}
	if excluded {
		return nil, false
	}
	isPassed := func(instr ssa.Instruction) bool { return w.signals[instr] || passes(instr) }
	open, found = w.c.Outcomes().WayPast(start, stop, isPassed, excludes)
	returns := returnsOf(stop.Parent())
	if _, isDefer := stop.(*ssa.Defer); !isDefer || open != nil || len(returns) == 0 {
		return open, found
	}
	last := start
	if found {
		last = stop
	}
	reached, open := w.c.Outcomes().WayToReturn(last, returns, isPassed, excludes)
	return open, len(reached) > 0
}

// isConditional reports whether call runs only under a condition for which isKnown is false.
func isConditional(call ssa.CallInstruction, isKnown func(branch *ssa.If, holds bool) bool) (is bool) {
	engine.Conditions(call, func(branch *ssa.If, holds bool) { is = is || !isKnown(branch, holds) })
	return is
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
