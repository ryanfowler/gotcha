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

// checkStuckReceivers reports a goroutine that waits for a value or for a
// close of a local channel, if the function that made the channel can return
// first. No other code can then send to the channel or close it:
//
//	jobs := make(chan job)
//	go func() {
//		for j := range jobs {
//			run(j)
//		}
//	}()
//	list, err := load()
//	if err != nil {
//		return err // the goroutine waits forever
//	}
//	...
//	close(jobs)
func (c *checker) checkStuckReceivers() {
	for _, fn := range c.prog.Funcs {
		// The goroutines of a command stop when the command stops.
		if fn.Name() == "main" && fn.Parent() == nil && c.pass.Pkg.Name() == "main" {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if ch, ok := instr.(*ssa.MakeChan); ok && !unreachableBlock(b) {
					c.checkStuckReceiver(fn, ch)
				}
			}
		}
	}
}

func (c *checker) checkStuckReceiver(fn *ssa.Function, ch *ssa.MakeChan) {
	u := &feed{fn: fn}
	u.visit(ch)
	if u.escapes || len(u.receivers) == 0 {
		return
	}
	newChannel := func(instr ssa.Instruction) bool { return instr == ch }
	loops := func(instr ssa.Instruction) bool { return engine.Reaches(instr, instr, newChannel, nil) }
	for _, r := range u.receivers {
		// A value ends a single receive, but it can go to a different receiver.
		if !r.untilClose && (len(u.receivers) > 1 || loops(r.start)) {
			return
		}
	}
	r := u.receivers[0]
	ends := slices.Clone(u.closes)
	wait, need, fix := "for a close of", "a close", "defer the close of the channel before the first return"
	var ended []edge
	if !r.untilClose {
		ends, ended = append(ends, u.sends...), u.sent
		wait, need, fix = "for", "a send or a close", "select on context cancellation, or close the channel on each path"
	}
	before := func(instr ssa.Instruction) bool { return engine.MayPrecede(instr, r.start, ch) }
	if slices.ContainsFunc(ends, before) || slices.ContainsFunc(ends, loops) || hasCorrelatedCondition(r.start, ends, nil) {
		return
	}
	stop := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && isNoReturnCall(call) || slices.Contains(ends, instr)
	}
	infeasible := infeasibleEdgeFromGo(r.start)
	blocked := func(from, to *ssa.BasicBlock) bool {
		return slices.Contains(ended, edge{from, to}) || infeasible(from, to)
	}
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || unreachableBlock(b) || !engine.Reaches(r.start, ret, stop, blocked) {
			continue
		}
		where := ""
		evidence := []report.Evidence{
			{Pos: ch.Pos(), Label: "channel created here"},
			{Pos: r.start.Pos(), Label: "goroutine started here"},
			{Pos: r.receive.Pos(), Label: "goroutine waits " + wait + " the channel here", Kind: report.StepConflict},
		}
		if ret.Pos().IsValid() {
			where = " at " + c.at(ret.Pos())
			evidence = append(evidence, report.Evidence{Pos: ret.Pos(), Label: "caller can return here without " + need, Kind: report.StepConflict})
		}
		c.emit(fn, report.RuleGoroutineLeak, r.receive.Pos(), "goroutine-leak",
			"goroutine leaks on a channel receive",
			fmt.Sprintf("goroutine started at %s waits forever %s the channel created at %s if the caller returns%s without %s; %s",
				c.at(r.start.Pos()), wait, c.at(ch.Pos()), where, need, fix),
			evidence)
		return
	}
}

// receiver is a goroutine that only receives from a channel.
type receiver struct {
	start   *ssa.Go
	receive *ssa.UnOp
	// untilClose is true if the goroutine continues until a close of the
	// channel. If it is false, then one value is sufficient.
	untilClose bool
}

// feed holds the uses of a channel that the function fn made.
type feed struct {
	fn        *ssa.Function
	receivers []receiver
	closes    []ssa.Instruction // with deferred closes
	sends     []ssa.Instruction
	sent      []edge // the edges after a select that sent a value
	escapes   bool   // the channel has a use that is not in this struct
}

// visit examines the uses of ch, a value of the channel in fn.
func (u *feed) visit(ch ssa.Value) {
	for _, ref := range *ch.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.ChangeType:
			u.visit(x)
		case *ssa.Store:
			cell, ok := x.Addr.(*ssa.Alloc)
			if !ok || x.Val != ch || soleAllocStore(u.fn, cell) != x {
				u.escapes = true
				return
			}
			u.visitCell(cell)
		case *ssa.Send:
			if x.Chan != ch {
				u.escapes = true
				return
			}
			u.sends = append(u.sends, x)
		case *ssa.Select:
			for i, state := range x.States {
				if state.Chan != ch {
					continue
				}
				if state.Dir != types.SendOnly {
					u.escapes = true
					return
				}
				if len(x.States) == 1 && x.Blocking {
					u.sends = append(u.sends, x)
				} else {
					u.sent = append(u.sent, selectCaseEdges(x, i)...)
				}
			}
		case *ssa.Go:
			callee := x.Call.StaticCallee()
			i := slices.Index(x.Call.Args, ch)
			if callee == nil || i < 0 || i >= len(callee.Params) {
				u.escapes = true
				return
			}
			u.start(x, callee, callee.Params[i])
		case ssa.CallInstruction:
			if b, ok := x.Common().Value.(*ssa.Builtin); ok && b.Name() == "close" {
				u.closes = append(u.closes, x)
				continue
			}
			if u.isCloseHelperCall(x, ch) {
				u.closes = append(u.closes, x)
				continue
			}
			u.escapes = true
			return
		default:
			u.escapes = true
			return
		}
	}
}

// visitCell examines the uses of the variable that holds the channel.
func (u *feed) visitCell(cell *ssa.Alloc) {
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.Store:
		case *ssa.UnOp:
			u.visit(x)
		case *ssa.MakeClosure:
			lit := x.Fn.(*ssa.Function)
			captured := lit.FreeVars[slices.Index(x.Bindings, ssa.Value(cell))]
			if start := soleGoOfClosure(x); start != nil {
				u.start(start, lit, captured)
				continue
			}
			if ci := soleCallOrDeferOfClosure(x); ci != nil && onlyClosesChan(lit, captured) {
				u.closes = append(u.closes, ci)
				continue
			}
			u.escapes = true
			return
		default:
			u.escapes = true
			return
		}
	}
}

// start examines the goroutine that start runs. ch is the channel, or the
// variable that holds it, in the function fn of the goroutine.
func (u *feed) start(start *ssa.Go, fn *ssa.Function, ch ssa.Value) {
	values := []ssa.Value{ch}
	var receives []*ssa.UnOp
	for i := 0; i < len(values); i++ {
		for _, ref := range *values[i].Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.UnOp:
				if x.Op == token.ARROW {
					receives = append(receives, x)
				} else {
					values = append(values, x)
				}
			default:
				u.escapes = true
				return
			}
		}
	}
	if len(receives) != 1 || fn.Blocks == nil {
		u.escapes = true
		return
	}
	r := receiver{start: start, receive: receives[0]}
	never := func(ssa.Instruction) bool { return false }
	loops := engine.Reaches(r.receive, r.receive, never, nil)
	closed := closedEdges(r.receive)
	r.untilClose = loops && len(closed) > 0
	if loops && !r.untilClose {
		u.escapes = true
		return
	}
	onlyOpen := func(from, to *ssa.BasicBlock) bool { return slices.Contains(closed, edge{from, to}) }
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || unreachableBlock(b) {
			continue
		}
		// The goroutine can stop without the receive, or on a value.
		if !engine.Dominates(r.receive, ret) || loops && engine.Reaches(r.receive, ret, never, onlyOpen) {
			u.escapes = true
			return
		}
	}
	u.receivers = append(u.receivers, r)
}

// isCloseHelperCall reports whether ci is a direct or deferred call to a local
// function or closure that only closes the parameter corresponding to ch.
func (u *feed) isCloseHelperCall(ci ssa.CallInstruction, ch ssa.Value) bool {
	if _, isGo := ci.(*ssa.Go); isGo {
		return false
	}
	common := ci.Common()
	if common.IsInvoke() {
		return false
	}
	callee := common.StaticCallee()
	if callee == nil || callee.Pkg != u.fn.Pkg || len(callee.Blocks) == 0 {
		return false
	}
	if len(common.Args) != len(callee.Params) {
		return false
	}
	matched := false
	for i, arg := range common.Args {
		if arg == ch {
			if !onlyClosesChan(callee, callee.Params[i]) {
				return false
			}
			matched = true
		}
	}
	return matched
}

// soleCallOrDeferOfClosure returns the single *ssa.Call or *ssa.Defer that
// invokes mc, or nil if mc has any other non-debug referrer.
func soleCallOrDeferOfClosure(mc *ssa.MakeClosure) ssa.Instruction {
	refs := mc.Referrers()
	if refs == nil {
		return nil
	}
	var ci ssa.Instruction
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Call:
			if x.Call.Value != mc || ci != nil {
				return nil
			}
			ci = x
		case *ssa.Defer:
			if x.Call.Value != mc || ci != nil {
				return nil
			}
			ci = x
		default:
			return nil
		}
	}
	return ci
}

// onlyClosesChan reports whether fn has a body, contains at least one
// (possibly conditional) close of ch, and performs no other operation on ch
// besides nil checks. Treating a conditional close as ending the path is
// conservative (it can only suppress a leak report, never cause a false positive).
func onlyClosesChan(fn *ssa.Function, ch ssa.Value) bool {
	if fn == nil || len(fn.Blocks) == 0 {
		return false
	}
	seen := map[ssa.Value]bool{ch: true}
	queue := []ssa.Value{ch}
	closed := false
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		refs := v.Referrers()
		if refs == nil {
			continue
		}
		for _, ref := range *refs {
			switch x := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.ChangeType:
				if !seen[x] {
					seen[x] = true
					queue = append(queue, x)
				}
			case *ssa.UnOp:
				if x.Op != token.MUL {
					return false
				}
				if !seen[x] {
					seen[x] = true
					queue = append(queue, x)
				}
			case *ssa.BinOp:
				if x.Op != token.EQL && x.Op != token.NEQ {
					return false
				}
				other := x.Y
				if other == v {
					other = x.X
				}
				k, ok := other.(*ssa.Const)
				if !ok || !k.IsNil() {
					return false
				}
			case *ssa.Call:
				if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" && len(x.Call.Args) == 1 && x.Call.Args[0] == v {
					closed = true
					continue
				}
				return false
			case *ssa.Defer:
				if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" && len(x.Call.Args) == 1 && x.Call.Args[0] == v {
					closed = true
					continue
				}
				return false
			default:
				return false
			}
		}
	}
	return closed
}

// closedEdges returns the edges on which the receive found a closed channel.
func closedEdges(receive *ssa.UnOp) []edge {
	if !receive.CommaOk {
		return nil
	}
	var edges []edge
	for _, ref := range *receive.Referrers() {
		ok, isExtract := ref.(*ssa.Extract)
		if !isExtract || ok.Index != 1 {
			continue
		}
		for _, use := range *ok.Referrers() {
			if branch, isIf := use.(*ssa.If); isIf {
				edges = append(edges, edge{branch.Block(), branch.Block().Succs[1]})
			}
		}
	}
	return edges
}
