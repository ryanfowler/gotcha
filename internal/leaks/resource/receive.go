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

// CheckStuckReceivers reports a goroutine that waits for a value or for a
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
func CheckStuckReceivers(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		// The goroutines of a command stop when the command stops.
		if fn.Name() == "main" && fn.Parent() == nil && c.Pass.Pkg.Name() == "main" {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if ch, ok := instr.(*ssa.MakeChan); ok && !inspect.UnreachableBlock(b) {
					checkStuckReceiver(c, fn, ch)
				}
			}
		}
	}
}

func checkStuckReceiver(c *inspect.Checker, fn *ssa.Function, ch *ssa.MakeChan) {
	u := &feed{fn: fn, rootCh: ch}
	u.visit(ch)
	if u.escapes || len(u.receivers) == 0 {
		return
	}
	newChannel := func(instr ssa.Instruction) bool { return instr == ch }
	loops := func(instr ssa.Instruction) bool { return engine.Reaches(instr, instr, newChannel, nil) }
	r := u.receivers[0]
	getsValue := len(u.sends)+len(u.sent) > 0 // possibly before the return
	var ends []ssa.Instruction
	var ended []inspect.Edge
	wait, need, fix := "for a close of", "a close", "defer the close of the channel before the first return"
	if r.sel != nil {
		wait, need, fix = "for", "a send or a close", "select on context cancellation, or close the channel on each path"
		ends, ended = u.endings(r.exits)
		if r.exits == afterClose {
			need = "a close"
		}
		// Any alternative local channel whose select case can exit the worker
		// can also unblock and terminate it.
		for _, alt := range r.altChans {
			// Avoid duplicate reports when multiple local channels share one select:
			// report only for the earliest-declared channel in the select.
			if alt.ch.Pos() < ch.Pos() {
				return
			}
			au := &feed{fn: fn, rootCh: alt.ch}
			au.visit(alt.ch)
			if au.escapes {
				return
			}
			getsValue = getsValue || len(au.sends)+len(au.sent) > 0
			if alt.exits != never {
				altEnds, altEnded := au.endings(alt.exits)
				beforeAlt := func(instr ssa.Instruction) bool { return engine.MayPrecede(instr, r.start, alt.ch) }
				loopsAlt := func(instr ssa.Instruction) bool {
					return engine.Reaches(instr, instr, func(x ssa.Instruction) bool { return x == alt.ch }, nil)
				}
				if slices.ContainsFunc(altEnds, beforeAlt) || slices.ContainsFunc(altEnds, loopsAlt) || hasCorrelatedCondition(r.start, altEnds, nil) {
					return
				}
				ends = append(ends, altEnds...)
				ended = append(ended, altEnded...)
			}
		}
	} else {
		ends = slices.Clone(u.closes)
		if !r.untilClose {
			ends, ended = append(ends, u.sends...), u.sent
			wait, need, fix = "for", "a send or a close", "select on context cancellation, or close the channel on each path"
		}
	}
	before := func(instr ssa.Instruction) bool {
		if _, isDefer := instr.(*ssa.Defer); isDefer && engine.Dominates(instr, r.start) {
			return true
		}
		return engine.MayPrecede(instr, r.start, ch)
	}
	if slices.ContainsFunc(ends, before) || slices.ContainsFunc(ends, loops) || hasCorrelatedCondition(r.start, ends, nil) {
		return
	}
	left := leavesWaiting(c, fn, r.start, r.wait(),
		func(instr ssa.Instruction) bool { return slices.Contains(ends, instr) },
		func(from, to *ssa.BasicBlock) bool { return slices.Contains(ended, inspect.Edge{from, to}) })
	if left == nil {
		return
	}
	where, returns := showReturns(c, left.rets, "without "+need)
	evidence := []report.Evidence{
		{Pos: ch.Pos(), Label: "channel created here"},
		{Pos: r.start.Pos(), Label: "goroutine started here"},
		{Pos: r.waitPos(), Label: "goroutine waits " + wait + " the channel here", Kind: report.StepConflict},
	}
	f := c.Emit(fn, report.RuleGoroutineLeak, r.waitPos(), "goroutine-leak",
		"goroutine leaks on a channel receive",
		fmt.Sprintf("goroutine started at %s waits forever %s the channel created at %s if the caller returns%s without %s; %s",
			c.At(r.start.Pos()), wait, c.At(ch.Pos()), where, need, fix),
		append(evidence, returns...))
	left.addDoubts(c, f)
	if f != nil && getsValue && inspect.Repeats(r.wait()) && mayEnd(c, r.wait(), true) {
		f.Assume(doubtEnd)
	}
}

// loopEnd tells when the select statement of a goroutine stops its loop after it receives from a channel.
type loopEnd int

const (
	never      loopEnd = iota
	afterClose         // only after a close of the channel
	afterValue         // possibly also after a value
)

// endings returns the instructions, and the steps after a select statement, that can end a goroutine whose select statement has the channel.
func (u *feed) endings(e loopEnd) (ends []ssa.Instruction, ended []inspect.Edge) {
	if e >= afterClose {
		ends = slices.Clone(u.closes)
	}
	if e == afterValue {
		ends, ended = append(ends, u.sends...), slices.Clone(u.sent)
	}
	return ends, ended
}

type altChan struct {
	ch    *ssa.MakeChan
	exits loopEnd
}

// receiver is a goroutine that only receives from a channel (directly or via
// a blocking select whose alternatives are also local channels).
type receiver struct {
	start    *ssa.Go
	receive  *ssa.UnOp
	sel      *ssa.Select
	exits    loopEnd // for sel: the case of the primary channel
	altChans []altChan
	// untilClose is true if the goroutine continues until a close of the
	// channel. If it is false, then one value is sufficient.
	untilClose bool
}

// wait returns the instruction at which the goroutine waits.
func (r receiver) wait() ssa.Instruction {
	if r.sel != nil {
		return r.sel
	}
	return r.receive
}

func (r receiver) waitPos() token.Pos { return r.wait().Pos() }

// feed holds the uses of a channel that the function fn made.
type feed struct {
	fn        *ssa.Function
	rootCh    *ssa.MakeChan
	receivers []receiver
	closes    []ssa.Instruction // with deferred closes
	sends     []ssa.Instruction
	sent      []inspect.Edge // the edges after a select that sent a value
	escapes   bool           // the channel has a use that is not in this struct
}

func makeChanBuffered(ch *ssa.MakeChan) bool {
	if ch == nil {
		return false
	}
	k, ok := ch.Size.(*ssa.Const)
	return ok && k.Value != nil && k.Int64() > 0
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
			if !ok || x.Val != ch || inspect.SoleAllocStore(u.fn, cell) != x {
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
				if (len(x.States) == 1 && x.Blocking) || (!x.Blocking && makeChanBuffered(u.rootCh)) {
					u.sends = append(u.sends, x)
				} else if from, to := engine.CaseEdge(x, i); from != nil {
					u.sent = append(u.sent, inspect.Edge{from, to})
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
		case *ssa.DebugRef:
		case *ssa.Store:
			if x.Addr != cell { // the code keeps the address of the variable
				u.escapes = true
				return
			}
		case *ssa.UnOp:
			u.visit(x)
		case *ssa.MakeClosure:
			lit := x.Fn.(*ssa.Function)
			captured := lit.FreeVars[slices.Index(x.Bindings, ssa.Value(cell))]
			if start, ok := inspect.SoleCallOf(x).(*ssa.Go); ok {
				u.start(start, lit, captured)
				continue
			}
			if ci := inspect.SoleCallOf(x); ci != nil && onlyClosesChan(lit, captured) {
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
	var selects []*ssa.Select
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
			case *ssa.Select:
				// Track blocking selects that receive from ch.
				matched := false
				for _, st := range x.States {
					if st.Chan == values[i] {
						if st.Dir != types.RecvOnly {
							u.escapes = true
							return
						}
						matched = true
					}
				}
				if !matched || !x.Blocking {
					u.escapes = true
					return
				}
				if !slices.Contains(selects, x) {
					selects = append(selects, x)
				}
			default:
				u.escapes = true
				return
			}
		}
	}
	if fn.Blocks == nil {
		u.escapes = true
		return
	}
	if len(receives) == 0 && len(selects) == 1 {
		sel := selects[0]
		selLoops := inspect.Repeats(sel)
		closed := closedEdges(sel)
		onlyOpen := func(from, to *ssa.BasicBlock) bool { return slices.Contains(closed, inspect.Edge{from, to}) }
		exitsOf := func(caseIdx int) loopEnd {
			if !selLoops {
				return afterValue
			}
			from, to := engine.CaseEdge(sel, caseIdx)
			if from == nil {
				// Conservatively assume exit if we cannot identify case entry block.
				return afterValue
			}
			stopAtSel := func(instr ssa.Instruction) bool { return instr == sel }
			if len(to.Instrs) == 0 || inspect.UnreachableBlock(to) {
				return never
			}
			startInstr := to.Instrs[0]
			found := never
			for _, b := range fn.Blocks {
				ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
				if !ok || inspect.UnreachableBlock(b) {
					continue
				}
				if startInstr == ret || engine.Reaches(startInstr, ret, stopAtSel, onlyOpen) {
					return afterValue
				}
				if engine.Reaches(startInstr, ret, stopAtSel, nil) {
					found = afterClose
				}
			}
			return found
		}
		// Every alternative in the blocking select must be a receive from a
		// local channel created in u.fn (no external ctx.Done(), no timer, no
		// sends).
		chExits := never
		altIndex := make(map[*ssa.MakeChan]int)
		var alts []altChan
		for i, st := range sel.States {
			if st.Dir != types.RecvOnly {
				u.escapes = true
				return
			}
			exits := exitsOf(i)
			if slices.Contains(values, st.Chan) {
				chExits = max(chExits, exits)
				continue
			}
			alt := resolveLocalMakeChan(u.fn, start, st.Chan)
			if alt == nil {
				u.escapes = true
				return
			}
			if idx, ok := altIndex[alt]; ok {
				alts[idx].exits = max(alts[idx].exits, exits)
			} else {
				altIndex[alt] = len(alts)
				alts = append(alts, altChan{ch: alt, exits: exits})
			}
		}
		u.receivers = append(u.receivers, receiver{
			start:      start,
			sel:        sel,
			exits:      chExits,
			altChans:   alts,
			untilClose: false,
		})
		return
	}
	if len(receives) != 1 || len(selects) != 0 {
		u.escapes = true
		return
	}
	r := receiver{start: start, receive: receives[0]}
	loops := inspect.Repeats(r.receive)
	closed := closedEdges(r.receive)
	r.untilClose = loops && len(closed) > 0
	if loops && !r.untilClose {
		u.escapes = true
		return
	}
	onlyOpen := func(from, to *ssa.BasicBlock) bool { return slices.Contains(closed, inspect.Edge{from, to}) }
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || inspect.UnreachableBlock(b) {
			continue
		}
		// The goroutine can stop on a value.
		r.untilClose = r.untilClose && !engine.Reaches(r.receive, ret, inspect.Never, onlyOpen)
	}
	u.receivers = append(u.receivers, r)
}

// resolveLocalMakeChan traces a channel value inside a worker goroutine back
// to a *ssa.MakeChan created in outerFn, or returns nil if it is external.
func resolveLocalMakeChan(outerFn *ssa.Function, start *ssa.Go, v ssa.Value) *ssa.MakeChan {
	v = engine.Origin(v)
	if param, ok := v.(*ssa.Parameter); ok {
		if callee := start.Call.StaticCallee(); callee != nil {
			if i := slices.Index(callee.Params, param); i >= 0 && i < len(start.Call.Args) {
				v = engine.Origin(start.Call.Args[i])
			}
		}
	}
	if made, ok := v.(*ssa.MakeChan); ok && made.Parent() == outerFn {
		return made
	}
	return nil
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

// closedEdges returns the edges on which the receive, or the select statement, found a closed channel.
func closedEdges(receive ssa.Value) []inspect.Edge {
	var edges []inspect.Edge
	for _, ref := range *receive.Referrers() {
		ok, isExtract := ref.(*ssa.Extract)
		if !isExtract || ok.Index != 1 {
			continue
		}
		for _, use := range *ok.Referrers() {
			if branch, isIf := use.(*ssa.If); isIf {
				edges = append(edges, inspect.Edge{branch.Block(), branch.Block().Succs[1]})
			}
		}
	}
	return edges
}
