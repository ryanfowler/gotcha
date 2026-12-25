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
	var ends []ssa.Instruction
	var ended []inspect.Edge
	wait, need, fix := "for a close of", "a close", "defer the close of the channel before the first return"
	if r.sel != nil {
		wait, need, fix = "for", "a send or a close", "select on context cancellation, or close the channel on each path"
		if r.chExits {
			ends = append(ends, u.closes...)
			ends = append(ends, u.sends...)
			ended = append(ended, u.sent...)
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
			if alt.exits {
				altEnds := append(slices.Clone(au.closes), au.sends...)
				beforeAlt := func(instr ssa.Instruction) bool { return engine.MayPrecede(instr, r.start, alt.ch) }
				loopsAlt := func(instr ssa.Instruction) bool {
					return engine.Reaches(instr, instr, func(x ssa.Instruction) bool { return x == alt.ch }, nil)
				}
				if slices.ContainsFunc(altEnds, beforeAlt) || slices.ContainsFunc(altEnds, loopsAlt) || hasCorrelatedCondition(r.start, altEnds, nil) {
					return
				}
				ends = append(ends, altEnds...)
				ended = append(ended, au.sent...)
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
	stop := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && inspect.IsNoReturnCall(call) || slices.Contains(ends, instr)
	}
	infeasible := infeasibleEdgeFromGo(r.start)
	blocked := func(from, to *ssa.BasicBlock) bool {
		return slices.Contains(ended, inspect.Edge{from, to}) || infeasible(from, to)
	}
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || inspect.UnreachableBlock(b) || !engine.Reaches(r.start, ret, stop, blocked) {
			continue
		}
		where := ""
		evidence := []report.Evidence{
			{Pos: ch.Pos(), Label: "channel created here"},
			{Pos: r.start.Pos(), Label: "goroutine started here"},
			{Pos: r.waitPos(), Label: "goroutine waits " + wait + " the channel here", Kind: report.StepConflict},
		}
		if ret.Pos().IsValid() {
			where = " at " + c.At(ret.Pos())
			evidence = append(evidence, report.Evidence{Pos: ret.Pos(), Label: "caller can return here without " + need, Kind: report.StepConflict})
		}
		c.Emit(fn, report.RuleGoroutineLeak, r.waitPos(), "goroutine-leak",
			"goroutine leaks on a channel receive",
			fmt.Sprintf("goroutine started at %s waits forever %s the channel created at %s if the caller returns%s without %s; %s",
				c.At(r.start.Pos()), wait, c.At(ch.Pos()), where, need, fix),
			evidence)
		return
	}
}

type altChan struct {
	ch    *ssa.MakeChan
	exits bool // true if receiving from ch in the select can exit the goroutine
}

// receiver is a goroutine that only receives from a channel (directly or via
// a blocking select whose alternatives are also local channels).
type receiver struct {
	start    *ssa.Go
	receive  *ssa.UnOp
	sel      *ssa.Select
	chExits  bool // for sel: true if the primary channel's select case can exit
	altChans []altChan
	// untilClose is true if the goroutine continues until a close of the
	// channel. If it is false, then one value is sufficient.
	untilClose bool
}

func (r receiver) waitPos() token.Pos {
	if r.sel != nil {
		return r.sel.Pos()
	}
	return r.receive.Pos()
}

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
		never := func(ssa.Instruction) bool { return false }
		selLoops := engine.Reaches(sel, sel, never, nil)
		caseCanExit := func(caseIdx int) bool {
			if !selLoops {
				return true
			}
			edges := selectCaseEdges(sel, caseIdx)
			if len(edges) == 0 {
				// Conservatively assume exit if we cannot identify case entry block.
				return true
			}
			stopAtSel := func(instr ssa.Instruction) bool { return instr == sel }
			for _, e := range edges {
				if len(e[1].Instrs) == 0 || inspect.UnreachableBlock(e[1]) {
					continue
				}
				startInstr := e[1].Instrs[0]
				if _, isRet := startInstr.(*ssa.Return); isRet {
					return true
				}
				for _, b := range fn.Blocks {
					ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
					if ok && !inspect.UnreachableBlock(b) && engine.Reaches(startInstr, ret, stopAtSel, nil) {
						return true
					}
				}
			}
			return false
		}
		// Every alternative in the blocking select must be a receive from a
		// local channel created in u.fn (no external ctx.Done(), no timer, no
		// sends).
		chExits := false
		altIndex := make(map[*ssa.MakeChan]int)
		var alts []altChan
		for i, st := range sel.States {
			if st.Dir != types.RecvOnly {
				u.escapes = true
				return
			}
			exits := caseCanExit(i)
			if slices.Contains(values, st.Chan) {
				chExits = chExits || exits
				continue
			}
			alt := resolveLocalMakeChan(u.fn, start, st.Chan)
			if alt == nil {
				u.escapes = true
				return
			}
			if idx, ok := altIndex[alt]; ok {
				alts[idx].exits = alts[idx].exits || exits
			} else {
				altIndex[alt] = len(alts)
				alts = append(alts, altChan{ch: alt, exits: exits})
			}
		}
		for _, b := range fn.Blocks {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || inspect.UnreachableBlock(b) {
				continue
			}
			if !engine.Dominates(sel, ret) {
				u.escapes = true
				return
			}
		}
		u.receivers = append(u.receivers, receiver{
			start:      start,
			sel:        sel,
			chExits:    chExits,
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
	never := func(ssa.Instruction) bool { return false }
	loops := engine.Reaches(r.receive, r.receive, never, nil)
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
		// The goroutine can stop without the receive, or on a value.
		if !engine.Dominates(r.receive, ret) || loops && engine.Reaches(r.receive, ret, never, onlyOpen) {
			u.escapes = true
			return
		}
	}
	u.receivers = append(u.receivers, r)
}

// resolveLocalMakeChan traces a channel value inside a worker goroutine back
// to a *ssa.MakeChan created in outerFn, or returns nil if it is external.
func resolveLocalMakeChan(outerFn *ssa.Function, start *ssa.Go, v ssa.Value) *ssa.MakeChan {
	for range 8 {
		if v == nil {
			return nil
		}
		switch x := v.(type) {
		case *ssa.MakeChan:
			if x.Parent() == outerFn {
				return x
			}
			return nil
		case *ssa.Alloc:
			val, ok := engine.SoleValue(x)
			if !ok {
				return nil
			}
			v = val
		case *ssa.ChangeType:
			v = x.X
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if fv, ok := x.X.(*ssa.FreeVar); ok {
					val, ok := engine.CapturedValue(fv)
					if !ok {
						return nil
					}
					v = val
					continue
				}
				if alloc, ok := x.X.(*ssa.Alloc); ok {
					val, ok := engine.SoleValue(alloc)
					if !ok {
						return nil
					}
					v = val
					continue
				}
			}
			return nil
		case *ssa.Parameter:
			if start == nil || start.Call.IsInvoke() {
				return nil
			}
			callee := start.Call.StaticCallee()
			if callee == nil {
				return nil
			}
			idx := slices.Index(callee.Params, x)
			if idx < 0 || idx >= len(start.Call.Args) {
				return nil
			}
			v = start.Call.Args[idx]
		default:
			return nil
		}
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
func closedEdges(receive *ssa.UnOp) []inspect.Edge {
	if !receive.CommaOk {
		return nil
	}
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
