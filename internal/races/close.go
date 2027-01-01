package races

import (
	"fmt"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

type chanSend struct {
	instr ssa.Instruction
	ch    ssa.Value
	pos   token.Pos
}

type chanClose struct {
	instr          ssa.Instruction
	ch             ssa.Value
	pos            token.Pos
	inHelper       ssa.Instruction // the close in the function that instr calls, or nil
	maySkipOnPanic bool
}

// checkChannelClose reports functions that close the same channel more than once
// on the same execution path (double-close), or send on a channel after closing
// it on the same execution path (send-after-close).
func (c *checker) checkChannelClose() {
	checkDC := c.cfg.enabled(report.RuleDoubleClose)
	checkSAC := c.cfg.enabled(report.RuleSendAfterClose)
	for _, fn := range c.prog.Funcs {
		if len(fn.Blocks) == 0 || c.skip(fn.Pos()) {
			continue
		}
		var directCloses []chanClose
		var deferCloses []chanClose
		var sends []chanSend
		var deferSends []chanSend
		var deferSkips []*ssa.Defer
		hasRecover := false
		for _, b := range fn.Blocks {
			if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) {
				continue
			}
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Call:
					if isCloseBuiltin(&x.Call) {
						directCloses = append(directCloses, chanClose{instr: x, ch: x.Call.Args[0], pos: x.Pos()})
					} else if isRecoverBuiltin(&x.Call) {
						hasRecover = true
					} else {
						for _, cc := range c.unconditionalHelperClosedChans(&x.Call) {
							directCloses = append(directCloses, chanClose{instr: x, ch: cc.ch, pos: x.Pos(), inHelper: cc.at, maySkipOnPanic: cc.maySkipOnPanic})
						}
					}
				case *ssa.Defer:
					if isCloseBuiltin(&x.Call) {
						deferCloses = append(deferCloses, chanClose{instr: x, ch: x.Call.Args[0], pos: x.Pos()})
					} else if c.deferCallsRecover(x) {
						hasRecover = true
					} else {
						if c.deferSkipsLaterDefers(x) {
							deferSkips = append(deferSkips, x)
						}
						for _, cc := range c.deferClosureChans(x, false) {
							deferCloses = append(deferCloses, chanClose{instr: x, ch: cc.ch, pos: x.Pos()})
						}
						if checkSAC {
							for _, cc := range c.deferClosureChans(x, true) {
								deferSends = append(deferSends, chanSend{instr: x, ch: cc.ch, pos: x.Pos()})
							}
						}
					}
				case *ssa.Send:
					if checkSAC {
						sends = append(sends, chanSend{instr: x, ch: x.Chan, pos: x.Pos()})
					}
				case *ssa.Select:
					if checkSAC {
						for _, st := range x.States {
							if st.Dir == types.SendOnly {
								pos := st.Pos
								if !pos.IsValid() {
									pos = x.Pos()
								}
								sends = append(sends, chanSend{instr: x, ch: st.Chan, pos: pos})
							}
						}
					}
				}
			}
		}
		if hasRecover {
			continue
		}

		var runDefers []*ssa.RunDefers
		if len(deferCloses) > 0 || len(deferSends) > 0 {
			runDefers = c.reachableRunDefers(fn)
		}

		// send-after-close: direct close(ch) dominating a send on the same channel.
		if checkSAC && len(directCloses) > 0 && len(sends) > 0 {
			for _, s := range sends {
				if engine.Excluded(s.instr.Block()) {
					continue
				}
				for _, c1 := range directCloses {
					if engine.Excluded(c1.instr.Block()) || !engine.Dominates(c1.instr, s.instr) {
						continue
					}
					loc, ok := c.sameCloseChannel(c1.ch, s.ch)
					if !ok || c.prog.AfterNoReturn(s.instr) {
						continue
					}
					open, closes := c.closesAt(c1, true)
					if !closes {
						break // the send does not run
					}
					evidence := []report.Evidence{
						{Pos: c1.pos, Label: fmt.Sprintf("%s closed here", loc), Kind: report.StepConflict},
						{Pos: s.pos, Label: fmt.Sprintf("send on closed %s here", loc), Kind: report.StepConflict},
					}
					assume(c.emitTogether([]ssa.Instruction{c1.instr, s.instr}, report.RuleSendAfterClose, s.pos, loc.String(),
						fmt.Sprintf("send on channel %s after it was closed", loc),
						fmt.Sprintf("channel %s is sent on here after already being closed at %s; sending on a closed channel panics",
							loc, c.at(c1.pos)),
						evidence), open)
					break
				}
			}
		}

		// send-after-close (deferred): direct close(ch) + deferred send on ch,
		// or LIFO defer order where deferred send is registered before defer close(ch).
		if checkSAC && len(deferSends) > 0 {
			noStop := func(ssa.Instruction) bool { return false }
			for _, ds := range deferSends {
				if engine.Excluded(ds.instr.Block()) || deferStoppedByLaterExit(ds.instr, deferSkips, runDefers) {
					continue
				}
				reported := false
				for _, c1 := range directCloses {
					if engine.Excluded(c1.instr.Block()) || c1.maySkipOnPanic {
						continue
					}
					loc, ok := c.sameCloseChannel(c1.ch, ds.ch)
					if !ok {
						continue
					}
					var exitPos token.Pos
					var hit bool
					for _, rd := range runDefers {
						if engine.Dominates(ds.instr, rd) && engine.Dominates(c1.instr, rd) {
							exitPos = engine.ReturnPos(rd.Block())
							hit = true
							break
						}
					}
					if !hit && (engine.Dominates(ds.instr, c1.instr) || (engine.Reaches(ds.instr, c1.instr, noStop, nil) && !exclude(ds.instr, c1.instr))) && !c.prog.AfterNoReturn(c1.instr) {
						exitPos, hit = canReachDeferRun(c1.instr)
					}
					if !hit && engine.Dominates(c1.instr, ds.instr) && !c.prog.AfterNoReturn(ds.instr) {
						exitPos, hit = canReachDeferRun(ds.instr)
					}
					if !hit {
						continue
					}
					evidence := []report.Evidence{
						{Pos: c1.pos, Label: fmt.Sprintf("%s closed here", loc), Kind: report.StepConflict},
						{Pos: ds.pos, Label: fmt.Sprintf("deferred send on %s registered here", loc), Kind: report.StepConflict},
					}
					if exitPos.IsValid() {
						evidence = append(evidence, report.Evidence{
							Pos:   exitPos,
							Label: fmt.Sprintf("deferred send on closed %s runs here", loc),
							Kind:  report.StepConflict,
						})
					}
					c.emitTogether([]ssa.Instruction{ds.instr, c1.instr}, report.RuleSendAfterClose, ds.pos, loc.String(),
						fmt.Sprintf("deferred send on channel %s after it was closed", loc),
						fmt.Sprintf("deferred send on channel %s runs after %s was closed at %s; sending on a closed channel panics",
							loc, loc, c.at(c1.pos)),
						evidence)
					reported = true
					break
				}
				if reported {
					continue
				}
				// LIFO defer order: ds registered before dc => dc (close) runs first,
				// then ds (send) runs on the closed channel.
				for _, dc := range deferCloses {
					if dc.instr == ds.instr || engine.Excluded(dc.instr.Block()) || !engine.Dominates(ds.instr, dc.instr) {
						continue
					}
					loc, ok := c.sameCloseChannel(dc.ch, ds.ch)
					if !ok || c.prog.AfterNoReturn(dc.instr) {
						continue
					}
					exitPos, hit := canReachDeferRun(dc.instr)
					if !hit {
						continue
					}
					evidence := []report.Evidence{
						{Pos: ds.pos, Label: fmt.Sprintf("deferred send on %s registered first (runs second)", loc), Kind: report.StepConflict},
						{Pos: dc.pos, Label: fmt.Sprintf("deferred close of %s registered second (runs first)", loc), Kind: report.StepConflict},
					}
					if exitPos.IsValid() {
						evidence = append(evidence, report.Evidence{
							Pos:   exitPos,
							Label: fmt.Sprintf("deferred close runs before deferred send here"),
							Kind:  report.StepConflict,
						})
					}
					c.emitTogether([]ssa.Instruction{ds.instr, dc.instr}, report.RuleSendAfterClose, ds.pos, loc.String(),
						fmt.Sprintf("deferred send on channel %s runs after deferred close", loc),
						fmt.Sprintf("deferred send on channel %s is registered before deferred close at %s; because defers run in LIFO order, the channel is closed before the send executes",
							loc, c.at(dc.pos)),
						evidence)
					break
				}
			}
		}

		if !checkDC || len(directCloses)+len(deferCloses) < 2 {
			continue
		}

		// Case 1: direct close followed by a second direct close dominated by it.
		for _, c2 := range directCloses {
			if engine.Excluded(c2.instr.Block()) {
				continue
			}
			for _, c1 := range directCloses {
				if c1.instr == c2.instr || engine.Excluded(c1.instr.Block()) {
					continue
				}
				if !engine.Dominates(c1.instr, c2.instr) {
					continue
				}
				loc, ok := c.sameCloseChannel(c1.ch, c2.ch)
				if !ok || c.prog.AfterNoReturn(c2.instr) {
					continue
				}
				open, closes := c.closesAt(c1, true)
				again, closesAgain := c.closesAt(c2, false)
				if !closes || !closesAgain {
					break // the second close does not run
				}
				evidence := []report.Evidence{
					{Pos: c1.pos, Label: fmt.Sprintf("%s already closed here", loc), Kind: report.StepConflict},
					{Pos: c2.pos, Label: fmt.Sprintf("%s closed again here", loc), Kind: report.StepConflict},
				}
				assume(c.emitTogether([]ssa.Instruction{c1.instr, c2.instr}, report.RuleDoubleClose, c2.pos, loc.String(),
					fmt.Sprintf("channel %s is closed more than once", loc),
					fmt.Sprintf("channel %s is closed again here after already being closed at %s; closing a closed channel panics",
						loc, c.at(c1.pos)),
					evidence), append(open, again...))
				break
			}
		}

		if len(deferCloses) == 0 {
			continue
		}
		// Case 2: duplicate defer close(ch) both dominating a reachable RunDefers,
		// or d1 dominating d2 where d2 can reach a defer-running exit.
		reportedDefer := make(map[int]bool)
		for i, d2 := range deferCloses {
			if engine.Excluded(d2.instr.Block()) || deferStoppedByLaterExit(d2.instr, deferSkips, runDefers) {
				continue
			}
			for j, d1 := range deferCloses {
				if j == i || engine.Excluded(d1.instr.Block()) || deferStoppedByLaterExit(d1.instr, deferSkips, runDefers) || !engine.Dominates(d1.instr, d2.instr) {
					continue
				}
				loc, ok := c.sameCloseChannel(d1.ch, d2.ch)
				if !ok || c.prog.AfterNoReturn(d2.instr) {
					continue
				}
				if _, ok := canReachDeferRun(d2.instr); !ok {
					continue
				}
				reportedDefer[i] = true
				evidence := []report.Evidence{
					{Pos: d1.pos, Label: fmt.Sprintf("deferred close of %s registered here", loc), Kind: report.StepConflict},
					{Pos: d2.pos, Label: fmt.Sprintf("duplicate deferred close of %s registered here", loc), Kind: report.StepConflict},
				}
				c.emitTogether([]ssa.Instruction{d1.instr, d2.instr}, report.RuleDoubleClose, d2.pos, loc.String(),
					fmt.Sprintf("channel %s is closed more than once", loc),
					fmt.Sprintf("channel %s has a duplicate deferred close here (already deferred at %s); closing a closed channel panics",
						loc, c.at(d1.pos)),
					evidence)
				break
			}
		}

		// Case 3: direct close(ch) combined with defer close(ch) on a path that
		// runs deferred calls (normal return, panic, t.Fatal/Skip, or runtime.Goexit).
		// Anchor once at the direct close (the line to remove or ignore).
		for _, c1 := range directCloses {
			if engine.Excluded(c1.instr.Block()) {
				continue
			}
			for di, d := range deferCloses {
				if reportedDefer[di] || engine.Excluded(d.instr.Block()) || deferStoppedByLaterExit(d.instr, deferSkips, runDefers) {
					continue
				}
				loc, ok := c.sameCloseChannel(c1.ch, d.ch)
				if !ok {
					continue
				}
				exitPos, hit := c.commonDeferRun(d.instr, c1.instr, runDefers)
				if !hit {
					continue
				}
				open, closes := c.closesAt(c1, engine.Dominates(c1.instr, d.instr))
				if !closes {
					continue
				}
				evidence := []report.Evidence{
					{Pos: d.pos, Label: fmt.Sprintf("deferred close of %s registered here", loc)},
					{Pos: c1.pos, Label: fmt.Sprintf("%s explicitly closed here", loc), Kind: report.StepConflict},
				}
				if exitPos.IsValid() {
					evidence = append(evidence, report.Evidence{
						Pos:   exitPos,
						Label: fmt.Sprintf("deferred close of %s runs again here", loc),
						Kind:  report.StepConflict,
					})
				}
				assume(c.emitTogether([]ssa.Instruction{d.instr, c1.instr}, report.RuleDoubleClose, c1.pos, loc.String(),
					fmt.Sprintf("channel %s is closed more than once", loc),
					fmt.Sprintf("channel %s is closed here and again by deferred close at %s; closing a closed channel panics",
						loc, c.at(d.pos)),
					evidence), open)
				break
			}
		}
	}
}

// closesAt tells if a run that does cc closes the channel. A helper can stop before its close, as in if !ok { panic("not ok") }. If returns is
// true, the helper must also return, because code after the call is part of the defect. The results are the same as for outcome.Results.Through.
func (c *checker) closesAt(cc chanClose, returns bool) (assumptions []string, possible bool) {
	if cc.inHelper == nil {
		return nil, true
	}
	if !returns {
		return c.outcomes.Through(cc.instr, cc.inHelper)
	}
	for _, b := range cc.inHelper.Parent().Blocks { // the close is before each return
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || engine.Excluded(b) {
			continue
		}
		open, found := c.outcomes.Through(cc.instr, ret)
		if found && len(open) == 0 {
			return nil, true
		}
		if found && !possible {
			assumptions, possible = open, true
		}
	}
	return assumptions, possible
}

// helperChanClose is a close of the channel ch, or a send on it, at the instruction at of a helper.
type helperChanClose struct {
	ch             ssa.Value
	at             ssa.Instruction
	maySkipOnPanic bool
}

// unconditionalHelperClosedChans returns any channel arguments passed to a
// local static helper that unconditionally closes that parameter on every
// normal return without calling recover().
func (c *checker) unconditionalHelperClosedChans(common *ssa.CallCommon) []helperChanClose {
	if common.IsInvoke() {
		return nil
	}
	callee := common.StaticCallee()
	if callee == nil || !c.isLocal(callee) || len(callee.Blocks) == 0 {
		return nil
	}
	return c.unconditionalChansInCallee(helperKey{callee: callee}, nil, common.Args, nil)
}

func (c *checker) deferCalleeAndBindings(d *ssa.Defer) (*ssa.Function, []ssa.Value) {
	if d.Call.IsInvoke() {
		return nil, nil
	}
	var clFn *ssa.Function
	var bindings []ssa.Value
	switch v := d.Call.Value.(type) {
	case *ssa.MakeClosure:
		clFn, _ = v.Fn.(*ssa.Function)
		bindings = v.Bindings
	case *ssa.Function:
		clFn = v
	default:
		return nil, nil
	}
	if clFn == nil || !c.isLocal(clFn) || len(clFn.Blocks) == 0 {
		return nil, nil
	}
	return clFn, bindings
}

// reachableRunDefers returns the RunDefers instructions of fn that are
// reachable and not after a no-return call.
func (c *checker) reachableRunDefers(fn *ssa.Function) []*ssa.RunDefers {
	var runDefers []*ssa.RunDefers
	for _, b := range fn.Blocks {
		if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || engine.Excluded(b) {
			continue
		}
		for _, instr := range b.Instrs {
			if rd, ok := instr.(*ssa.RunDefers); ok && !c.prog.AfterNoReturn(rd) {
				runDefers = append(runDefers, rd)
			}
		}
	}
	return runDefers
}

// commonDeferRun reports whether deferred and direct both run on a path that
// executes deferred calls, returning the exit position when known.
func (c *checker) commonDeferRun(deferred, direct ssa.Instruction, runDefers []*ssa.RunDefers) (token.Pos, bool) {
	for _, rd := range runDefers {
		if engine.Dominates(deferred, rd) && engine.Dominates(direct, rd) {
			return engine.ReturnPos(rd.Block()), true
		}
	}
	if engine.Dominates(deferred, direct) && !c.prog.AfterNoReturn(direct) {
		return canReachDeferRun(direct)
	}
	if engine.Dominates(direct, deferred) && !c.prog.AfterNoReturn(deferred) {
		return canReachDeferRun(deferred)
	}
	return token.NoPos, false
}

// deferClosureChans returns any outer channel values unconditionally closed
// (or sent on when wantSends is true) by a deferred closure or local helper
// call without calling recover().
func (c *checker) deferClosureChans(d *ssa.Defer, wantSends bool) []helperChanClose {
	clFn, bindings := c.deferCalleeAndBindings(d)
	if clFn == nil {
		return nil
	}
	return c.unconditionalChansInCallee(helperKey{callee: clFn, deferred: true, wantSends: wantSends}, bindings, d.Call.Args, d)
}

// helperKey names a result of chansIn.
type helperKey struct {
	callee              *ssa.Function
	deferred, wantSends bool
	nested              bool // the caller is a different helper
}

// chansIn returns the channels, as values of callee, that each return of callee has closed, or on which it has sent if wantSends is true.
// For a deferred callee, also each panic has done this. The checker keeps the result, because a long function can call itself many times.
func (c *checker) chansIn(key helperKey) []helperChanClose {
	out, ok := c.helperChans[key]
	if !ok {
		out = c.findChansIn(key)
		c.helperChans[key] = out
	}
	return out
}

func (c *checker) findChansIn(key helperKey) []helperChanClose {
	callee, wantSends := key.callee, key.wantSends
	type chanOp struct {
		instr ssa.Instruction
		ch    ssa.Value
	}
	var ops []chanOp
	var rets []*ssa.Return
	var panicExits []ssa.Instruction
	for _, b := range callee.Blocks {
		if b == callee.Recover || (b != callee.Blocks[0] && len(b.Preds) == 0) || engine.Excluded(b) {
			continue
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Call:
				if isRecoverBuiltin(&x.Call) {
					return nil
				}
				if !wantSends && isCloseBuiltin(&x.Call) {
					ops = append(ops, chanOp{instr: x, ch: x.Call.Args[0]})
				} else if wantSends && !key.nested && !x.Call.IsInvoke() {
					if sub := x.Call.StaticCallee(); sub != nil && sub != callee && c.isLocal(sub) && len(sub.Blocks) > 0 {
						for _, sc := range c.unconditionalChansInCallee(helperKey{sub, key.deferred, true, true}, nil, x.Call.Args, nil) {
							ops = append(ops, chanOp{instr: x, ch: sc.ch})
						}
					}
				}
				if endsGoroutine(x) {
					panicExits = append(panicExits, x)
				}
			case *ssa.Defer:
				if c.deferCallsRecover(x) {
					return nil
				}
			case *ssa.Send:
				if wantSends {
					ops = append(ops, chanOp{instr: x, ch: x.Chan})
				}
			case *ssa.Panic:
				panicExits = append(panicExits, x)
			case *ssa.Return:
				rets = append(rets, x)
			}
		}
	}
	if len(rets) == 0 && (!key.deferred || len(panicExits) == 0) {
		return nil
	}
	var out []helperChanClose
	for _, op := range ops {
		if maySkipOnPanic := !engine.DominatesAll(op.instr, panicExits); engine.DominatesAll(op.instr, rets) && !(key.deferred && maySkipOnPanic) {
			out = append(out, helperChanClose{ch: unwrapCloseChan(op.ch), at: op.instr, maySkipOnPanic: maySkipOnPanic})
		}
	}
	return out
}

// unconditionalChansInCallee returns the result of chansIn as values of the caller, which supplies bindings and args. deferInstr is the
// defer statement if the callee is a deferred function literal.
func (c *checker) unconditionalChansInCallee(key helperKey, bindings, args []ssa.Value, deferInstr *ssa.Defer) []helperChanClose {
	noStop := func(ssa.Instruction) bool { return false }
	var out []helperChanClose
	for _, op := range c.chansIn(key) {
		var outer ssa.Value
		if load, ok := op.ch.(*ssa.UnOp); ok && isLoad(load) {
			if fv, ok := load.X.(*ssa.FreeVar); ok {
				for i, cfv := range key.callee.FreeVars {
					if cfv == fv && i < len(bindings) {
						if st, ok := engine.LocalStore(bindings[i]); ok {
							// For a deferred closure, require the sole store to
							// execute once before the defer (not inside a loop
							// that replaces the captured channel later).
							if deferInstr == nil || (engine.Dominates(st, deferInstr) && !engine.Reaches(st, st, noStop, nil)) {
								outer = st.Val
							}
						}
						break
					}
				}
			}
		} else if param, ok := op.ch.(*ssa.Parameter); ok {
			for i, cp := range key.callee.Params {
				if cp == param && i < len(args) {
					outer = args[i]
					break
				}
			}
		}
		if outer != nil {
			out = append(out, helperChanClose{ch: outer, at: op.at, maySkipOnPanic: op.maySkipOnPanic})
		}
	}
	return out
}

func (c *checker) deferSkipsLaterDefers(d *ssa.Defer) bool {
	if skipsDefers(d) {
		return true
	}
	clFn, _ := c.deferCalleeAndBindings(d)
	if clFn == nil {
		return false
	}
	for _, b := range clFn.Blocks {
		if engine.Excluded(b) {
			continue
		}
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && skipsDefers(call) {
				return true
			}
		}
	}
	return false
}

// deferStoppedByLaterExit reports whether a later defer (such as defer os.Exit(1))
// is registered after target and dominates every defer-running exit reachable
// from target, preventing target from ever executing under LIFO order.
func deferStoppedByLaterExit(target ssa.Instruction, deferSkips []*ssa.Defer, runDefers []*ssa.RunDefers) bool {
	if len(deferSkips) == 0 {
		return false
	}
	noStop := func(ssa.Instruction) bool { return false }
	for _, skip := range deferSkips {
		if skip == target || engine.Excluded(skip.Block()) || !engine.Dominates(target, skip) {
			continue
		}
		blocksAll := true
		anyReachable := false
		for _, rd := range runDefers {
			if engine.Reaches(target, rd, noStop, nil) {
				anyReachable = true
				if !engine.Dominates(skip, rd) {
					blocksAll = false
					break
				}
			}
		}
		if anyReachable && blocksAll {
			return true
		}
	}
	return false
}

func isCloseBuiltin(common *ssa.CallCommon) bool {
	b, ok := common.Value.(*ssa.Builtin)
	return ok && b.Name() == "close" && len(common.Args) == 1
}

func isRecoverBuiltin(common *ssa.CallCommon) bool {
	b, ok := common.Value.(*ssa.Builtin)
	return ok && b.Name() == "recover"
}

func (c *checker) deferCallsRecover(d *ssa.Defer) bool {
	callee := c.callee(d)
	if callee == nil {
		if fn := engine.FuncValue(d.Call.Value); fn != nil && c.isLocal(fn) {
			callee = fn
		}
	}
	if callee == nil {
		return false
	}
	return engine.AnyInstr(callee, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && isRecoverBuiltin(&call.Call)
	})
}

// skipsDefers reports whether call terminates the process without running
// deferred functions (os.Exit, syscall.Exit, log.Fatal*).
func skipsDefers(call ssa.CallInstruction) bool {
	obj := calleeObject(call.Common())
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	name := obj.Name()
	switch obj.Pkg().Path() {
	case "os", "syscall":
		return name == "Exit"
	case "log":
		return strings.HasPrefix(name, "Fatal")
	}
	return false
}

func isLogPanic(call *ssa.Call) bool {
	obj := calleeObject(&call.Call)
	return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "log" && strings.HasPrefix(obj.Name(), "Panic")
}

// canReachDeferRun reports whether src can reach an exit that runs deferred
// calls (*ssa.RunDefers, explicit *ssa.Panic, runtime.Goexit, or
// testing.FailNow/Fatal/Skip*) without passing through a call that skips
// defers (os.Exit, log.Fatal*, or a SetNoReturn wrapper) or an unreachable
// constant branch.
func canReachDeferRun(src ssa.Instruction) (token.Pos, bool) {
	fn := src.Parent()
	if fn == nil || len(fn.Blocks) == 0 {
		return token.NoPos, false
	}
	checkBlock := func(b *ssa.BasicBlock, startIdx int) (pos token.Pos, hit bool, blocked bool) {
		for i := startIdx; i < len(b.Instrs); i++ {
			switch x := b.Instrs[i].(type) {
			case *ssa.RunDefers:
				return engine.ReturnPos(b), true, false
			case *ssa.Panic:
				if !x.Pos().IsValid() {
					// Synthetic panic (e.g. "blocking select matched no case").
					return token.NoPos, false, true
				}
				for j := i - 1; j >= 0; j-- {
					if prevCall, ok := b.Instrs[j].(*ssa.Call); ok {
						if prevCall.Pos() == x.Pos() {
							// Synthetic panic inserted by go/ssa after a SetNoReturn call.
							if isLogPanic(prevCall) {
								return x.Pos(), true, false
							}
							return token.NoPos, false, true
						}
						break
					}
				}
				return x.Pos(), true, false
			case *ssa.Call:
				if skipsDefers(x) {
					return token.NoPos, false, true
				}
				if endsGoroutine(x) {
					// runtime.Goexit or testing.Fatal/FailNow/Skip*: runs defers.
					return x.Pos(), true, false
				}
			}
		}
		return token.NoPos, false, false
	}
	srcBlock := src.Block()
	startIdx := len(srcBlock.Instrs)
	for i, instr := range srcBlock.Instrs {
		if instr == src {
			startIdx = i + 1
			break
		}
	}
	if pos, hit, blocked := checkBlock(srcBlock, startIdx); hit {
		return pos, true
	} else if blocked {
		return token.NoPos, false
	}
	seen := make([]bool, len(fn.Blocks))
	work := make([]*ssa.BasicBlock, 0, len(srcBlock.Succs))
	for _, succ := range srcBlock.Succs {
		if !seen[succ.Index] && !engine.Excluded(succ) {
			seen[succ.Index] = true
			work = append(work, succ)
		}
	}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		pos, hit, blocked := checkBlock(b, 0)
		if hit {
			return pos, true
		}
		if blocked {
			continue
		}
		for _, succ := range b.Succs {
			if !seen[succ.Index] && !engine.Excluded(succ) {
				seen[succ.Index] = true
				work = append(work, succ)
			}
		}
	}
	return token.NoPos, false
}

func (c *checker) sameCloseChannel(orig1, orig2 ssa.Value) (engine.Location, bool) {
	v1 := unwrapCloseChan(orig1)
	v2 := unwrapCloseChan(orig2)
	if v1 == nil || v2 == nil {
		return engine.Location{}, false
	}
	if k, ok := v1.(*ssa.Const); ok && k.Value == nil {
		return engine.Location{}, false
	}
	if v1 == v2 {
		// Prefer the pre-unwrapped value for a better display name (e.g. "ch").
		if loc, ok := c.locator().Locate(orig1); ok {
			return loc, true
		}
		if loc, ok := c.locator().Locate(v1); ok {
			return loc, true
		}
		return engine.Location{Root: v1}, true
	}
	u1, ok1 := v1.(*ssa.UnOp)
	u2, ok2 := v2.(*ssa.UnOp)
	if !ok1 || !ok2 || !isLoad(u1) || !isLoad(u2) {
		return engine.Location{}, false
	}
	if !c.stable(u1.X) || !c.stable(u2.X) {
		return engine.Location{}, false
	}
	loc1, ok1 := c.locator().Locate(u1)
	loc2, ok2 := c.locator().Locate(u2)
	if !ok1 || !ok2 || !loc1.Same(loc2) || strings.ContainsRune(loc1.Path, '[') {
		return engine.Location{}, false
	}
	// Guard against whole-struct copies, address-taken writes, or calls
	// that could replace the field/global between the two loads.
	if hasMemoryWriteBetween(u1, u2) || hasMemoryWriteBetween(u2, u1) {
		return engine.Location{}, false
	}
	return loc1, true
}

// hasMemoryWriteBetween reports whether any instruction that could write memory
// (other than builtin close/len/cap) can execute on a path from a to b.
func hasMemoryWriteBetween(a, b ssa.Instruction) bool {
	if a == b || a.Parent() != b.Parent() || !engine.MayPrecede(a, b, nil) {
		return false
	}
	for _, blk := range a.Parent().Blocks {
		for _, instr := range blk.Instrs {
			if instr == a || instr == b {
				continue
			}
			var mayWrite bool
			switch x := instr.(type) {
			case *ssa.Store, *ssa.MapUpdate, *ssa.Go, *ssa.Send, *ssa.Select:
				mayWrite = true
			case *ssa.UnOp:
				mayWrite = x.Op == token.ARROW
			case *ssa.Call:
				if bi, ok := x.Call.Value.(*ssa.Builtin); ok {
					switch bi.Name() {
					case "close", "len", "cap":
					default:
						mayWrite = true
					}
				} else {
					mayWrite = true
				}
			}
			if mayWrite && engine.MayPrecede(a, instr, nil) && engine.MayPrecede(instr, b, nil) {
				return true
			}
		}
	}
	return false
}

func unwrapCloseChan(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.ChangeType:
			v = x.X
		case *ssa.UnOp:
			if isLoad(x) {
				if val, ok := soleLocalStoreValue(x.X); ok {
					v = val
					continue
				}
			}
			return v
		default:
			return v
		}
	}
	return v
}

// soleLocalStoreValue returns the sole value stored into a local Alloc when
// the only store occurs in alloc's declaring function and no closure or call
// can mutate the cell.
func soleLocalStoreValue(addr ssa.Value) (ssa.Value, bool) {
	st, ok := engine.LocalStore(addr)
	if !ok {
		return nil, false
	}
	return st.Val, true
}
