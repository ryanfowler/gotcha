package races

import (
	"fmt"
	"go/constant"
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
							directCloses = append(directCloses, chanClose{instr: x, ch: cc.ch, pos: x.Pos(), maySkipOnPanic: cc.maySkipOnPanic})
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
						for _, ch := range c.deferClosureClosedChans(x) {
							deferCloses = append(deferCloses, chanClose{instr: x, ch: ch, pos: x.Pos()})
						}
						if checkSAC {
							for _, ch := range c.deferClosureSentChans(x) {
								deferSends = append(deferSends, chanSend{instr: x, ch: ch, pos: x.Pos()})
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
			for _, b := range fn.Blocks {
				if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) || unreachableBlock(b) {
					continue
				}
				for _, instr := range b.Instrs {
					if rd, ok := instr.(*ssa.RunDefers); ok && !c.precededByNoReturn(rd) {
						runDefers = append(runDefers, rd)
					}
				}
			}
		}

		// send-after-close: direct close(ch) dominating a send on the same channel.
		if checkSAC && len(directCloses) > 0 && len(sends) > 0 {
			for _, s := range sends {
				if unreachableBlock(s.instr.Block()) {
					continue
				}
				for _, c1 := range directCloses {
					if unreachableBlock(c1.instr.Block()) || !engine.Dominates(c1.instr, s.instr) {
						continue
					}
					loc, ok := c.sameCloseChannel(c1.ch, s.ch)
					if !ok || c.precededByNoReturn(s.instr) {
						continue
					}
					evidence := []report.Evidence{
						{Pos: c1.pos, Label: fmt.Sprintf("%s closed here", loc), Kind: report.StepConflict},
						{Pos: s.pos, Label: fmt.Sprintf("send on closed %s here", loc), Kind: report.StepConflict},
					}
					c.emit(fn, report.RuleSendAfterClose, s.pos, loc.String(),
						fmt.Sprintf("send on channel %s after it was closed", loc),
						fmt.Sprintf("channel %s is sent on here after already being closed at %s; sending on a closed channel panics",
							loc, c.at(c1.pos)),
						evidence)
					break
				}
			}
		}

		// send-after-close (deferred): direct close(ch) + deferred send on ch,
		// or LIFO defer order where deferred send is registered before defer close(ch).
		if checkSAC && len(deferSends) > 0 {
			noStop := func(ssa.Instruction) bool { return false }
			for _, ds := range deferSends {
				if unreachableBlock(ds.instr.Block()) || deferStoppedByLaterExit(ds.instr, deferSkips, runDefers) {
					continue
				}
				reported := false
				for _, c1 := range directCloses {
					if unreachableBlock(c1.instr.Block()) || c1.maySkipOnPanic {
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
							exitPos = blockReturnPos(rd.Block())
							hit = true
							break
						}
					}
					if !hit && (engine.Dominates(ds.instr, c1.instr) || engine.Reaches(ds.instr, c1.instr, noStop, nil)) && !c.precededByNoReturn(c1.instr) {
						exitPos, hit = canReachDeferRun(c1.instr)
					}
					if !hit && engine.Dominates(c1.instr, ds.instr) && !c.precededByNoReturn(ds.instr) {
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
					c.emit(fn, report.RuleSendAfterClose, ds.pos, loc.String(),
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
					if dc.instr == ds.instr || unreachableBlock(dc.instr.Block()) || !engine.Dominates(ds.instr, dc.instr) {
						continue
					}
					loc, ok := c.sameCloseChannel(dc.ch, ds.ch)
					if !ok || c.precededByNoReturn(dc.instr) {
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
					c.emit(fn, report.RuleSendAfterClose, ds.pos, loc.String(),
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
			if unreachableBlock(c2.instr.Block()) {
				continue
			}
			for _, c1 := range directCloses {
				if c1.instr == c2.instr || unreachableBlock(c1.instr.Block()) {
					continue
				}
				if !engine.Dominates(c1.instr, c2.instr) {
					continue
				}
				loc, ok := c.sameCloseChannel(c1.ch, c2.ch)
				if !ok || c.precededByNoReturn(c2.instr) {
					continue
				}
				evidence := []report.Evidence{
					{Pos: c1.pos, Label: fmt.Sprintf("%s already closed here", loc), Kind: report.StepConflict},
					{Pos: c2.pos, Label: fmt.Sprintf("%s closed again here", loc), Kind: report.StepConflict},
				}
				c.emit(fn, report.RuleDoubleClose, c2.pos, loc.String(),
					fmt.Sprintf("channel %s is closed more than once", loc),
					fmt.Sprintf("channel %s is closed again here after already being closed at %s; closing a closed channel panics",
						loc, c.at(c1.pos)),
					evidence)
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
			if unreachableBlock(d2.instr.Block()) {
				continue
			}
			for j, d1 := range deferCloses {
				if j == i || unreachableBlock(d1.instr.Block()) || !engine.Dominates(d1.instr, d2.instr) {
					continue
				}
				loc, ok := c.sameCloseChannel(d1.ch, d2.ch)
				if !ok || c.precededByNoReturn(d2.instr) {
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
				c.emit(fn, report.RuleDoubleClose, d2.pos, loc.String(),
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
			if unreachableBlock(c1.instr.Block()) {
				continue
			}
			for di, d := range deferCloses {
				if reportedDefer[di] || unreachableBlock(d.instr.Block()) {
					continue
				}
				loc, ok := c.sameCloseChannel(c1.ch, d.ch)
				if !ok {
					continue
				}
				var exitPos token.Pos
				var hit bool
				for _, rd := range runDefers {
					if engine.Dominates(d.instr, rd) && engine.Dominates(c1.instr, rd) {
						exitPos = blockReturnPos(rd.Block())
						hit = true
						break
					}
				}
				if !hit && engine.Dominates(d.instr, c1.instr) && !c.precededByNoReturn(c1.instr) {
					exitPos, hit = canReachDeferRun(c1.instr)
				}
				if !hit && engine.Dominates(c1.instr, d.instr) && !c.precededByNoReturn(d.instr) {
					exitPos, hit = canReachDeferRun(d.instr)
				}
				if !hit {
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
				c.emit(fn, report.RuleDoubleClose, c1.pos, loc.String(),
					fmt.Sprintf("channel %s is closed more than once", loc),
					fmt.Sprintf("channel %s is closed here and again by deferred close at %s; closing a closed channel panics",
						loc, c.at(d.pos)),
					evidence)
				break
			}
		}
	}
}

// unconditionalHelperClosedChans returns any channel arguments passed to a
type helperChanClose struct {
	ch             ssa.Value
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
	return c.unconditionalChansInCallee(callee, nil, common.Args, nil, false, 0)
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

// deferClosureClosedChans returns any outer channel values unconditionally
// closed by a deferred closure or local helper call without calling recover().
func (c *checker) deferClosureClosedChans(d *ssa.Defer) []ssa.Value {
	clFn, bindings := c.deferCalleeAndBindings(d)
	if clFn == nil {
		return nil
	}
	res := c.unconditionalChansInCallee(clFn, bindings, d.Call.Args, d, false, 0)
	out := make([]ssa.Value, 0, len(res))
	for _, r := range res {
		out = append(out, r.ch)
	}
	return out
}

// deferClosureSentChans returns any outer channel values unconditionally sent
// on by a deferred closure or local helper call without calling recover().
func (c *checker) deferClosureSentChans(d *ssa.Defer) []ssa.Value {
	clFn, bindings := c.deferCalleeAndBindings(d)
	if clFn == nil {
		return nil
	}
	res := c.unconditionalChansInCallee(clFn, bindings, d.Call.Args, d, true, 0)
	out := make([]ssa.Value, 0, len(res))
	for _, r := range res {
		out = append(out, r.ch)
	}
	return out
}

func (c *checker) unconditionalChansInCallee(callee *ssa.Function, bindings, args []ssa.Value, deferInstr *ssa.Defer, wantSends bool, depth int) []helperChanClose {
	type chanOp struct {
		instr ssa.Instruction
		ch    ssa.Value
	}
	var ops []chanOp
	var rets []*ssa.Return
	var panicExits []ssa.Instruction
	var allExits []ssa.Instruction
	for _, b := range callee.Blocks {
		if b == callee.Recover || (b != callee.Blocks[0] && len(b.Preds) == 0) || unreachableBlock(b) {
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
				} else if wantSends && depth < 1 && !x.Call.IsInvoke() {
					if sub := x.Call.StaticCallee(); sub != nil && sub != callee && c.isLocal(sub) && len(sub.Blocks) > 0 {
						for _, sc := range c.unconditionalChansInCallee(sub, nil, x.Call.Args, deferInstr, true, depth+1) {
							ops = append(ops, chanOp{instr: x, ch: sc.ch})
						}
					}
				}
				if neverReturns(x) || skipsDefers(x) {
					panicExits = append(panicExits, x)
					allExits = append(allExits, x)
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
				allExits = append(allExits, x)
			case *ssa.Return:
				rets = append(rets, x)
				allExits = append(allExits, x)
			}
		}
	}
	if len(ops) == 0 {
		return nil
	}
	if deferInstr == nil {
		if len(rets) == 0 {
			return nil
		}
	} else if len(allExits) == 0 {
		return nil
	}
	noStop := func(ssa.Instruction) bool { return false }
	var out []helperChanClose
	for _, op := range ops {
		if deferInstr != nil {
			uncond := true
			for _, exit := range allExits {
				if !engine.Dominates(op.instr, exit) {
					uncond = false
					break
				}
			}
			if !uncond {
				continue
			}
		} else {
			uncond := true
			for _, ret := range rets {
				if !engine.Dominates(op.instr, ret) {
					uncond = false
					break
				}
			}
			if !uncond {
				continue
			}
		}
		maySkipOnPanic := false
		if deferInstr == nil {
			for _, pe := range panicExits {
				if !engine.Dominates(op.instr, pe) {
					maySkipOnPanic = true
					break
				}
			}
		}
		arg := unwrapCloseChan(op.ch)
		var outer ssa.Value
		if load, ok := arg.(*ssa.UnOp); ok && isLoad(load) {
			if fv, ok := load.X.(*ssa.FreeVar); ok {
				for i, cfv := range callee.FreeVars {
					if cfv == fv && i < len(bindings) {
						if st, ok := soleLocalStore(bindings[i]); ok {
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
		} else if param, ok := arg.(*ssa.Parameter); ok {
			for i, cp := range callee.Params {
				if cp == param && i < len(args) {
					outer = args[i]
					break
				}
			}
		}
		if outer != nil {
			out = append(out, helperChanClose{ch: outer, maySkipOnPanic: maySkipOnPanic})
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
		if unreachableBlock(b) {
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
		if skip == target || unreachableBlock(skip.Block()) || !engine.Dominates(target, skip) {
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
		if fn := functionValue(d.Call.Value); fn != nil && c.isLocal(fn) {
			callee = fn
		}
	}
	if callee == nil {
		return false
	}
	for _, b := range callee.Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && isRecoverBuiltin(&call.Call) {
				return true
			}
		}
	}
	return false
}

func (c *checker) precededByNoReturn(target ssa.Instruction) bool {
	fn := target.Parent()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || call == target || !neverReturns(call) {
				continue
			}
			if engine.Dominates(call, target) {
				return true
			}
		}
	}
	return false
}

// skipsDefers reports whether call terminates the process without running
// deferred functions (os.Exit, syscall.Exit, log.Fatal*).
func skipsDefers(call ssa.CallInstruction) bool {
	common := call.Common()
	obj := common.Method
	if callee := common.StaticCallee(); callee != nil {
		obj, _ = callee.Object().(*types.Func)
	}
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
	obj := call.Call.Method
	if callee := call.Call.StaticCallee(); callee != nil {
		obj, _ = callee.Object().(*types.Func)
	}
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
				return blockReturnPos(b), true, false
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
				if neverReturns(x) {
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
		if !seen[succ.Index] && !unreachableBlock(succ) {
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
			if !seen[succ.Index] && !unreachableBlock(succ) {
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
	st, ok := soleLocalStore(addr)
	if !ok {
		return nil, false
	}
	return st.Val, true
}

func soleLocalStore(addr ssa.Value) (*ssa.Store, bool) {
	alloc, ok := addr.(*ssa.Alloc)
	if !ok || alloc.Referrers() == nil {
		return nil, false
	}
	var sole *ssa.Store
	for _, ref := range *alloc.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if !isLoad(r) {
				return nil, false
			}
		case *ssa.Store:
			if r.Addr != alloc || r.Parent() != alloc.Parent() || sole != nil {
				return nil, false
			}
			sole = r
		case *ssa.MakeClosure:
			cl, ok := r.Fn.(*ssa.Function)
			if !ok {
				return nil, false
			}
			for i, b := range r.Bindings {
				if b != alloc {
					continue
				}
				if i >= len(cl.FreeVars) || !readOnlyFreeVar(cl.FreeVars[i]) {
					return nil, false
				}
			}
		default:
			return nil, false
		}
	}
	return sole, sole != nil
}

func readOnlyFreeVar(fv *ssa.FreeVar) bool {
	if fv.Referrers() == nil {
		return true
	}
	for _, ref := range *fv.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if !isLoad(r) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func unreachableBlock(b *ssa.BasicBlock) bool {
	for ; b != nil; b = b.Idom() {
		if len(b.Preds) != 1 {
			continue
		}
		pred := b.Preds[0]
		if len(pred.Instrs) == 0 {
			continue
		}
		branch, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If)
		if !ok || pred.Succs[0] == pred.Succs[1] {
			continue
		}
		if cond, ok := branch.Cond.(*ssa.Const); ok && cond.Value != nil && constant.BoolVal(cond.Value) != (pred.Succs[0] == b) {
			return true
		}
	}
	return false
}

func blockReturnPos(b *ssa.BasicBlock) token.Pos {
	if b == nil || len(b.Instrs) == 0 {
		return token.NoPos
	}
	if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
		return ret.Pos()
	}
	return token.NoPos
}
