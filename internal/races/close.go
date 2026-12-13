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
		var directCloses []*ssa.Call
		var deferCloses []*ssa.Defer
		var sends []chanSend
		hasRecover := false
		for _, b := range fn.Blocks {
			if b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0) {
				continue
			}
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Call:
					if isCloseBuiltin(&x.Call) {
						directCloses = append(directCloses, x)
					} else if isRecoverBuiltin(&x.Call) {
						hasRecover = true
					}
				case *ssa.Defer:
					if isCloseBuiltin(&x.Call) {
						deferCloses = append(deferCloses, x)
					} else if c.deferCallsRecover(x) {
						hasRecover = true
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

		// send-after-close: direct close(ch) dominating a send on the same channel.
		if checkSAC && len(directCloses) > 0 && len(sends) > 0 {
			for _, s := range sends {
				if unreachableBlock(s.instr.Block()) {
					continue
				}
				for _, c1 := range directCloses {
					if unreachableBlock(c1.Block()) || !engine.Dominates(c1, s.instr) {
						continue
					}
					loc, ok := c.sameCloseChannel(c1.Call.Args[0], s.ch)
					if !ok || c.precededByNoReturn(s.instr) {
						continue
					}
					evidence := []report.Evidence{
						{Pos: c1.Pos(), Label: fmt.Sprintf("%s closed here", loc), Kind: report.StepConflict},
						{Pos: s.pos, Label: fmt.Sprintf("send on closed %s here", loc), Kind: report.StepConflict},
					}
					c.emit(fn, report.RuleSendAfterClose, s.pos, loc.String(),
						fmt.Sprintf("send on channel %s after it was closed", loc),
						fmt.Sprintf("channel %s is sent on here after already being closed at %s; sending on a closed channel panics",
							loc, c.at(c1.Pos())),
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
			if unreachableBlock(c2.Block()) {
				continue
			}
			for _, c1 := range directCloses {
				if c1 == c2 || unreachableBlock(c1.Block()) {
					continue
				}
				if !engine.Dominates(c1, c2) {
					continue
				}
				loc, ok := c.sameCloseChannel(c1.Call.Args[0], c2.Call.Args[0])
				if !ok || c.precededByNoReturn(c2) {
					continue
				}
				evidence := []report.Evidence{
					{Pos: c1.Pos(), Label: fmt.Sprintf("%s already closed here", loc), Kind: report.StepConflict},
					{Pos: c2.Pos(), Label: fmt.Sprintf("%s closed again here", loc), Kind: report.StepConflict},
				}
				c.emit(fn, report.RuleDoubleClose, c2.Pos(), loc.String(),
					fmt.Sprintf("channel %s is closed more than once", loc),
					fmt.Sprintf("channel %s is closed again here after already being closed at %s; closing a closed channel panics",
						loc, c.at(c1.Pos())),
					evidence)
				break
			}
		}

		if len(deferCloses) == 0 {
			continue
		}
		var runDefers []*ssa.RunDefers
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
		if len(runDefers) == 0 {
			continue
		}

		// Case 2: duplicate defer close(ch) both dominating a reachable RunDefers.
		reportedDefer := make(map[*ssa.Defer]bool)
		for i, d2 := range deferCloses {
			if unreachableBlock(d2.Block()) {
				continue
			}
			for j, d1 := range deferCloses {
				if j == i || unreachableBlock(d1.Block()) || !engine.Dominates(d1, d2) {
					continue
				}
				loc, ok := c.sameCloseChannel(d1.Call.Args[0], d2.Call.Args[0])
				if !ok {
					continue
				}
				var hitRD *ssa.RunDefers
				for _, rd := range runDefers {
					if engine.Dominates(d1, rd) && engine.Dominates(d2, rd) {
						hitRD = rd
						break
					}
				}
				if hitRD == nil {
					continue
				}
				reportedDefer[d2] = true
				evidence := []report.Evidence{
					{Pos: d1.Pos(), Label: fmt.Sprintf("deferred close of %s registered here", loc), Kind: report.StepConflict},
					{Pos: d2.Pos(), Label: fmt.Sprintf("duplicate deferred close of %s registered here", loc), Kind: report.StepConflict},
				}
				c.emit(fn, report.RuleDoubleClose, d2.Pos(), loc.String(),
					fmt.Sprintf("channel %s is closed more than once", loc),
					fmt.Sprintf("channel %s has a duplicate deferred close here (already deferred at %s); closing a closed channel panics",
						loc, c.at(d1.Pos())),
					evidence)
				break
			}
		}

		// Case 3: direct close(ch) and defer close(ch) both dominating a reachable RunDefers.
		// Anchor once at the direct close (the line to remove or ignore).
		for _, c1 := range directCloses {
			if unreachableBlock(c1.Block()) {
				continue
			}
			for _, d := range deferCloses {
				if reportedDefer[d] || unreachableBlock(d.Block()) {
					continue
				}
				loc, ok := c.sameCloseChannel(c1.Call.Args[0], d.Call.Args[0])
				if !ok {
					continue
				}
				var hitRD *ssa.RunDefers
				for _, rd := range runDefers {
					if engine.Dominates(d, rd) && engine.Dominates(c1, rd) {
						hitRD = rd
						break
					}
					if engine.Dominates(d, c1) && canReachWithoutNoReturn(c1, rd) && !c.precededByNoReturn(c1) {
						hitRD = rd
						break
					}
				}
				if hitRD == nil {
					continue
				}
				retPos := blockReturnPos(hitRD.Block())
				evidence := []report.Evidence{
					{Pos: d.Pos(), Label: fmt.Sprintf("deferred close of %s registered here", loc)},
					{Pos: c1.Pos(), Label: fmt.Sprintf("%s explicitly closed here", loc), Kind: report.StepConflict},
				}
				if retPos.IsValid() {
					evidence = append(evidence, report.Evidence{
						Pos:   retPos,
						Label: fmt.Sprintf("deferred close of %s runs again here", loc),
						Kind:  report.StepConflict,
					})
				}
				c.emit(fn, report.RuleDoubleClose, c1.Pos(), loc.String(),
					fmt.Sprintf("channel %s is closed more than once", loc),
					fmt.Sprintf("channel %s is closed here and again by deferred close at %s; closing a closed channel panics",
						loc, c.at(d.Pos())),
					evidence)
				break
			}
		}
	}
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

// canReachWithoutNoReturn reports whether dst is reachable from src along a
// CFG path that does not execute a non-returning call (such as os.Exit).
func canReachWithoutNoReturn(src, dst ssa.Instruction) bool {
	fn := src.Parent()
	if fn != dst.Parent() || len(fn.Blocks) == 0 {
		return false
	}
	srcBlock := src.Block()
	pastSrc := false
	for _, instr := range srcBlock.Instrs {
		if !pastSrc {
			if instr == src {
				pastSrc = true
			}
			continue
		}
		if instr == dst {
			return true
		}
		if call, ok := instr.(*ssa.Call); ok && neverReturns(call) {
			return false
		}
	}
	seen := make([]bool, len(fn.Blocks))
	work := make([]*ssa.BasicBlock, 0, len(srcBlock.Succs))
	for _, succ := range srcBlock.Succs {
		if !seen[succ.Index] {
			seen[succ.Index] = true
			work = append(work, succ)
		}
	}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		blocked := false
		for _, instr := range b.Instrs {
			if instr == dst {
				return true
			}
			if call, ok := instr.(*ssa.Call); ok && neverReturns(call) {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		for _, succ := range b.Succs {
			if !seen[succ.Index] {
				seen[succ.Index] = true
				work = append(work, succ)
			}
		}
	}
	return false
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
	alloc, ok := addr.(*ssa.Alloc)
	if !ok || alloc.Referrers() == nil {
		return nil, false
	}
	var val ssa.Value
	for _, ref := range *alloc.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if !isLoad(r) {
				return nil, false
			}
		case *ssa.Store:
			if r.Addr != alloc || r.Parent() != alloc.Parent() || val != nil {
				return nil, false
			}
			val = r.Val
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
	return val, val != nil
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
