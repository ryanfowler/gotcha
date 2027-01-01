package races

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkPoolAsyncConsumers reports when an alias of a pooled buffer is handed
// off to an asynchronous consumer (via channel send or goroutine launch) and
// the buffer is returned to sync.Pool (directly or via defer) without waiting
// for the consumer to finish.
func (c *checker) checkPoolAsyncConsumers(fn *ssa.Function, directPuts, deferPuts []poolPutSite) {
	allPuts := make([]poolPutSite, 0, len(directPuts)+len(deferPuts))
	allPuts = append(allPuts, directPuts...)
	allPuts = append(allPuts, deferPuts...)
	if len(allPuts) == 0 || !engine.AnyInstr(fn, startsHandoff) {
		return
	}

	type asyncHandoff struct {
		instr      ssa.Instruction
		startInstr ssa.Instruction // where reachability starts (e.g. send-taken block for non-blocking select)
		val        ssa.Value       // the handed-off value (for field overwrite checks)
		desc       string
		pos        token.Pos
	}

	reported := make(map[token.Pos]bool)
	for _, p := range allPuts {
		if p.fieldDetached || engine.Excluded(p.instr.Block()) {
			continue
		}
		aliases := newPoolMemory(fn, p.val).usedAt(p.ends(fn))
		_, isDefer := p.instr.(*ssa.Defer)

		// Stop reachability at reacquisition of p.val (e.g. next loop iteration
		// getting a fresh buffer from the pool).
		reacquireStop := func(instr ssa.Instruction) bool {
			if rootInstr, ok := p.val.(ssa.Instruction); ok && instr == rootInstr {
				return true
			}
			return false
		}

		// waits reports whether instr is a signal/cancel acquire (e.g. <-done,
		// wg.Wait(), select receive). Unrelated mutex locks (byLock) do not
		// count as consumer completion.
		waits := func(instr ssa.Instruction) bool {
			// Ignore RunDefers here; LIFO defer waits are checked explicitly below.
			_, isRD := instr.(*ssa.RunDefers)
			return !isRD && c.orders.of(instr).acquire&(bySignal|byCancel) != 0
		}

		// hasCompletionWait reports whether every path from just after `from`
		// to `to` (without reacquiring p.val) waits.
		hasCompletionWait := func(from, to ssa.Instruction) bool {
			stopWait := func(instr ssa.Instruction) bool {
				if reacquireStop(instr) {
					return true
				}
				if instr == from || instr == to {
					return false
				}
				return waits(instr)
			}
			return !engine.Reaches(from, to, stopWait, nil)
		}

		// Collect local struct allocations (and value loads of them) that hold
		// an alias in a field, along with the store instruction so overwrites
		// before handoff can be detected.
		type structFieldHold struct {
			alloc *ssa.Alloc
			field int
			store *ssa.Store
		}
		structHolders := make(map[ssa.Value][]structFieldHold)
		for a := range aliases {
			if a.Referrers() == nil {
				continue
			}
			for _, ref := range *a.Referrers() {
				st, ok := ref.(*ssa.Store)
				if !ok || st.Val != a || st.Parent() != fn {
					continue
				}
				fa, ok := st.Addr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				alloc, ok := fa.X.(*ssa.Alloc)
				if !ok || alloc.Parent() != fn {
					continue
				}
				hold := structFieldHold{alloc: alloc, field: fa.Field, store: st}
				structHolders[alloc] = append(structHolders[alloc], hold)
				// Also track value loads (*alloc) for sending structs by value.
				if alloc.Referrers() != nil {
					for _, aref := range *alloc.Referrers() {
						if load, ok := aref.(*ssa.UnOp); ok && load.Op == token.MUL && load.X == alloc {
							structHolders[load] = append(structHolders[load], hold)
						}
					}
				}
			}
		}

		matchesAlias := func(v ssa.Value, at ssa.Instruction) bool {
			if aliases[v] {
				return true
			}
			for _, hold := range structHolders[v] {
				if !fieldOverwrittenBetween(hold.alloc, hold.field, hold.store, at) {
					return true
				}
			}
			return false
		}

		var handoffs []asyncHandoff
		for _, b := range fn.Blocks {
			if b == fn.Recover || engine.Excluded(b) {
				continue
			}
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Send:
					if matchesAlias(x.X, x) {
						handoffs = append(handoffs, asyncHandoff{instr: x, startInstr: x, val: x.X, desc: "sent on channel", pos: x.Pos()})
					}
				case *ssa.Select:
					for i, st := range x.States {
						if st.Dir == types.SendOnly && matchesAlias(st.Send, x) {
							// Follow only the branch of the send. In the other
							// branches, the send did not occur.
							startAt := selectSendTakenInstr(x, i)
							// The search starts after startAt, which can already
							// be the wait: case ch <- b: <-ack.
							if startAt == nil || startAt != x && waits(startAt) {
								continue
							}
							handoffs = append(handoffs, asyncHandoff{instr: x, startInstr: startAt, val: st.Send, desc: "sent on channel", pos: x.Pos()})
						}
					}
				case *ssa.Go:
					if goUsesBackingAlias(x, aliases, matchesAlias) {
						handoffs = append(handoffs, asyncHandoff{instr: x, startInstr: x, desc: "passed to goroutine", pos: x.Pos()})
					}
				}
			}
		}
		if len(handoffs) == 0 {
			continue
		}

		for _, h := range handoffs {
			if reported[h.pos] || isDetachedPoolUse(h.instr, p.val, p.instr) {
				continue
			}
			var premature bool
			if isDefer {
				// Active defer Put: either registered before h.instr, or
				// registered on a path from h.startInstr to a return.
				rootInstr, _ := p.val.(ssa.Instruction)
				deferBefore := (engine.Dominates(p.instr, h.instr) || engine.MayPrecede(p.instr, h.instr, rootInstr)) &&
					!oppositeGuards(p.instr, h.instr)
				for _, b := range fn.Blocks {
					if b == fn.Recover || engine.Excluded(b) || len(b.Instrs) == 0 {
						continue
					}
					ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
					if !ok {
						continue
					}
					deferActive := deferBefore && engine.Reaches(h.startInstr, ret, reacquireStop, nil)
					if !deferActive {
						// Check defer registered after handoff on the way to ret.
						deferActive = !poolExcludedAfter(h.startInstr, p.instr) &&
							engine.Reaches(h.startInstr, p.instr, reacquireStop, nil) &&
							engine.Reaches(p.instr, ret, reacquireStop, nil)
					}
					if !deferActive {
						continue
					}
					if !hasCompletionWait(h.startInstr, ret) && !hasLIFODeferWaitBefore(fn, p.instr, ret, c.orders) {
						premature = true
						break
					}
				}
			} else {
				// Direct Put: check if p.instr is reachable from h.startInstr
				// without reacquiring p.val or hitting a completion wait.
				if !poolExcludedAfter(h.startInstr, p.instr) &&
					engine.Reaches(h.startInstr, p.instr, reacquireStop, nil) && !hasCompletionWait(h.startInstr, p.instr) {
					premature = true
				}
			}
			if !premature {
				continue
			}
			reported[h.pos] = true
			name := poolObjName(p.val)
			evidence := []report.Evidence{
				{Pos: h.pos, Label: fmt.Sprintf("alias of %s is %s here", name, h.desc), Kind: report.StepConflict},
				{Pos: p.pos, Label: fmt.Sprintf("%s is returned to sync.Pool here while consumer may still access it", name), Kind: report.StepConflict},
			}
			f := c.emit(fn, report.RulePoolUseAfterPut, p.pos, name,
				fmt.Sprintf("%s returned to sync.Pool while still held by async consumer", name),
				fmt.Sprintf("%s is returned to sync.Pool while an asynchronous consumer still holds an alias (%s); clone the payload or wait for completion before Put",
					name, h.desc),
				evidence)
			if f != nil {
				f.Assume("The other goroutine still uses the object when the function gives it back.")
			}
		}
	}
}

// startsHandoff reports whether instr can give a value to a different goroutine.
func startsHandoff(instr ssa.Instruction) bool {
	switch instr.(type) {
	case *ssa.Send, *ssa.Select, *ssa.Go:
		return true
	}
	return false
}

// oppositeGuards reports whether first and later require opposite outcomes of the same non-loop condition.
func oppositeGuards(first, later ssa.Instruction) bool {
	if first == later {
		return false
	}
	before := make(map[ssa.Value]bool)
	for _, g := range guards(first) {
		if !g.loop {
			before[g.cond] = g.holds
		}
	}
	for _, g := range guards(later) {
		if !g.loop {
			if holds, both := before[g.cond]; both && holds != g.holds {
				return true
			}
		}
	}
	return false
}

// poolExcludedAfter reports whether later (Put/defer Put) cannot execute after first (handoff)
// because of opposite branch conditions or a boolean ownership flag set on every path from first.
func poolExcludedAfter(first, later ssa.Instruction) bool {
	if oppositeGuards(first, later) {
		return true
	}
	for _, g := range guards(later) {
		if g.loop {
			continue
		}
		phi, ok := g.cond.(*ssa.Phi)
		if !ok || phi.Block() == nil || len(phi.Edges) != len(phi.Block().Preds) {
			continue
		}
		if phiExcludesAfter(first, phi, g.holds) {
			return true
		}
	}
	return false
}

// phiExcludesAfter reports whether every path from first to phi.Block() enters with phi equal to !holds,
// so a branch requiring phi == holds cannot execute after first.
func phiExcludesAfter(first ssa.Instruction, phi *ssa.Phi, holds bool) bool {
	phiBlock := phi.Block()
	if first.Block() == phiBlock || slices.ContainsFunc(phiBlock.Preds, func(p *ssa.BasicBlock) bool { return phiBlock.Dominates(p) }) {
		return false
	}
	stopAtPhi := func(instr ssa.Instruction) bool { return instr.Block() == phiBlock }
	reachedAny := false
	for i, pred := range phiBlock.Preds {
		if len(pred.Instrs) == 0 {
			continue
		}
		last := pred.Instrs[len(pred.Instrs)-1]
		if first.Block() != pred && !engine.Reaches(first, last, stopAtPhi, nil) {
			continue
		}
		reachedAny = true
		k, ok := phi.Edges[i].(*ssa.Const)
		if !ok || k.Value == nil || k.Value.Kind() != constant.Bool || constant.BoolVal(k.Value) == holds {
			return false
		}
	}
	return reachedAny
}

// selectSendTakenInstr returns the first instruction of the basic block entered
// when select sel chooses state caseIdx, or the case comparison itself when
// the send case and default share the post-select block with no If branch.
func selectSendTakenInstr(sel *ssa.Select, caseIdx int) ssa.Instruction {
	if _, to := engine.CaseEdge(sel, caseIdx); to != nil && len(to.Instrs) > 0 {
		return to.Instrs[0]
	}
	if sel.Referrers() == nil {
		return nil
	}
	for _, ref := range *sel.Referrers() {
		ext, ok := ref.(*ssa.Extract)
		if !ok || ext.Index != 0 || ext.Referrers() == nil {
			continue
		}
		for _, eref := range *ext.Referrers() {
			cmp, ok := eref.(*ssa.BinOp)
			if !ok || cmp.Op != token.EQL {
				continue
			}
			if k, ok := cmp.Y.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.Int && k.Int64() == int64(caseIdx) {
				return cmp
			}
		}
	}
	return nil
}

// fieldOverwrittenBetween reports whether alloc's field is overwritten by a
// different store strictly between store and at.
func fieldOverwrittenBetween(alloc *ssa.Alloc, field int, store *ssa.Store, at ssa.Instruction) bool {
	if alloc.Referrers() == nil {
		return false
	}
	for _, ref := range *alloc.Referrers() {
		fa, ok := ref.(*ssa.FieldAddr)
		if !ok || fa.X != alloc || fa.Field != field || fa.Referrers() == nil {
			continue
		}
		for _, fref := range *fa.Referrers() {
			other, ok := fref.(*ssa.Store)
			if !ok || other == store || other.Addr != fa {
				continue
			}
			if engine.Dominates(other, at) && engine.MayPrecede(store, other, nil) {
				return true
			}
		}
	}
	return false
}

// hasLIFODeferWaitBefore reports whether a deferred completion wait (signal or
// cancel acquire) is registered AFTER deferPut and dominates ret, so under
// Go's LIFO defer order it runs BEFORE deferPut.
func hasLIFODeferWaitBefore(fn *ssa.Function, deferPut ssa.Instruction, ret *ssa.Return, ord *orders) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			d, ok := instr.(*ssa.Defer)
			if !ok || d == deferPut {
				continue
			}
			if ord.call(d).acquire&(bySignal|byCancel) == 0 {
				continue
			}
			if engine.Dominates(deferPut, d) && engine.Dominates(d, ret) {
				return true
			}
		}
	}
	return false
}

// goUsesBackingAlias reports whether goroutine g receives or captures an alias
// and may actually access its backing storage (not merely len/cap/nil-check).
func goUsesBackingAlias(g *ssa.Go, aliases map[ssa.Value]bool, matches func(ssa.Value, ssa.Instruction) bool) bool {
	if g == nil {
		return false
	}
	callee := g.Call.StaticCallee()
	for i, arg := range g.Call.Args {
		if !matches(arg, g) {
			continue
		}
		if callee != nil && len(callee.Blocks) > 0 && i < len(callee.Params) {
			if valueOnlyMetadataUses(callee.Params[i]) {
				continue
			}
		}
		return true
	}
	if mc, ok := g.Call.Value.(*ssa.MakeClosure); ok {
		clFn, _ := mc.Fn.(*ssa.Function)
		for i, b := range mc.Bindings {
			matched := matches(b, g)
			if !matched {
				if alloc, ok := b.(*ssa.Alloc); ok {
					if val, ok := soleLocalStoreValue(alloc); ok && matches(val, g) {
						matched = true
					}
				}
			}
			if !matched {
				continue
			}
			if clFn != nil && len(clFn.Blocks) > 0 && i < len(clFn.FreeVars) {
				if freeVarOnlyMetadataUses(clFn.FreeVars[i]) {
					continue
				}
			}
			return true
		}
	}
	return false
}

func freeVarOnlyMetadataUses(fv *ssa.FreeVar) bool {
	if fv.Referrers() == nil {
		return true
	}
	for _, ref := range *fv.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if x.Op != token.MUL || !valueOnlyMetadataUses(x) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func valueOnlyMetadataUses(v ssa.Value) bool {
	if v.Referrers() == nil {
		return true
	}
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
		case *ssa.Call:
			if b, ok := x.Call.Value.(*ssa.Builtin); ok && (b.Name() == "len" || b.Name() == "cap") {
				continue
			}
			return false
		default:
			return false
		}
	}
	return true
}
