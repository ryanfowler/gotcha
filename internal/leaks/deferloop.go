package leaks

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkDeferInLoops reports defer statements placed directly in the body of an
// unbounded loop (for {}, for range chan, for rows.Next(), for scanner.Scan(),
// or for ctx.Err() == nil) where the defer instruction can reach itself around
// the loop back-edge without returning. Requiring the defer to be a direct
// statement of the loop body avoids false positives on one-time state-machine
// transitions or correlated break guards inside if/switch blocks.
func (c *checker) checkDeferInLoops() {
	// Map each direct DeferStmt position in an unbounded loop body to the
	// enclosing loop statement's source span [start, end].
	type loopInfo struct {
		loopStart, loopEnd token.Pos
		bodyStart          token.Pos
		wantHeaderComment  string
		requireCondCall    bool
	}
	deferLoop := make(map[token.Pos]loopInfo)
	recordBody := func(loopStart, loopEnd token.Pos, body *ast.BlockStmt, wantComment string, requireCondCall bool) {
		if body == nil {
			return
		}
		for _, stmt := range body.List {
			if ds, ok := stmt.(*ast.DeferStmt); ok {
				deferLoop[ds.Pos()] = loopInfo{
					loopStart:         loopStart,
					loopEnd:           loopEnd,
					bodyStart:         body.Pos(),
					wantHeaderComment: wantComment,
					requireCondCall:   requireCondCall,
				}
			}
		}
	}
	for _, file := range c.pass.Files {
		if c.skip(file.Pos()) {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ForStmt:
				if x.Post == nil {
					if x.Init == nil && x.Cond == nil {
						recordBody(x.Pos(), x.End(), x.Body, "for.body", false)
					} else if x.Init == nil && isConstTrueExpr(c.pass.TypesInfo, x.Cond) {
						recordBody(x.Pos(), x.End(), x.Body, "for.loop", false)
					} else if isUnboundedLoopCond(c.pass.TypesInfo, x.Cond) {
						recordBody(x.Pos(), x.End(), x.Body, "for.loop", true)
					}
				}
			case *ast.RangeStmt:
				if x.X != nil {
					if tv, ok := c.pass.TypesInfo.Types[x.X]; ok && tv.Type != nil {
						if _, isChan := tv.Type.Underlying().(*types.Chan); isChan {
							recordBody(x.Pos(), x.End(), x.Body, "rangechan.loop", false)
						}
					}
				}
			}
			return true
		})
	}
	if len(deferLoop) == 0 {
		return
	}

	for _, fn := range c.prog.Funcs {
		if len(fn.Blocks) == 0 || c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				d, ok := instr.(*ssa.Defer)
				if !ok || !d.Pos().IsValid() {
					continue
				}
				li, ok := deferLoop[d.Pos()]
				if !ok {
					continue
				}
				// Find the innermost natural loop header dominating d.Block()
				// that lies within the unbounded loop's own source span, and
				// require the cycle d -> d to stay inside that loop (not via an
				// enclosing bounded outer loop or external goto).
				hdr, loopBlocks := innermostLoopHeaderInSpan(d.Block(), li.loopStart, li.bodyStart, li.loopEnd, li.wantHeaderComment, li.requireCondCall)
				if hdr == nil {
					continue
				}
				stop := func(instr ssa.Instruction) bool {
					call, ok := instr.(*ssa.Call)
					return ok && isNoReturnCall(call)
				}
				blocked := func(from, to *ssa.BasicBlock) bool {
					if !hdr.Dominates(to) {
						return true
					}
					if len(from.Instrs) > 0 {
						if br, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If); ok {
							if k, ok := br.Cond.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.Bool {
								if constant.BoolVal(k.Value) && to == from.Succs[1] {
									return true
								}
								if !constant.BoolVal(k.Value) && to == from.Succs[0] {
									return true
								}
							}
						}
					}
					return false
				}
				if !engine.Reaches(d, d, stop, blocked) {
					continue
				}
				if deferRunsOnceInLoop(d, hdr, loopBlocks) {
					continue
				}
				evidence := []report.Evidence{
					{Pos: li.bodyStart, Label: "unbounded loop starts here"},
					{Pos: d.Pos(), Label: "defer runs on every iteration and only executes when the function returns", Kind: report.StepConflict},
				}
				c.emit(fn, report.RuleDeferInLoop, d.Pos(), "defer-in-loop",
					"defer inside unbounded loop leaks resources until function returns",
					fmt.Sprintf("defer at %s is inside an unbounded loop (started at %s) and will accumulate deferred calls on every iteration; wrap the loop body in a helper function or release the resource explicitly",
						c.at(d.Pos()), c.at(li.bodyStart)),
					evidence)
			}
		}
	}
}

// innermostLoopHeaderInSpan walks the dominator tree upward from b to find the
// innermost natural loop header whose entire natural loop (all blocks reachable
// backward from its back-edges without leaving cur's dominance region) lies
// within [start, end]. Checking the whole natural loop handles outer range
// loops whose header blocks carry no source positions.
func innermostLoopHeaderInSpan(b *ssa.BasicBlock, start, bodyStart, end token.Pos, wantComment string, requireCondCall bool) (*ssa.BasicBlock, map[*ssa.BasicBlock]bool) {
	for cur := b; cur != nil; cur = cur.Idom() {
		var backPreds []*ssa.BasicBlock
		for _, pred := range cur.Preds {
			if cur.Dominates(pred) {
				backPreds = append(backPreds, pred)
			}
		}
		if len(backPreds) == 0 {
			// If we pass through a non-looping header of the same kind (e.g.
			// an inner `for true { defer f(); break }` nested inside an outer
			// `for true`), stop so we don't attribute the inner defer to the
			// enclosing loop's header.
			if wantComment != "" && cur.Comment == wantComment {
				return nil, nil
			}
			continue
		}
		// Collect all blocks in the natural loop of cur.
		loopBlocks := map[*ssa.BasicBlock]bool{cur: true}
		queue := make([]*ssa.BasicBlock, 0, len(backPreds))
		for _, p := range backPreds {
			if !loopBlocks[p] {
				loopBlocks[p] = true
				queue = append(queue, p)
			}
		}
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			for _, p := range n.Preds {
				if !loopBlocks[p] && cur.Dominates(p) {
					loopBlocks[p] = true
					queue = append(queue, p)
				}
			}
		}
		// Skip sibling loops whose header dominates b only because b follows
		// the loop (e.g. `for { for _, v := range x {}; defer f.Close() }`).
		if !loopBlocks[b] {
			continue
		}
		if wantComment != "" && cur.Comment != wantComment {
			return nil, nil
		}
		// For conditional loops (`for rows.Next()`, `for sc.Scan()`,
		// `for ctx.Err() == nil`), require the header block itself to evaluate
		// the loop condition call within [start, bodyStart) so an always-broken
		// inner loop cannot match an enclosing `for true` / `for cond` header.
		if requireCondCall {
			hasCondCall := false
			for _, instr := range cur.Instrs {
				if _, ok := instr.(*ssa.Call); ok {
					if p := instr.Pos(); p.IsValid() && p >= start && p < bodyStart {
						hasCondCall = true
						break
					}
				}
			}
			if !hasCondCall {
				return nil, nil
			}
		}
		// Reject if any positioned non-Phi instruction in the natural loop lies
		// outside [start, end]. *ssa.Phi nodes carry the position of the outer
		// variable's declaration, which is legitimately outside the loop.
		for lb := range loopBlocks {
			for _, instr := range lb.Instrs {
				if _, isPhi := instr.(*ssa.Phi); isPhi {
					continue
				}
				if p := instr.Pos(); p.IsValid() && (p < start || p > end) {
					return nil, nil
				}
			}
		}
		return cur, loopBlocks
	}
	return nil, nil
}

// deferRunsOnceInLoop reports whether d can execute at most a bounded number
// of times inside the loop headed by hdr, because:
//  1. a *ssa.Phi in hdr guards d and every path from d back to hdr falsifies
//     the guard while no other back-edge resets it (e.g. `first := true;
//     for rows.Next() { if !first { continue }; first = false; defer ... }`,
//     or `if last != nil { continue }; last = new(T); defer ...`), or
//  2. a bool *ssa.Phi in hdr exits the loop on the value carried by every
//     back-edge reachable from d (e.g. `tried := false; for { defer ...;
//     if err == nil || tried { return err }; tried = true }`), or
//  3. a monotonic integer counter *ssa.Phi in hdr is stepped on every back-edge
//     reachable from d and guarded by a direction-consistent exit check against
//     a loop-invariant limit (e.g. bounded retry loops).
func deferRunsOnceInLoop(d *ssa.Defer, hdr *ssa.BasicBlock, loopBlocks map[*ssa.BasicBlock]bool) bool {
	blocked := func(_, to *ssa.BasicBlock) bool { return !hdr.Dominates(to) }
	// Precompute which back-edge predecessors of hdr are reachable from d.
	backFromD := make(map[*ssa.BasicBlock]bool)
	var hdrFirst ssa.Instruction
	if len(hdr.Instrs) > 0 {
		hdrFirst = hdr.Instrs[0]
	}
	atHdr := func(instr ssa.Instruction) bool { return instr == hdrFirst }
	for _, pred := range hdr.Preds {
		if !hdr.Dominates(pred) || len(pred.Instrs) == 0 {
			continue
		}
		predTerm := pred.Instrs[len(pred.Instrs)-1]
		if d.Block() == pred || engine.Reaches(d, predTerm, atHdr, blocked) {
			backFromD[pred] = true
		}
	}
	if len(backFromD) == 0 {
		return false
	}

	// Case 1: *ssa.Phi guard in hdr dominating d whose back-edges reachable
	// from d all falsify the guard and whose other back-edges never reset it.
	guardedOnce := false
	engine.VisitConditions(d, func(branch *ssa.If, taken bool) bool {
		if guardPhiFalsifiedAfterDefer(branch.Cond, taken, hdr, backFromD) {
			guardedOnce = true
			return false
		}
		return true
	})
	if guardedOnce {
		return true
	}

	// Case 2 & 3: inspect phis in hdr for retry-once bool flags or bounded
	// integer loop counters.
	for _, instr := range hdr.Instrs {
		phi, ok := instr.(*ssa.Phi)
		if !ok {
			continue
		}
		if isRetryOnceBoolPhi(phi, hdr, loopBlocks, backFromD) {
			return true
		}
		if isBoundedLoopCounter(phi, hdr, loopBlocks, backFromD) {
			return true
		}
	}
	return false
}

// guardPhiFalsifiedAfterDefer reports whether (cond, taken) tests a *ssa.Phi
// in hdr such that every back-edge reachable from d produces a value that
// falsifies (cond, taken), and no other back-edge resets it to satisfy the guard.
func guardPhiFalsifiedAfterDefer(cond ssa.Value, taken bool, hdr *ssa.BasicBlock, backFromD map[*ssa.BasicBlock]bool) bool {
	for {
		un, ok := cond.(*ssa.UnOp)
		if !ok || un.Op != token.NOT {
			break
		}
		cond, taken = un.X, !taken
	}
	// Subcase 1a: bare bool *ssa.Phi in hdr.
	if phi, ok := cond.(*ssa.Phi); ok && phi.Block() == hdr {
		for i, edge := range phi.Edges {
			pred := hdr.Preds[i]
			if !hdr.Dominates(pred) {
				continue
			}
			val, isBool := boolConstVal(edge)
			if backFromD[pred] {
				if !isBool || val == taken {
					return false
				}
			} else if edge != phi && (!isBool || val == taken) {
				return false
			}
		}
		return true
	}
	// Subcase 1b: comparison of a *ssa.Phi in hdr against a constant (or nil),
	// e.g. `if st != 0 { continue }; st = 1`, `if last != nil { continue }; last = new(T)`,
	// `if n > 0 { continue }; n++`.
	bin, ok := cond.(*ssa.BinOp)
	if !ok {
		return false
	}
	var phi *ssa.Phi
	var c *ssa.Const
	op := bin.Op
	if p, ok := bin.X.(*ssa.Phi); ok && p.Block() == hdr {
		if k, ok := bin.Y.(*ssa.Const); ok {
			phi, c = p, k
		}
	} else if p, ok := bin.Y.(*ssa.Phi); ok && p.Block() == hdr {
		if k, ok := bin.X.(*ssa.Const); ok {
			phi, c = p, k
			op = flipComparisonOp(op)
		}
	}
	if phi == nil || c == nil || op == token.ILLEGAL {
		return false
	}
	// Normalize so (phi <guardOp> c) is the condition that MUST HOLD to reach d.
	guardOp := op
	if !taken {
		guardOp = negateComparisonOp(guardOp)
	}
	if guardOp == token.ILLEGAL {
		return false
	}
	// Entry constant (if all non-back-edges carry the same constant).
	initConst, hasInitInt := phiEntryIntConst(phi, hdr)
	falsifies := func(edge ssa.Value) bool {
		if c.IsNil() {
			if guardOp == token.EQL {
				return isDefinitelyNonNil(edge)
			}
			return false
		}
		if k, ok := edge.(*ssa.Const); ok && k.Value != nil && c.Value != nil && k.Value.Kind() == c.Value.Kind() {
			return !constant.Compare(k.Value, guardOp, c.Value)
		}
		if hasInitInt && c.Value != nil && c.Value.Kind() == constant.Int {
			if limit, ok := constant.Int64Val(c.Value); ok {
				if delta, ok := phiStepDelta(edge, phi); ok {
					next := initConst + delta
					switch guardOp {
					case token.LSS:
						return !(next < limit) && delta > 0
					case token.LEQ:
						return !(next <= limit) && delta > 0
					case token.GTR:
						return !(next > limit) && delta < 0
					case token.GEQ:
						return !(next >= limit) && delta < 0
					case token.EQL:
						return next != limit && ((delta > 0 && initConst >= limit) || (delta < 0 && initConst <= limit))
					}
				}
			}
		}
		return false
	}
	for i, edge := range phi.Edges {
		pred := hdr.Preds[i]
		if !hdr.Dominates(pred) {
			continue
		}
		if backFromD[pred] {
			if !falsifies(edge) {
				return false
			}
		} else if edge != phi && !falsifies(edge) {
			return false
		}
	}
	return true
}

func isDefinitelyNonNil(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Alloc, *ssa.MakeSlice, *ssa.MakeMap, *ssa.MakeChan, *ssa.MakeClosure, *ssa.Global:
		return true
	case *ssa.MakeInterface:
		return true
	case *ssa.ChangeType:
		return isDefinitelyNonNil(x.X)
	}
	return false
}

// isRetryOnceBoolPhi reports whether phi is a bool *ssa.Phi in hdr where every
// back-edge reachable from d carries a single constant val (and no other
// back-edge carries !val), and a branch in loopBlocks testing phi exits the
// loop on val and dominates every back-edge reachable from d.
func isRetryOnceBoolPhi(phi *ssa.Phi, hdr *ssa.BasicBlock, loopBlocks map[*ssa.BasicBlock]bool, backFromD map[*ssa.BasicBlock]bool) bool {
	var exitVal bool
	haveVal := false
	for i, edge := range phi.Edges {
		pred := hdr.Preds[i]
		if !hdr.Dominates(pred) || !backFromD[pred] {
			continue
		}
		val, isBool := boolConstVal(edge)
		if !isBool {
			return false
		}
		if !haveVal {
			exitVal, haveVal = val, true
		} else if exitVal != val {
			return false
		}
	}
	if !haveVal {
		return false
	}
	for i, edge := range phi.Edges {
		pred := hdr.Preds[i]
		if !hdr.Dominates(pred) || backFromD[pred] {
			continue
		}
		val, isBool := boolConstVal(edge)
		if edge != phi && (!isBool || val != exitVal) {
			return false
		}
	}
	for b := range loopBlocks {
		if len(b.Instrs) == 0 || len(b.Succs) != 2 {
			continue
		}
		br, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		cond := br.Cond
		wantTrue := exitVal
		for {
			un, ok := cond.(*ssa.UnOp)
			if !ok || un.Op != token.NOT {
				break
			}
			cond, wantTrue = un.X, !wantTrue
		}
		if cond != phi {
			continue
		}
		exitSucc := br.Block().Succs[1]
		if wantTrue {
			exitSucc = br.Block().Succs[0]
		}
		if loopBlocks[exitSucc] {
			continue
		}
		domsAll := true
		for pred := range backFromD {
			if !b.Dominates(pred) {
				domsAll = false
				break
			}
		}
		if domsAll {
			return true
		}
	}
	return false
}

// maxBoundedCounterTrips caps the constant trip count considered a small
// bounded retry loop (avoiding suppression of e.g. `if n == 10000000 { break }`).
const maxBoundedCounterTrips = 1000

// isBoundedLoopCounter reports whether phi is a monotonic integer loop counter
// in hdr stepped on every back-edge reachable from d, with each such back-edge
// dominated by an exit branch comparing the counter (or stepped value) against
// a loop-invariant limit in the direction of the step.
func isBoundedLoopCounter(phi *ssa.Phi, hdr *ssa.BasicBlock, loopBlocks map[*ssa.BasicBlock]bool, backFromD map[*ssa.BasicBlock]bool) bool {
	initVal, hasInit := phiEntryIntConst(phi, hdr)

	// Verify every back-edge reachable from d steps phi in the same direction,
	// and collect the step value and delta for each back-edge.
	stepDir := 0 // +1 or -1
	type backStep struct {
		pred  *ssa.BasicBlock
		val   ssa.Value
		delta int64
	}
	var steps []backStep
	var allStepping []backStep
	for i, edge := range phi.Edges {
		pred := hdr.Preds[i]
		if !hdr.Dominates(pred) {
			continue
		}
		if !backFromD[pred] {
			if edge == phi {
				continue
			}
			delta, ok := phiStepDelta(edge, phi)
			if !ok {
				return false
			}
			dir := 1
			if delta < 0 {
				dir = -1
			}
			if stepDir != 0 && stepDir != dir {
				return false
			}
			stepDir = dir
			allStepping = append(allStepping, backStep{pred: pred, val: edge, delta: delta})
			continue
		}
		// Back-edge reachable from d MUST step phi (edge == phi is rejected!).
		delta, ok := phiStepDelta(edge, phi)
		if !ok {
			return false
		}
		dir := 1
		if delta < 0 {
			dir = -1
		}
		if stepDir != 0 && stepDir != dir {
			return false
		}
		stepDir = dir
		bs := backStep{pred: pred, val: edge, delta: delta}
		steps = append(steps, bs)
		allStepping = append(allStepping, bs)
	}
	if stepDir == 0 || len(steps) == 0 {
		return false
	}

	// Each back-edge reachable from d must be dominated by an exit branch in
	// loopBlocks that compares phi or the edge's stepped value against a
	// loop-invariant limit in the direction of stepDir. For an == exit, every
	// stepping back-edge (including ones skipping d) must also have the same
	// unit step and be dominated by the exit check so the counter cannot skip
	// past the target value.
	for _, st := range steps {
		guarded := false
		for b := range loopBlocks {
			if !b.Dominates(st.pred) || len(b.Instrs) == 0 || len(b.Succs) != 2 {
				continue
			}
			br, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
			if !ok {
				continue
			}
			exit0 := !loopBlocks[b.Succs[0]]
			exit1 := !loopBlocks[b.Succs[1]]
			if exit0 == exit1 {
				continue
			}
			// exitTaken is the polarity of br.Cond that EXITS the loop.
			exitTaken := exit0
			okExit, isEq := isDirectionConsistentExit(br.Cond, exitTaken, phi, st.val, st.delta, initVal, hasInit, loopBlocks)
			if !okExit {
				continue
			}
			if isEq {
				allGuarded := true
				for _, other := range allStepping {
					if other.delta != st.delta || !b.Dominates(other.pred) {
						allGuarded = false
						break
					}
				}
				if !allGuarded {
					continue
				}
			}
			guarded = true
			break
		}
		if !guarded {
			return false
		}
	}
	return true
}

func isDirectionConsistentExit(cond ssa.Value, exitTaken bool, phi *ssa.Phi, stepVal ssa.Value, delta, initVal int64, hasInit bool, loopBlocks map[*ssa.BasicBlock]bool) (ok, isEq bool) {
	for {
		un, ok := cond.(*ssa.UnOp)
		if !ok || un.Op != token.NOT {
			break
		}
		cond, exitTaken = un.X, !exitTaken
	}
	bin, ok := cond.(*ssa.BinOp)
	if !ok {
		return false, false
	}
	isCounter := func(v ssa.Value) bool {
		if v == phi || v == stepVal {
			return true
		}
		d, ok := phiStepDelta(v, phi)
		return ok && d == delta
	}
	op := bin.Op
	var limit ssa.Value
	if isCounter(bin.X) {
		limit = bin.Y
	} else if isCounter(bin.Y) {
		limit = bin.X
		op = flipComparisonOp(op)
	} else {
		return false, false
	}
	if op == token.ILLEGAL || !isLoopInvariantVal(limit, loopBlocks, 0) {
		return false, false
	}
	if !exitTaken {
		op = negateComparisonOp(op)
	}
	if op == token.ILLEGAL {
		return false, false
	}
	limitVal, hasLimit := intConstVal(limit)
	if delta > 0 {
		switch op {
		case token.GTR, token.GEQ:
			if hasInit && hasLimit && limitVal > initVal && uint64(limitVal-initVal)/uint64(delta) > maxBoundedCounterTrips {
				return false, false
			}
			return true, false
		case token.EQL:
			if delta != 1 {
				return false, false
			}
			if hasInit && hasLimit {
				return limitVal >= initVal && uint64(limitVal-initVal) <= maxBoundedCounterTrips, true
			}
			return true, true
		}
	} else {
		switch op {
		case token.LSS, token.LEQ:
			if hasInit && hasLimit && initVal > limitVal && uint64(initVal-limitVal)/uint64(-delta) > maxBoundedCounterTrips {
				return false, false
			}
			return true, false
		case token.EQL:
			if delta != -1 {
				return false, false
			}
			if hasInit && hasLimit {
				return limitVal <= initVal && uint64(initVal-limitVal) <= maxBoundedCounterTrips, true
			}
			return true, true
		}
	}
	return false, false
}

func phiEntryIntConst(phi *ssa.Phi, hdr *ssa.BasicBlock) (int64, bool) {
	var val int64
	have := false
	for i, edge := range phi.Edges {
		if hdr.Dominates(hdr.Preds[i]) {
			continue
		}
		v, ok := intConstVal(edge)
		if !ok {
			return 0, false
		}
		if !have {
			val, have = v, true
		} else if val != v {
			return 0, false
		}
	}
	return val, have
}

type phiStepMemo struct {
	delta int64
	ok    bool
	done  bool
}

// phiStepDelta returns the non-zero constant delta if edge computes phi + delta
// or phi - (-delta), or is a *ssa.Phi merging such steps with the same delta.
func phiStepDelta(edge ssa.Value, phi *ssa.Phi) (int64, bool) {
	return phiStepDeltaSeen(edge, phi, nil)
}

func phiStepDeltaSeen(edge ssa.Value, phi *ssa.Phi, seen map[*ssa.Phi]phiStepMemo) (int64, bool) {
	switch x := edge.(type) {
	case *ssa.BinOp:
		if x.Op != token.ADD && x.Op != token.SUB {
			return 0, false
		}
		if x.X == phi {
			c, ok := intConstVal(x.Y)
			if !ok || c == 0 {
				return 0, false
			}
			if x.Op == token.SUB {
				c = -c
			}
			return c, true
		}
		if x.Y == phi && x.Op == token.ADD {
			c, ok := intConstVal(x.X)
			if !ok || c == 0 {
				return 0, false
			}
			return c, true
		}
	case *ssa.Phi:
		if x == phi || len(x.Edges) == 0 {
			return 0, false
		}
		if m, visited := seen[x]; visited {
			if !m.done {
				return 0, false
			}
			return m.delta, m.ok
		}
		if len(seen) >= engine.MaxSteps {
			return 0, false
		}
		if seen == nil {
			seen = make(map[*ssa.Phi]phiStepMemo)
		}
		seen[x] = phiStepMemo{}
		var common int64
		for i, e := range x.Edges {
			d, ok := phiStepDeltaSeen(e, phi, seen)
			if !ok {
				seen[x] = phiStepMemo{done: true}
				return 0, false
			}
			if i == 0 {
				common = d
			} else if d != common {
				seen[x] = phiStepMemo{done: true}
				return 0, false
			}
		}
		seen[x] = phiStepMemo{delta: common, ok: true, done: true}
		return common, true
	}
	return 0, false
}

// isLoopInvariantVal reports whether v is heuristically invariant across
// iterations of loopBlocks: a constant, parameter, free variable, global,
// value defined outside loopBlocks, load of a global/freevar/field with no
// direct store in loopBlocks, len/cap of an invariant slice/array/string, or
// arithmetic/address derivation of invariant operands.
func isLoopInvariantVal(v ssa.Value, loopBlocks map[*ssa.BasicBlock]bool, depth int) bool {
	if v == nil || depth > 8 {
		return false
	}
	switch x := v.(type) {
	case *ssa.Const, *ssa.Parameter, *ssa.FreeVar, *ssa.Global:
		return true
	case *ssa.FieldAddr:
		return isLoopInvariantVal(x.X, loopBlocks, depth+1)
	case *ssa.UnOp:
		if x.Op == token.MUL && loopBlocks[x.Block()] {
			switch addr := x.X.(type) {
			case *ssa.FieldAddr:
				return isLoopInvariantVal(addr.X, loopBlocks, depth+1) && !fieldWrittenInBlocks(addr, loopBlocks)
			case *ssa.Global, *ssa.FreeVar:
				return !addrWrittenInBlocks(addr, loopBlocks)
			}
			return false
		}
		return !loopBlocks[x.Block()]
	case *ssa.BinOp:
		return isLoopInvariantVal(x.X, loopBlocks, depth+1) && isLoopInvariantVal(x.Y, loopBlocks, depth+1)
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && (b.Name() == "len" || b.Name() == "cap") && len(x.Call.Args) == 1 {
			return isStableLenType(x.Call.Args[0].Type()) && isLoopInvariantVal(x.Call.Args[0], loopBlocks, depth+1)
		}
		return !loopBlocks[x.Block()]
	case *ssa.Convert:
		return isLoopInvariantVal(x.X, loopBlocks, depth+1)
	case *ssa.ChangeType:
		return isLoopInvariantVal(x.X, loopBlocks, depth+1)
	case ssa.Instruction:
		return !loopBlocks[x.Block()]
	}
	return false
}

func addrWrittenInBlocks(addr ssa.Value, blocks map[*ssa.BasicBlock]bool) bool {
	for b := range blocks {
		for _, instr := range b.Instrs {
			if st, ok := instr.(*ssa.Store); ok && st.Addr == addr {
				return true
			}
		}
	}
	return false
}

func fieldWrittenInBlocks(fa *ssa.FieldAddr, blocks map[*ssa.BasicBlock]bool) bool {
	target, ok := engine.FieldVar(fa)
	if !ok {
		return true
	}
	for b := range blocks {
		for _, instr := range b.Instrs {
			st, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			if other, ok := st.Addr.(*ssa.FieldAddr); ok {
				if fv, ok := engine.FieldVar(other); ok && fv == target {
					return true
				}
			}
		}
	}
	return false
}

func flipComparisonOp(op token.Token) token.Token {
	switch op {
	case token.EQL, token.NEQ:
		return op
	case token.LSS:
		return token.GTR
	case token.LEQ:
		return token.GEQ
	case token.GTR:
		return token.LSS
	case token.GEQ:
		return token.LEQ
	}
	return token.ILLEGAL
}

func negateComparisonOp(op token.Token) token.Token {
	switch op {
	case token.EQL:
		return token.NEQ
	case token.NEQ:
		return token.EQL
	case token.LSS:
		return token.GEQ
	case token.LEQ:
		return token.GTR
	case token.GTR:
		return token.LEQ
	case token.GEQ:
		return token.LSS
	}
	return token.ILLEGAL
}

// isUnboundedLoopCond reports whether cond is a standard unbounded loop
// condition: (*database/sql.Rows).Next(), (*bufio.Scanner).Scan(), or
// (context.Context).Err() == nil.
func isUnboundedLoopCond(info *types.Info, cond ast.Expr) bool {
	if info == nil || cond == nil {
		return false
	}
	cond = ast.Unparen(cond)
	switch x := cond.(type) {
	case *ast.CallExpr:
		return isUnboundedCursorCall(info, x)
	case *ast.BinaryExpr:
		if x.Op != token.EQL {
			return false
		}
		lhs := ast.Unparen(x.X)
		rhs := ast.Unparen(x.Y)
		isNil := func(e ast.Expr) bool {
			id, ok := e.(*ast.Ident)
			return ok && info.Uses[id] == types.Universe.Lookup("nil")
		}
		if isNil(rhs) {
			if call, ok := lhs.(*ast.CallExpr); ok {
				return isContextErrCall(info, call)
			}
		}
		if isNil(lhs) {
			if call, ok := rhs.(*ast.CallExpr); ok {
				return isContextErrCall(info, call)
			}
		}
	}
	return false
}

func methodOfCall(info *types.Info, call *ast.CallExpr) (*types.Func, bool) {
	if len(call.Args) != 0 {
		return nil, false
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	fn, ok := info.Uses[sel.Sel].(*types.Func)
	if !ok || fn.Pkg() == nil {
		return nil, false
	}
	return fn, true
}

func isUnboundedCursorCall(info *types.Info, call *ast.CallExpr) bool {
	fn, ok := methodOfCall(info, call)
	if !ok {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	recv := sig.Recv().Type()
	if ptr, ok := recv.(*types.Pointer); ok {
		recv = ptr.Elem()
	}
	named, ok := recv.(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return false
	}
	switch named.Obj().Pkg().Path() {
	case "database/sql":
		return named.Obj().Name() == "Rows" && fn.Name() == "Next"
	case "bufio":
		return named.Obj().Name() == "Scanner" && fn.Name() == "Scan"
	case "encoding/json":
		return named.Obj().Name() == "Decoder" && fn.Name() == "More"
	}
	return false
}

func isConstTrueExpr(info *types.Info, expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	tv, ok := info.Types[expr]
	return ok && tv.Value != nil && tv.Value.Kind() == constant.Bool && constant.BoolVal(tv.Value)
}

func isContextErrCall(info *types.Info, call *ast.CallExpr) bool {
	fn, ok := methodOfCall(info, call)
	if !ok || fn.Name() != "Err" {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	named, ok := sig.Recv().Type().(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "context" && named.Obj().Name() == "Context"
}
