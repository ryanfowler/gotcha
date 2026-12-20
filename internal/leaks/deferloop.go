package leaks

import (
	"fmt"
	"go/ast"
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
	}
	deferLoop := make(map[token.Pos]loopInfo)
	recordBody := func(loopStart, loopEnd token.Pos, body *ast.BlockStmt, wantComment string) {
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
				if x.Init == nil && x.Cond == nil && x.Post == nil {
					recordBody(x.Pos(), x.End(), x.Body, "for.body")
				} else if x.Init == nil && x.Post == nil && isUnboundedLoopCond(c.pass.TypesInfo, x.Cond) {
					recordBody(x.Pos(), x.End(), x.Body, "for.loop")
				}
			case *ast.RangeStmt:
				if x.X != nil {
					if tv, ok := c.pass.TypesInfo.Types[x.X]; ok && tv.Type != nil {
						if _, isChan := tv.Type.Underlying().(*types.Chan); isChan {
							recordBody(x.Pos(), x.End(), x.Body, "rangechan.loop")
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
				hdr := innermostLoopHeaderInSpan(d.Block(), li.loopStart, li.bodyStart, li.loopEnd, li.wantHeaderComment)
				if hdr == nil {
					continue
				}
				stop := func(instr ssa.Instruction) bool {
					call, ok := instr.(*ssa.Call)
					return ok && isNoReturnCall(call)
				}
				blocked := func(_, to *ssa.BasicBlock) bool {
					return !hdr.Dominates(to)
				}
				if !engine.Reaches(d, d, stop, blocked) {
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
func innermostLoopHeaderInSpan(b *ssa.BasicBlock, start, bodyStart, end token.Pos, wantComment string) *ssa.BasicBlock {
	for cur := b; cur != nil; cur = cur.Idom() {
		var backPreds []*ssa.BasicBlock
		for _, pred := range cur.Preds {
			if cur.Dominates(pred) {
				backPreds = append(backPreds, pred)
			}
		}
		if len(backPreds) == 0 {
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
			return nil
		}
		// For conditional loops (`for rows.Next()`, `for sc.Scan()`,
		// `for ctx.Err() == nil`), require the header block itself to evaluate
		// the loop condition call within [start, bodyStart) so an always-broken
		// inner loop cannot match an enclosing `for true` / `for cond` header.
		if wantComment == "for.loop" {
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
				return nil
			}
		}
		// Reject if any positioned instruction in the natural loop lies outside [start, end].
		for lb := range loopBlocks {
			for _, instr := range lb.Instrs {
				if p := instr.Pos(); p.IsValid() && (p < start || p > end) {
					return nil
				}
			}
		}
		return cur
	}
	return nil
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
	}
	return false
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
