package leaks

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// edge is a step from one block of a function to the next.
type edge = [2]*ssa.BasicBlock

// acquisition is a call that gives its caller something to release, such as
// an open file.
type acquisition struct {
	call  *ssa.Call
	value ssa.Value    // the thing to release
	err   *ssa.Extract // the error of the call, or nil if the code ignores it
	// unused is true if the code does not use the value.
	unused   bool
	releases []ssa.Instruction
	// nothing holds the edges after which there is nothing to release.
	nothing []edge
}

// leakingReturn returns a return of fn that the code can reach after the call
// succeeds, without a release. It returns nil if there is none, or if the code
// does not show that the call can succeed.
func (a acquisition) leakingReturn(fn *ssa.Function) (*ssa.Return, token.Pos) {
	// A deferred function that captures the variable also releases a value that
	// the variable gets later:
	//
	//	var f *os.File
	//	defer func() { if f != nil { f.Close() } }()
	//	f, err = os.Open(name)
	for _, r := range a.releases {
		if _, ok := r.(*ssa.Defer); ok && engine.MayPrecede(r, a.call, nil) {
			return nil, token.NoPos
		}
	}
	nothing := slices.Concat(a.nothing, nilCheckEdges(a.value, true), endlessEdges(fn))
	if a.err != nil {
		nothing = append(nothing, nilCheckEdges(a.err, false)...)
	}
	blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(nothing, edge{from, to}) }
	stop := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && isNoReturnCall(call) || slices.Contains(a.releases, instr)
	}

	// The path must start where the call succeeded for certain: the code
	// ignores the error, or it examined the error or the value.
	type startPoint struct {
		instr   ssa.Instruction
		blocked func(from, to *ssa.BasicBlock) bool
	}
	var starts []startPoint
	if a.err == nil || a.unused {
		starts = []startPoint{{instr: a.call, blocked: blocked}}
	} else {
		var seen []edge
		for _, e := range append(nilCheckEdges(a.err, true), nilCheckEdges(a.value, false)...) {
			if len(e[1].Instrs) == 0 || unreachableBlock(e[1]) || slices.Contains(seen, e) {
				continue
			}
			first := e[1].Instrs[0]
			// The search does not examine its first instruction, which can be
			// the release.
			if stop(first) {
				continue
			}
			if engine.Reaches(a.call, first, stop, blocked) {
				seen = append(seen, e)
				spBlocked := blocked
				if extra := infeasiblePhiEdges(fn, a.err, e, stop, blocked); len(extra) > 0 {
					spBlocked = func(from, to *ssa.BasicBlock) bool {
						return blocked(from, to) || slices.Contains(extra, edge{from, to})
					}
				}
				starts = append(starts, startPoint{instr: first, blocked: spBlocked})
			}
		}
	}
	for _, b := range fn.Blocks {
		if unreachableBlock(b) {
			continue
		}
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if ok && slices.ContainsFunc(starts, func(sp startPoint) bool { return engine.Reaches(sp.instr, ret, stop, sp.blocked) }) {
			return ret, ret.Pos()
		}
	}
	return nil, token.NoPos
}

// infeasiblePhiEdges returns CFG edges that cannot be taken on any path
// starting at startEdge = (e0, e1) (where aErr == nil) under baseBlocked:
//   - A bool *ssa.Phi whose every reachable incoming edge carries the same
//     boolean constant val (e.g. `ok := false; if err == nil { ok = true };
//     if ok { c.Close() }`) blocks the !val branch of any *ssa.If testing it.
//   - An error/interface *ssa.Phi whose every reachable incoming edge is aErr
//     or nil (e.g. `if err != nil { err = fmt.Errorf(...) }; if err != nil
//     { return err }`) blocks its non-nil check edges. If aErr can be
//     re-executed around a loop without first hitting a release (stop), aErr
//     is not treated as nil across iterations.
func infeasiblePhiEdges(fn *ssa.Function, aErr ssa.Value, startEdge edge, stop func(ssa.Instruction) bool, baseBlocked func(from, to *ssa.BasicBlock) bool) []edge {
	// Single BFS from startEdge[1] under baseBlocked to find all reachable blocks.
	reached := map[*ssa.BasicBlock]bool{startEdge[1]: true}
	queue := []*ssa.BasicBlock{startEdge[1]}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, succ := range cur.Succs {
			if !reached[succ] && !baseBlocked(cur, succ) {
				reached[succ] = true
				queue = append(queue, succ)
			}
		}
	}
	aErrRepeats := false
	if errInstr, ok := aErr.(ssa.Instruction); ok && len(startEdge[1].Instrs) > 0 &&
		engine.Reaches(startEdge[1].Instrs[0], errInstr, stop, baseBlocked) {
		aErrRepeats = true
	}
	isNilOrErr := func(v ssa.Value) bool {
		if aErr != nil && !aErrRepeats && v == aErr {
			return true
		}
		k, ok := v.(*ssa.Const)
		return ok && k.IsNil()
	}
	var extra []edge
	for _, b := range fn.Blocks {
		if !reached[b] || unreachableBlock(b) || b.Dominates(startEdge[0]) {
			continue
		}
		for _, instr := range b.Instrs {
			phi, ok := instr.(*ssa.Phi)
			if !ok || len(phi.Edges) < 2 {
				continue
			}
			allBool, haveBool, boolVal := true, false, false
			allNilErr := true
			fedAny := false
			for i, ev := range phi.Edges {
				pred := b.Preds[i]
				fed := reached[pred] || (b == startEdge[1] && pred == startEdge[0])
				if !fed {
					continue
				}
				fedAny = true
				if bv, isB := boolConstVal(ev); isB {
					if !haveBool {
						boolVal, haveBool = bv, true
					} else if boolVal != bv {
						allBool = false
					}
				} else {
					allBool = false
				}
				if !isNilOrErr(ev) {
					allNilErr = false
				}
			}
			if !fedAny {
				continue
			}
			if allBool && haveBool {
				extra = append(extra, boolPhiImpossibleEdges(phi, boolVal)...)
			}
			if allNilErr {
				extra = append(extra, nilCheckEdges(phi, false)...)
			}
		}
	}
	return extra
}

// boolPhiImpossibleEdges returns the *ssa.If outgoing edges that are impossible
// when phi is guaranteed to equal val (handling direct uses and !phi).
func boolPhiImpossibleEdges(phi *ssa.Phi, val bool) []edge {
	var out []edge
	var walk func(v ssa.Value, cur bool, depth int)
	walk = func(v ssa.Value, cur bool, depth int) {
		if depth > 4 || v.Referrers() == nil {
			return
		}
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.UnOp:
				if x.Op == token.NOT {
					walk(x, !cur, depth+1)
				}
			case *ssa.If:
				if x.Cond == v && len(x.Block().Succs) == 2 {
					// When v == cur, the opposite successor cannot be taken.
					if cur {
						out = append(out, edge{x.Block(), x.Block().Succs[1]})
					} else {
						out = append(out, edge{x.Block(), x.Block().Succs[0]})
					}
				}
			}
		}
	}
	walk(phi, val, 0)
	return out
}

// endlessEdges returns the edges that end a loop over the channel of a ticker.
// No code closes such a channel, so the program does not take these edges.
func endlessEdges(fn *ssa.Function) []edge {
	var edges []edge
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			receive, ok := instr.(*ssa.UnOp)
			if !ok || receive.Op != token.ARROW || !receive.CommaOk {
				continue
			}
			switch ch := receive.X.(type) {
			case *ssa.Call:
				if callee := ch.Call.StaticCallee(); callee != nil && callee.RelString(nil) == "time.Tick" {
					edges = append(edges, closedEdges(receive)...)
				}
			case *ssa.UnOp:
				if field, ok := ch.X.(*ssa.FieldAddr); ok && types.TypeString(field.X.Type(), nil) == "*time.Ticker" {
					edges = append(edges, closedEdges(receive)...)
				}
			}
		}
	}
	return edges
}
