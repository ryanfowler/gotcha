package leaks

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// edge is a step from one block of a function to the next.
type edge = [2]*ssa.BasicBlock

// phiScope restricts an ownedAction derived through a *ssa.Phi to paths that
// entered phi.Block() from one of its carrying predecessors.
type phiScope struct {
	phi      *ssa.Phi
	carrying []*ssa.BasicBlock
}

// ownedAction is an instruction that transitions an owned resource out of the
// owned state (to released, transferred, or unknown).
type ownedAction struct {
	instr ssa.Instruction
	scope *phiScope // nil for direct uses
}

// acquisition is a call that gives its caller something to release, such as
// an open file.
type acquisition struct {
	call  *ssa.Call
	value ssa.Value    // the thing to release
	err   *ssa.Extract // the error of the call, or nil if the code ignores it
	// unused is true if the code does not use the value.
	unused    bool
	releases  []ownedAction
	transfers []ownedAction
	unknowns  []ownedAction
	// nothing holds the edges after which there is nothing to release.
	nothing []edge
}

func (a *acquisition) addRelease(instr ssa.Instruction, scope *phiScope) {
	a.releases = append(a.releases, ownedAction{instr: instr, scope: scope})
}

func (a *acquisition) addTransfer(instr ssa.Instruction, scope *phiScope) {
	a.transfers = append(a.transfers, ownedAction{instr: instr, scope: scope})
}

func (a *acquisition) addUnknown(instr ssa.Instruction, scope *phiScope) {
	a.unknowns = append(a.unknowns, ownedAction{instr: instr, scope: scope})
}

func (a *acquisition) hasTransfers() bool {
	return len(a.transfers) > 0
}

func (a *acquisition) hasUnknowns() bool {
	return len(a.unknowns) > 0
}

// leakWitness records a leaking return and the CFG witness path from the
// feasible success start block to that return.
type leakWitness struct {
	ret  *ssa.Return
	pos  token.Pos
	path []*ssa.BasicBlock
}

// leakOutcome describes either a proven leaking return or the reason the
// candidate was suppressed (distinguishing disproven vs unknown facts).
type leakOutcome struct {
	witness  *leakWitness
	suppress string    // non-empty when witness == nil
	pos      token.Pos // optional source position of the suppressing instruction
}

// leakingReturn returns a return of fn that the code can reach after the call
// succeeds, without a release, transfer, or unknown escaping use. It returns nil
// if there is none, or if the code does not show that the call can succeed.
func (a acquisition) leakingReturn(fn *ssa.Function) (*ssa.Return, token.Pos) {
	out := a.analyzeLeak(fn)
	if out.witness == nil {
		return nil, token.NoPos
	}
	return out.witness.ret, out.witness.pos
}

func (a acquisition) analyzeLeak(fn *ssa.Function) leakOutcome {
	// A deferred function that captures the variable also releases a value that
	// the variable gets later:
	//
	//	var f *os.File
	//	defer func() { if f != nil { f.Close() } }()
	//	f, err = os.Open(name)
	for _, r := range a.releases {
		if r.scope == nil {
			if _, ok := r.instr.(*ssa.Defer); ok && engine.MayPrecede(r.instr, a.call, nil) {
				return leakOutcome{suppress: "disproven: deferred release registered", pos: r.instr.Pos()}
			}
		}
	}
	nothing := slices.Concat(a.nothing, nilCheckEdges(a.value, true), endlessEdges(fn))
	if a.err != nil {
		nothing = append(nothing, nilCheckEdges(a.err, false)...)
	}
	blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(nothing, edge{from, to}) }

	// Unconditional stops between a.call and the feasible success check.
	uncondStop := func(instr ssa.Instruction) bool {
		if call, ok := instr.(*ssa.Call); ok && isNoReturnCall(call) {
			return true
		}
		for _, act := range a.releases {
			if act.scope == nil && act.instr == instr {
				return true
			}
		}
		for _, act := range a.transfers {
			if act.scope == nil && act.instr == instr {
				return true
			}
		}
		for _, act := range a.unknowns {
			if act.scope == nil && act.instr == instr {
				return true
			}
		}
		return false
	}

	// The path must start where the call succeeded for certain: the code
	// ignores the error, or it examined the error or the value.
	type startPoint struct {
		block   *ssa.BasicBlock
		startAt int
		from    *ssa.BasicBlock // predecessor block if started at an edge (nil if at a.call)
		blocked func(from, to *ssa.BasicBlock) bool
	}
	var starts []startPoint
	if a.err == nil || a.unused {
		idx := slices.Index(a.call.Block().Instrs, ssa.Instruction(a.call))
		if idx >= 0 {
			starts = []startPoint{{block: a.call.Block(), startAt: idx + 1, blocked: blocked}}
		}
	} else {
		var seen []edge
		for _, e := range append(nilCheckEdges(a.err, true), nilCheckEdges(a.value, false)...) {
			if len(e[1].Instrs) == 0 || unreachableBlock(e[1]) || slices.Contains(seen, e) {
				continue
			}
			first := e[1].Instrs[0]
			if engine.Reaches(a.call, first, uncondStop, blocked) {
				seen = append(seen, e)
				spBlocked := blocked
				if extra := infeasiblePhiEdges(fn, a.err, e, uncondStop, blocked); len(extra) > 0 {
					spBlocked = func(from, to *ssa.BasicBlock) bool {
						return blocked(from, to) || slices.Contains(extra, edge{from, to})
					}
				}
				starts = append(starts, startPoint{block: e[1], startAt: 0, from: e[0], blocked: spBlocked})
			}
		}
	}
	if len(starts) == 0 {
		return leakOutcome{suppress: "unknown: no proven feasible success path after error check"}
	}
	var lastSuppress string
	var lastPos token.Pos
	for _, sp := range starts {
		w, sup, supPos := a.searchLeak(sp.block, sp.startAt, sp.from, uncondStop, blocked, sp.blocked)
		if w != nil {
			return leakOutcome{witness: w}
		}
		if sup != "" && lastSuppress == "" {
			lastSuppress, lastPos = sup, supPos
		}
	}
	if lastSuppress != "" {
		return leakOutcome{suppress: lastSuppress, pos: lastPos}
	}
	return leakOutcome{suppress: "disproven: every feasible path releases or transfers ownership"}
}

// leakingReturnFromEntry reports whether fn can reach a return from its entry
// block without releasing, transferring, or escaping a.value. Used to verify
// that a helper function unconditionally releases its parameter.
func (a acquisition) leakingReturnFromEntry(fn *ssa.Function) bool {
	if len(fn.Blocks) == 0 {
		return true
	}
	nothing := slices.Concat(a.nothing, nilCheckEdges(a.value, true), endlessEdges(fn))
	blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(nothing, edge{from, to}) }
	w, _, _ := a.searchLeak(fn.Blocks[0], 0, nil, nil, blocked, blocked)
	return w != nil
}

const (
	maxPhiScopes   = 8
	maxVisitStates = 4096
)

// searchLeak performs a bounded forward CFG search from (startBlock, startAt)
// tracking per-path ownership state (owned vs released/transferred/unknown)
// and phi-carrying edge masks.
func (a acquisition) searchLeak(startBlock *ssa.BasicBlock, startAt int, startPred *ssa.BasicBlock, uncondStop func(ssa.Instruction) bool, preBlocked, blocked func(from, to *ssa.BasicBlock) bool) (*leakWitness, string, token.Pos) {
	// Index distinct phi scopes (bounded to maxPhiScopes; if more, bail out
	// conservatively to avoid false positives).
	var scopes []*phiScope
	scopeIdx := make(map[*phiScope]uint8)
	registerScope := func(s *phiScope) (uint8, bool) {
		if s == nil {
			return 0, true
		}
		if idx, ok := scopeIdx[s]; ok {
			return idx, true
		}
		if len(scopes) >= maxPhiScopes {
			return 0, false
		}
		idx := uint8(len(scopes))
		scopes = append(scopes, s)
		scopeIdx[s] = idx
		return idx, true
	}

	// Map each instruction to the list of scope masks that discharge ownership
	// at that instruction (nil scope => unconditional), preserving whether the
	// discharge is an unknown/escaping use vs a proven release/transfer.
	type actionMask struct {
		uncond  bool
		bit     uint8
		unknown bool
	}
	discharges := make(map[ssa.Instruction][]actionMask)
	addActions := func(actions []ownedAction, isUnknown bool) bool {
		for _, act := range actions {
			if act.instr == nil {
				continue
			}
			if act.scope == nil {
				discharges[act.instr] = append(discharges[act.instr], actionMask{uncond: true, unknown: isUnknown})
				continue
			}
			idx, ok := registerScope(act.scope)
			if !ok {
				return false
			}
			discharges[act.instr] = append(discharges[act.instr], actionMask{bit: idx, unknown: isUnknown})
		}
		return true
	}
	if !addActions(a.releases, false) || !addActions(a.transfers, false) || !addActions(a.unknowns, true) {
		return nil, "unknown: path-state budget exceeded", token.NoPos
	}

	// discharged returns (stopped, isUnknown). Proven release/transfer wins over
	// unknown if both attach to the same instruction.
	discharged := func(instr ssa.Instruction, mask uint8) (bool, bool) {
		if call, ok := instr.(*ssa.Call); ok && isNoReturnCall(call) {
			return true, false
		}
		matched := false
		onlyUnknown := true
		for _, am := range discharges[instr] {
			if am.uncond || (mask&(1<<am.bit)) != 0 {
				matched = true
				if !am.unknown {
					onlyUnknown = false
				}
			}
		}
		return matched, matched && onlyUnknown
	}

	// Map block -> scope indices whose phi lives in that block.
	blockScopes := make(map[*ssa.BasicBlock][]uint8)
	for i, s := range scopes {
		blockScopes[s.phi.Block()] = append(blockScopes[s.phi.Block()], uint8(i))
	}

	type state struct {
		block *ssa.BasicBlock
		mask  uint8
	}
	type node struct {
		st      state
		startAt int
	}

	// Compute initial phi masks at startBlock when starting after a success
	// check (e.g. a phi occurred between a.call and the err == nil branch).
	initMasks := []uint8{0}
	if startPred != nil && a.call != nil && len(scopes) > 0 {
		var budgetExceeded bool
		initMasks, budgetExceeded = initialPhiMasks(a.call, startPred, startBlock, scopes, blockScopes, uncondStop, preBlocked)
		if budgetExceeded {
			return nil, "unknown: path-state budget exceeded", token.NoPos
		}
		if len(initMasks) == 0 {
			return nil, "", token.NoPos
		}
	}

	visited := make(map[state]bool, len(initMasks))
	parent := make(map[state]state)
	queue := make([]node, 0, len(initMasks))
	for _, m := range initMasks {
		st := state{block: startBlock, mask: m}
		if !visited[st] {
			visited[st] = true
			queue = append(queue, node{st: st, startAt: startAt})
		}
	}

	type branchFact struct {
		val ssa.Value
		op  token.Token // 0 for plain bool, or token.EQL / token.LSS
		x   ssa.Value
		y   ssa.Value
	}

	isFloatType := func(t types.Type) bool {
		b, ok := t.Underlying().(*types.Basic)
		return ok && b.Info()&types.IsFloat != 0
	}

	sameOperand := func(a, b ssa.Value) bool {
		if a == b {
			return true
		}
		ca, okA := a.(*ssa.Const)
		cb, okB := b.(*ssa.Const)
		if !okA || !okB || !types.Identical(ca.Type(), cb.Type()) {
			return false
		}
		if ca.Value == nil || cb.Value == nil {
			return ca.Value == nil && cb.Value == nil
		}
		return constant.Compare(ca.Value, token.EQL, cb.Value)
	}

	sameFact := func(a, b branchFact) bool {
		if a.op != b.op {
			return false
		}
		if a.op == 0 {
			return a.val == b.val
		}
		if sameOperand(a.x, b.x) && sameOperand(a.y, b.y) {
			return true
		}
		if a.op == token.EQL && sameOperand(a.x, b.y) && sameOperand(a.y, b.x) {
			return true
		}
		return false
	}

	// branchCond extracts a normalized (fact, tookTrue) when edge (from -> to)
	// is a conditional branch on an immutable SSA value or non-float comparison.
	branchCond := func(from, to *ssa.BasicBlock) (branchFact, bool, bool) {
		if len(from.Instrs) == 0 || len(from.Succs) != 2 {
			return branchFact{}, false, false
		}
		ifInstr, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
		if !ok {
			return branchFact{}, false, false
		}
		var want bool
		switch to {
		case from.Succs[0]:
			want = true
		case from.Succs[1]:
			want = false
		default:
			return branchFact{}, false, false
		}
		cond := ifInstr.Cond
		for range 4 {
			unop, ok := cond.(*ssa.UnOp)
			if !ok || unop.Op != token.NOT {
				break
			}
			cond = unop.X
			want = !want
		}
		if bin, ok := cond.(*ssa.BinOp); ok && !isFloatType(bin.X.Type()) && !isFloatType(bin.Y.Type()) {
			switch bin.Op {
			case token.EQL:
				return branchFact{op: token.EQL, x: bin.X, y: bin.Y}, want, true
			case token.NEQ:
				return branchFact{op: token.EQL, x: bin.X, y: bin.Y}, !want, true
			case token.LSS:
				return branchFact{op: token.LSS, x: bin.X, y: bin.Y}, want, true
			case token.GEQ:
				return branchFact{op: token.LSS, x: bin.X, y: bin.Y}, !want, true
			case token.GTR:
				return branchFact{op: token.LSS, x: bin.Y, y: bin.X}, want, true
			case token.LEQ:
				return branchFact{op: token.LSS, x: bin.Y, y: bin.X}, !want, true
			}
		}
		return branchFact{val: cond}, want, true
	}

	factStopsAt := func(f branchFact, b *ssa.BasicBlock) bool {
		if f.op == 0 {
			def, ok := f.val.(ssa.Instruction)
			return ok && def.Block() == b
		}
		if def, ok := f.x.(ssa.Instruction); ok && def.Block() == b {
			return true
		}
		if def, ok := f.y.(ssa.Instruction); ok && def.Block() == b {
			return true
		}
		return false
	}

	contradictsPath := func(cur state, succ *ssa.BasicBlock) bool {
		fact, want, ok := branchCond(cur.block, succ)
		if !ok {
			return false
		}
		// Walk backward along the witness path up to the definition of any
		// operand in fact so loop iterations with fresh definitions don't
		// falsely contradict earlier iterations.
		child := cur
		for {
			prev, hasPrev := parent[child]
			if !hasPrev {
				break
			}
			if prevFact, prevWant, ok := branchCond(prev.block, child.block); ok && sameFact(prevFact, fact) && prevWant != want {
				return true
			}
			if factStopsAt(fact, prev.block) {
				break
			}
			child = prev
		}
		return false
	}

	var hitUnknownPos token.Pos
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		b := cur.st.block
		if unreachableBlock(b) {
			continue
		}

		stopped := false
		for i := cur.startAt; i < len(b.Instrs); i++ {
			instr := b.Instrs[i]
			if isDischarged, isUnknown := discharged(instr, cur.st.mask); isDischarged {
				if isUnknown && !hitUnknownPos.IsValid() {
					hitUnknownPos = instr.Pos()
				}
				stopped = true
				break
			}
			if ret, ok := instr.(*ssa.Return); ok {
				// Reconstruct witness path.
				var path []*ssa.BasicBlock
				for s := cur.st; ; {
					path = append(path, s.block)
					p, ok := parent[s]
					if !ok {
						break
					}
					s = p
				}
				slices.Reverse(path)
				return &leakWitness{ret: ret, pos: ret.Pos(), path: path}, "", token.NoPos
			}
		}
		if stopped {
			continue
		}

		for _, succ := range b.Succs {
			if unreachableBlock(succ) || blocked(b, succ) || contradictsPath(cur.st, succ) {
				continue
			}
			nextMask := cur.st.mask
			for _, idx := range blockScopes[succ] {
				if slices.Contains(scopes[idx].carrying, b) {
					nextMask |= 1 << idx
				} else {
					nextMask &^= 1 << idx
				}
			}
			next := state{block: succ, mask: nextMask}
			if visited[next] {
				continue
			}
			if len(visited) >= maxVisitStates {
				// State budget exceeded: stay conservative and suppress.
				return nil, "unknown: path-state budget exceeded", token.NoPos
			}
			visited[next] = true
			parent[next] = cur.st
			queue = append(queue, node{st: next, startAt: 0})
		}
	}
	if hitUnknownPos.IsValid() {
		return nil, "unknown: ownership handed to unknown use", hitUnknownPos
	}
	return nil, "", token.NoPos
}

// initialPhiMasks propagates phi-carrying-edge masks from a.call through
// edge (startPred -> startBlock) so phi scopes established before the
// success check are preserved. Returns (masks, budgetExceeded).
func initialPhiMasks(call *ssa.Call, startPred, startBlock *ssa.BasicBlock, scopes []*phiScope, blockScopes map[*ssa.BasicBlock][]uint8, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) ([]uint8, bool) {
	callIdx := slices.Index(call.Block().Instrs, ssa.Instruction(call))
	if callIdx < 0 {
		return nil, false
	}
	type state struct {
		block *ssa.BasicBlock
		mask  uint8
	}
	type node struct {
		st      state
		startAt int
	}
	initSt := state{block: call.Block(), mask: 0}
	visited := map[state]bool{initSt: true}
	queue := []node{{st: initSt, startAt: callIdx + 1}}
	var masks []uint8

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		b := cur.st.block
		if unreachableBlock(b) {
			continue
		}
		stopped := false
		for i := cur.startAt; i < len(b.Instrs); i++ {
			if stop != nil && stop(b.Instrs[i]) {
				stopped = true
				break
			}
		}
		if stopped {
			continue
		}
		for _, succ := range b.Succs {
			if unreachableBlock(succ) || blocked(b, succ) {
				continue
			}
			nextMask := cur.st.mask
			for _, idx := range blockScopes[succ] {
				if slices.Contains(scopes[idx].carrying, b) {
					nextMask |= 1 << idx
				} else {
					nextMask &^= 1 << idx
				}
			}
			if b == startPred && succ == startBlock {
				if !slices.Contains(masks, nextMask) {
					masks = append(masks, nextMask)
				}
				continue
			}
			next := state{block: succ, mask: nextMask}
			if visited[next] {
				continue
			}
			if len(visited) >= maxVisitStates {
				return nil, true
			}
			visited[next] = true
			queue = append(queue, node{st: next, startAt: 0})
		}
	}
	return masks, false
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
