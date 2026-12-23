package leaks

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// edge is a step from one block of a function to the next.
type edge = [2]*ssa.BasicBlock

// phiScope restricts an ownedAction derived through a *ssa.Phi to paths that gave
// the value to the phi.
type phiScope struct {
	phi *ssa.Phi
	// carrying holds the edges of the phi that give it the value.
	carrying []carriedEdge
	// nilEdges holds the edges that the function takes only if phi is nil.
	// It is empty if phi does not hold the resource itself.
	nilEdges []edge
}

// carriedEdge is an edge of a phi that gives it the value. from is the predecessor. If
// the value comes from another phi, that is by, and the edge gives the value only if by
// holds it.
type carriedEdge struct {
	from *ssa.BasicBlock
	by   *phiScope
}

// add records that edges of the phi give it v, which is the value itself, or the phi of
// by. It reports whether the scope did not have such an edge.
func (s *phiScope) add(v ssa.Value, by *phiScope) (added bool) {
	for i, e := range s.phi.Edges {
		if edge := (carriedEdge{s.phi.Block().Preds[i], by}); e == v && !slices.Contains(s.carrying, edge) {
			s.carrying = append(s.carrying, edge)
			added = true
		}
	}
	return added
}

// phiScopes holds the scopes of a search. The state of a path has one bit for each.
type phiScopes struct {
	list    []*phiScope
	index   map[*phiScope]uint8
	byBlock map[*ssa.BasicBlock][]uint8
}

// add returns the bit number of s. It returns false if there are too many scopes.
func (p *phiScopes) add(s *phiScope) (uint8, bool) {
	if i, ok := p.index[s]; ok {
		return i, true
	}
	if len(p.list) >= maxPhiScopes {
		return 0, false
	}
	i := uint8(len(p.list))
	p.list = append(p.list, s)
	p.index[s] = i
	p.byBlock[s.phi.Block()] = append(p.byBlock[s.phi.Block()], i)
	for _, e := range s.carrying {
		if e.by != nil {
			if _, ok := p.add(e.by); !ok {
				return 0, false
			}
		}
	}
	return i, true
}

// after returns the bits after a step from one block to the next.
func (p *phiScopes) after(mask uint8, from, to *ssa.BasicBlock) uint8 {
	next := mask
	for _, i := range p.byBlock[to] {
		next &^= 1 << i
		if slices.ContainsFunc(p.list[i].carrying, func(e carriedEdge) bool {
			return e.from == from && (e.by == nil || mask&(1<<p.index[e.by]) != 0)
		}) {
			next |= 1 << i
		}
	}
	return next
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
	// endless holds the edges that the function never takes.
	endless []edge
	// status is the status that the HTTP response of the call has after a success, or 0.
	status int64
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

// requiresError reports whether a test fails at the call if a gave no error, as in
//
//	require.Error(t, err)
//
// The functions of package assert do not stop the test. But a leak in a test that failed is
// of no interest.
func (a *acquisition) requiresError(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if a.err == nil || callee == nil || callee.Object() == nil || callee.Object().Pkg() == nil {
		return false
	}
	switch callee.Object().Pkg().Path() {
	case "github.com/stretchr/testify/require", "github.com/stretchr/testify/assert":
	default:
		return false
	}
	switch strings.TrimSuffix(callee.Name(), "f") {
	case "Error", "ErrorIs", "ErrorAs", "ErrorContains", "EqualError":
		// The first argument is the test, or the receiver.
		return len(call.Call.Args) > 1 && call.Call.Args[1] == a.err
	}
	return false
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
	// A loop that gives the value to goroutines gives it away.
	for _, act := range a.unknowns {
		if !startsGoroutine(act.instr) {
			continue
		}
		for _, h := range loopsThatStart(act.instr, a.call) {
			a.addUnknown(h.Instrs[len(h.Instrs)-1], act.scope)
		}
	}
	blocked := a.nothingAfter()

	// Unconditional stops between a.call and the feasible success check.
	uncondStop := func(instr ssa.Instruction) bool {
		if call, ok := instr.(*ssa.Call); ok && (isNoReturnCall(call) || a.requiresError(call)) {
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
	}
	var starts []startPoint
	if a.err == nil || a.unused {
		idx := slices.Index(a.call.Block().Instrs, ssa.Instruction(a.call))
		if idx >= 0 {
			starts = []startPoint{{block: a.call.Block(), startAt: idx + 1}}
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
				starts = append(starts, startPoint{block: e[1], startAt: 0, from: e[0]})
			}
		}
	}
	if len(starts) == 0 {
		return leakOutcome{suppress: "unknown: no proven feasible success path after error check"}
	}
	var lastSuppress string
	var lastPos token.Pos
	for _, sp := range starts {
		w, sup, supPos := a.searchLeak(sp.block, sp.startAt, sp.from, uncondStop, blocked)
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

// nothingAfter returns a function that reports whether there is nothing to
// release after a step from one block to the next: the call failed, or it gave a
// nil value.
func (a acquisition) nothingAfter() func(from, to *ssa.BasicBlock) bool {
	nothing := slices.Concat(a.nothing, nilCheckEdges(a.value, true))
	if a.err != nil {
		nothing = append(nothing, failedEdges(a.err)...)
	}
	return func(from, to *ssa.BasicBlock) bool { return slices.Contains(nothing, edge{from, to}) }
}

// failedEdges returns the edges after which err is not nil. An error that errors.Is or
// errors.As finds in err also tells it:
//
//	var target *net.OpError
//	if errors.As(err, &target) && target.Timeout() { ... }
//	if target != nil { ... }
func failedEdges(err ssa.Value) []edge {
	edges := nilCheckEdges(err, false)
	for _, v := range loadsOf(err) {
		for _, ref := range *v.Referrers() {
			call, ok := ref.(*ssa.Call)
			if !ok || call.Call.StaticCallee() == nil || call.Call.Args[0] != v {
				continue
			}
			switch callee := call.Call.StaticCallee(); callee.RelString(nil) {
			case "errors.Is":
				if !isNilConst(call.Call.Args[1]) {
					edges = append(edges, boolEdges(call, true)...)
				}
			case "errors.As":
				edges = append(edges, boolEdges(call, true)...)
				if target, ok := call.Call.Args[1].(*ssa.MakeInterface); ok {
					edges = append(edges, foundEdges(target)...)
				}
			}
		}
	}
	return edges
}

// foundEdges returns the edges after which the variable behind target is not nil. Only
// one call can set the variable. In a loop, the variable must be a new one for each
// iteration.
func foundEdges(target *ssa.MakeInterface) []edge {
	variable, ok := target.X.(*ssa.Alloc)
	if !ok || engine.Reaches(target, target, func(instr ssa.Instruction) bool { return instr == variable }, nil) {
		return nil
	}
	var edges []edge
	for _, ref := range *variable.Referrers() {
		load, isLoad := ref.(*ssa.UnOp)
		switch {
		case ref == target:
		case isLoad:
			edges = append(edges, nilCheckEdges(load, false)...)
		default:
			return nil
		}
	}
	return edges
}

// boolEdges returns the edges after which the bool v has the given value.
func boolEdges(v ssa.Value, value bool) []edge {
	var edges []edge
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.UnOp:
			if x.Op == token.NOT {
				edges = append(edges, boolEdges(x, !value)...)
			}
		case *ssa.If:
			side := 1
			if value {
				side = 0
			}
			edges = append(edges, edge{x.Block(), x.Block().Succs[side]})
		}
	}
	return edges
}

// succeeded answers f where the call succeeded: the error is nil, and the value
// is not.
func (a acquisition) succeeded(f fact) (holds, known bool) {
	if a.err != nil && (f.x == a.err && sentinelError(f.y) != nil || f.y == a.err && sentinelError(f.x) != nil) {
		return false, true
	}
	if a.call == nil || !f.isNilCheck() {
		return f.answer(phiFacts{}, nil)
	}
	switch {
	case a.err != nil && f.x == a.err:
		return true, true
	case f.x == a.value:
		return false, true
	}
	return f.answer(phiFacts{}, nil)
}

// knownStatus returns the result of a test of the response that the call gives with its
// value. The dialers of the WebSocket packages fail for each other status.
func (a acquisition) knownStatus(test statusTest) (holds, known bool) {
	resp, ok := test.resp.(*ssa.Extract)
	if !ok || a.status == 0 || a.call == nil || resp.Tuple != a.call || test.op != token.EQL || test.divisor != "" {
		return false, false
	}
	return test.number == ssa.NewConst(constant.MakeInt64(a.status), types.Typ[types.Int]).Name(), true
}

// leakingReturnFromEntry reports whether fn can reach a return from its entry
// block without releasing, transferring, or escaping a.value. Used to verify
// that a helper function unconditionally releases its parameter.
func (a acquisition) leakingReturnFromEntry(fn *ssa.Function) bool {
	if len(fn.Blocks) == 0 {
		return true
	}
	blocked := a.nothingAfter()
	w, _, _ := a.searchLeak(fn.Blocks[0], 0, nil, nil, blocked)
	return w != nil
}

const (
	maxPhiScopes   = 8
	maxVisitStates = 4096
)

// searchLeak performs a bounded forward CFG search from (startBlock, startAt)
// tracking per-path ownership state (owned vs released/transferred/unknown)
// and phi-carrying edge masks.
func (a acquisition) searchLeak(startBlock *ssa.BasicBlock, startAt int, startPred *ssa.BasicBlock, uncondStop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (*leakWitness, string, token.Pos) {
	// Index distinct phi scopes (bounded to maxPhiScopes; if more, bail out
	// conservatively to avoid false positives).
	scopes := phiScopes{index: make(map[*phiScope]uint8), byBlock: make(map[*ssa.BasicBlock][]uint8)}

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
			idx, ok := scopes.add(act.scope)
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
		if call, ok := instr.(*ssa.Call); ok && (isNoReturnCall(call) || a.requiresError(call)) {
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

	type state struct {
		block *ssa.BasicBlock
		mask  uint8
		phis  phiFacts
		// again is true if the path executes the call again. Then, a failure of
		// the call does not tell about the value that the path holds.
		again bool
		// status is the last step that tested the status of an HTTP response. Paths
		// with different results can meet after a loop that sends a request again.
		status edge
		// decided is the only block that can come next, or nil if the step to block
		// does not tell.
		decided *ssa.BasicBlock
	}
	type node struct {
		st      state
		startAt int
	}

	// Compute initial phi masks at startBlock when starting after a success
	// check (e.g. a phi occurred between a.call and the err == nil branch).
	initMasks := []uint8{0}
	if startPred != nil && a.call != nil && len(scopes.list) > 0 {
		var budgetExceeded bool
		initMasks, budgetExceeded = initialPhiMasks(a.call, startPred, startBlock, &scopes, uncondStop, blocked)
		if budgetExceeded {
			return nil, "unknown: path-state budget exceeded", token.NoPos
		}
		if len(initMasks) == 0 {
			return nil, "", token.NoPos
		}
	}

	tested := testedPhis(startBlock.Parent())
	var initPhis phiFacts
	var decided *ssa.BasicBlock
	if startPred != nil {
		initPhis = enter(phiFacts{}, tested, edge{startPred, startBlock}, a.succeeded)
		decided = decidedStep(startPred, startBlock)
	}

	visited := make(map[state]bool, len(initMasks))
	parent := make(map[state]state)
	queue := make([]node, 0, len(initMasks))
	for _, m := range initMasks {
		st := state{block: startBlock, mask: m, phis: initPhis, decided: decided}
		if !visited[st] {
			visited[st] = true
			queue = append(queue, node{st: st, startAt: startAt})
		}
	}

	before := sync.OnceValue(func() []fact { return factsBefore(a.call) })

	var answer func(cur state, f fact) (holds, known bool)

	// answerLoad is the part of answer for a fact about a load of a variable that
	// can get a new value. It walks back along the path to the last store, or to
	// a branch that examined the variable after its last change.
	answerLoad := func(cur state, f fact, load *ssa.UnOp, variable *ssa.Alloc) (holds, known bool) {
		child := cur
		for child.block != load.Block() {
			prev, hasPrev := parent[child]
			if !hasPrev {
				return false, false
			}
			child = prev
		}
		changes := changesOf(variable)
		for end := slices.Index(child.block.Instrs, ssa.Instruction(load)); ; end = len(child.block.Instrs) {
			if change := lastChange(child.block.Instrs[:end], changes); change != nil {
				store, ok := change.(*ssa.Store)
				if !ok {
					return false, false
				}
				return answer(child, fact{op: f.op, x: store.Val, y: f.y})
			}
			prev, hasPrev := parent[child]
			from := prev.block
			if !hasPrev {
				from = startPred
			}
			if from == nil {
				return false, false
			}
			if earlier, ok := factAfter(from, child.block); ok && earlier.examinesLast(variable, from, changes) {
				if earlier.sameQuestion(fact{op: f.op, x: earlier.x, y: f.y}) {
					return earlier.holds, true
				}
			}
			if !hasPrev {
				return false, false
			}
			child = prev
		}
	}

	// answerStatus is the part of answer for a test of the status of an HTTP
	// response. A loop that sends a request again gives the last
	// response, and its status, to the code after it.
	answerStatus := func(cur state, test statusTest) (holds, known bool) {
		for child := cur; ; {
			prev, hasPrev := parent[child]
			from := prev.block
			if !hasPrev {
				from = startPred
			}
			if from == nil {
				return false, false
			}
			if def, ok := test.resp.(ssa.Instruction); ok && def.Block() == child.block {
				phi, ok := test.resp.(*ssa.Phi)
				if !ok {
					return false, false
				}
				test.resp = phi.Edges[slices.Index(phi.Block().Preds, from)]
			}
			if earlier, ok := factAfter(from, child.block); ok {
				if t, ok := earlier.statusTest(); ok && t == test {
					return earlier.holds, true
				}
			}
			if !hasPrev {
				return false, false
			}
			child = prev
		}
	}

	// answer returns whether the fact f, without regard to f.holds, is true at
	// the end of the path to cur. It returns false for known if the path does not
	// tell.
	answer = func(cur state, f fact) (holds, known bool) {
		if holds, known = f.answer(cur.phis, tested); known {
			return holds, true
		}
		if load, variable, ok := changingVariable(f.x); ok && (f.y == nil || f.isZeroCheck()) {
			return answerLoad(cur, f, load, variable)
		}
		if test, ok := f.statusTest(); ok {
			if holds, known := a.knownStatus(test); known {
				return holds, true
			}
			return answerStatus(cur, test)
		}
		// Walk back along the path to the block that gives a new value to an
		// operand of the fact. An iteration of a loop does not tell about the
		// iteration before it.
		for child := cur; ; {
			prev, hasPrev := parent[child]
			if !hasPrev && startAt == 0 && f.newIn(child.block) {
				return false, false
			}
			if !hasPrev {
				return a.succeeded(f)
			}
			if f.newIn(child.block) {
				return false, false
			}
			for earlier, ok := factAfter(prev.block, child.block); ok; earlier, ok = earlier.implied() {
				if earlier.sameQuestion(f) {
					return earlier.holds, true
				}
			}
			child = prev
		}
	}

	// impossible reports whether the function cannot take the step from cur to
	// succ, because of the steps before it.
	impossible := func(cur state, succ *ssa.BasicBlock) bool {
		if cur.decided != nil && cur.decided != succ {
			return true
		}
		// The phi holds the resource, which is not nil.
		for i, scope := range scopes.list {
			if cur.mask&(1<<i) != 0 && slices.Contains(scope.nilEdges, edge{cur.block, succ}) {
				return true
			}
		}
		after, ok := factAfter(cur.block, succ)
		if !ok {
			return false
		}
		if holds, known := answer(cur, after); known && holds != after.holds {
			return true
		}
		// Only a fact that contradicts a branch can show that the function did
		// not get to the call.
		if a.call == nil || !slices.ContainsFunc(before(), after.contradicts) || !after.fixed() {
			return false
		}
		known := []fact{after}
		for child := cur; ; {
			prev, hasPrev := parent[child]
			if !hasPrev {
				break
			}
			if earlier, ok := factAfter(prev.block, child.block); ok &&
				slices.ContainsFunc(before(), earlier.contradicts) && earlier.fixed() {
				known = append(known, earlier)
			}
			child = prev
		}
		return !possibleBefore(a.call, known)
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
			if unreachableBlock(succ) || !cur.st.again && blocked(b, succ) || slices.Contains(a.endless, edge{b, succ}) ||
				impossible(cur.st, succ) {
				continue
			}
			nextMask := scopes.after(cur.st.mask, b, succ)
			again := cur.st.again || a.call != nil && succ == a.call.Block()
			status := cur.st.status
			if tested, ok := factAfter(b, succ); ok {
				if _, ok := tested.statusTest(); ok {
					status = edge{b, succ}
				}
			}
			next := state{block: succ, mask: nextMask, again: again, status: status, decided: decidedStep(b, succ), phis: enter(cur.st.phis, tested, edge{b, succ}, func(f fact) (bool, bool) {
				return answer(cur.st, f)
			})}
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
func initialPhiMasks(call *ssa.Call, startPred, startBlock *ssa.BasicBlock, scopes *phiScopes, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) ([]uint8, bool) {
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
			nextMask := scopes.after(cur.st.mask, b, succ)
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

// endlessEdges returns the edges that end a loop over a channel that no code closes. The
// program does not take these edges.
func (c *checker) endlessEdges(fn *ssa.Function) []edge {
	var edges []edge
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			receive, ok := instr.(*ssa.UnOp)
			if ok && receive.Op == token.ARROW && receive.CommaOk && c.staysOpen(receive.X) {
				edges = append(edges, closedEdges(receive)...)
			}
		}
	}
	return edges
}

// staysOpen reports whether no code closes the channel ch: it is the channel of a timer or
// of a ticker, or it is in a field that only this package can use, and the package closes
// no such channel. It returns false for a value that is not a channel.
func (c *checker) staysOpen(ch ssa.Value) bool {
	switch ch := ch.(type) {
	case *ssa.Call:
		callee := ch.Call.StaticCallee()
		return callee != nil && (callee.RelString(nil) == "time.Tick" || callee.RelString(nil) == "time.After")
	case *ssa.UnOp:
		field, ok := ch.X.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		switch types.TypeString(field.X.Type(), nil) {
		case "*time.Ticker", "*time.Timer":
			return true
		}
		variable, ok := engine.FieldVar(field)
		return ok && !variable.Exported() && variable.Pkg() == c.pass.Pkg && !c.closes(ch.Type())
	}
	return false
}

// closes reports whether the package closes a channel with the elements of t, or gives
// such a channel to other code that can close it.
func (c *checker) closes(t types.Type) bool {
	if c.closed == nil {
		c.closed = []types.Type{}
		for _, fn := range c.prog.Funcs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					for _, v := range c.givenAway(instr) {
						if ch, ok := v.Type().Underlying().(*types.Chan); ok && ch.Dir() != types.RecvOnly {
							c.closed = append(c.closed, ch.Elem())
						}
					}
				}
			}
		}
	}
	ch, ok := t.Underlying().(*types.Chan)
	return !ok || slices.ContainsFunc(c.closed, func(elem types.Type) bool { return types.Identical(elem, ch.Elem()) })
}

// givenAway returns the values that instr closes, returns, puts in an interface, or gives
// to a function of a different package.
func (c *checker) givenAway(instr ssa.Instruction) []ssa.Value {
	switch x := instr.(type) {
	case *ssa.Return:
		return x.Results
	case *ssa.MakeInterface:
		return []ssa.Value{x.X}
	case ssa.CallInstruction:
		if builtin, ok := x.Common().Value.(*ssa.Builtin); ok && builtin.Name() != "close" {
			return nil
		}
		if callee := x.Common().StaticCallee(); callee != nil && callee.Pkg == c.prog.SSA.Pkg {
			return nil
		}
		return x.Common().Args
	}
	return nil
}

// startsGoroutine reports whether instr is a go statement or makes the closure
// of one.
func startsGoroutine(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Go:
		return true
	case *ssa.MakeClosure:
		return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
			start, ok := ref.(*ssa.Go)
			return ok && start.Call.Value == x
		})
	}
	return false
}
