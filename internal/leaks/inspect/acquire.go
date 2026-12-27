package inspect

import (
	"cmp"
	"go/constant"
	"go/token"
	"go/types"
	"iter"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// Edge is a step from one block of a function to the next.
type Edge = [2]*ssa.BasicBlock

// phiScope restricts an ownedAction derived through a *ssa.Phi to paths that gave
// the value to the phi.
type phiScope struct {
	phi *ssa.Phi
	// carrying holds the edges of the phi that give it the value.
	carrying []carriedEdge
	// nilEdges holds the edges that the function takes only if phi is nil.
	// It is empty if phi does not hold the resource itself.
	nilEdges []Edge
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
	Instr ssa.Instruction
	scope *phiScope // nil for direct uses
}

// Acquisition is a call that gives its caller something to release, such as
// an open file.
type Acquisition struct {
	Call  *ssa.Call
	Value ssa.Value    // the thing to release
	Err   *ssa.Extract // the error of the call, or nil if the code ignores it
	// unused is true if the code does not use the value.
	Unused    bool
	Releases  []ownedAction
	Transfers []ownedAction
	Unknowns  []ownedAction
	// nothing holds the edges after which there is nothing to release.
	Nothing []Edge
	// endless holds the edges that the function never takes.
	Endless []Edge
	// status is the status that the HTTP response of the call has after a success, or 0.
	Status int64
	// Outcomes tells which branches a run surely takes. If it is nil, no path has an open branch.
	Outcomes *outcome.Results
	// Ended is true if the value needs no release: its context ends when the function returns.
	Ended bool
	// Assumes has the conditions that the code does not show, but that are necessary so that nothing else releases the value.
	Assumes []string
	// given is the parameter with the context whose end is the only such condition, or nil.
	given *ssa.Parameter
}

// Accumulates reports whether the function can make the call again before it releases or gives away the value of the
// last call. An action on a phi does not count, because the phi possibly holds a different value.
func (a *Acquisition) Accumulates() bool {
	ends := func(instr ssa.Instruction) bool {
		return slices.ContainsFunc(slices.Concat(a.Releases, a.Transfers, a.Unknowns), func(action ownedAction) bool {
			return action.Instr == instr && action.scope == nil
		})
	}
	nothing := a.NothingAfter()
	return engine.Reaches(a.Call, a.Call, ends, func(from, to *ssa.BasicBlock) bool {
		return nothing(from, to) || slices.Contains(a.Endless, Edge{from, to})
	})
}

func (a *Acquisition) AddRelease(instr ssa.Instruction, scope *phiScope) {
	a.Releases = append(a.Releases, ownedAction{Instr: instr, scope: scope})
}

func (a *Acquisition) addTransfer(instr ssa.Instruction, scope *phiScope) {
	a.Transfers = append(a.Transfers, ownedAction{Instr: instr, scope: scope})
}

func (a *Acquisition) AddUnknown(instr ssa.Instruction, scope *phiScope) {
	a.Unknowns = append(a.Unknowns, ownedAction{Instr: instr, scope: scope})
}

// requiresError reports whether a test fails at the call if a gave no error, as in
//
//	require.Error(t, err)
//
// The functions of package assert do not stop the test. But a leak in a test that failed is
// of no interest.
func (a *Acquisition) requiresError(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if a.Err == nil || callee == nil || callee.Object() == nil || callee.Object().Pkg() == nil {
		return false
	}
	switch callee.Object().Pkg().Path() {
	case "github.com/stretchr/testify/require", "github.com/stretchr/testify/assert":
	case "gopkg.in/check.v1", "github.com/go-check/check":
		return a.checksError(&call.Call)
	default:
		return false
	}
	switch strings.TrimSuffix(callee.Name(), "f") {
	case "Error", "ErrorIs", "ErrorAs", "ErrorContains", "EqualError":
		// The first argument is the test, or the receiver.
		return len(call.Call.Args) > 1 && a.isError(call.Call.Args[1])
	}
	return false
}

// isError reports whether v is the error of a. A closure can keep the variable of the error in memory.
func (a *Acquisition) isError(v ssa.Value) bool {
	return v == a.Err || slices.Contains(LoadsOf(a.Err), v)
}

// checksError is requiresError for the package check, as in
//
//	c.Assert(err, Equals, cache.ErrMiss)
func (a *Acquisition) checksError(call *ssa.CallCommon) bool {
	args := ArgsOf(call)
	if name := call.StaticCallee().Name(); name != "Assert" && name != "Check" || len(args) < 3 || !a.isError(args[1]) {
		return false
	}
	load, ok := args[2].(*ssa.UnOp)
	if !ok {
		return false
	}
	checker, ok := load.X.(*ssa.Global)
	if !ok || checker.Pkg != call.StaticCallee().Pkg {
		return false
	}
	switch checker.Name() {
	case "NotNil", "ErrorMatches":
		return true
	case "Equals", "DeepEquals":
		return len(args) > 3 && ErrorGlobal(args[3]) != nil
	}
	return false
}

func (a *Acquisition) HasTransfers() bool {
	return len(a.Transfers) > 0
}

func (a *Acquisition) HasUnknowns() bool {
	return len(a.Unknowns) > 0
}

// leakWitness records a leaking return and the CFG witness path from the
// feasible success start block to that return.
type leakWitness struct {
	ret  *ssa.Return
	Pos  token.Pos
	path []*ssa.BasicBlock
	// Open is a step of the path that possibly no run takes. It is nil if a run surely takes the path.
	Open *outcome.Open
}

// Doubts returns the conditions that possibly prevent the path of w, as the assumptions of a finding.
func (c *Checker) Doubts(w *leakWitness) []string {
	if w.Open == nil {
		return nil
	}
	return []string{outcome.Doubt(c.Pass.Fset, w.Open)}
}

// leakOutcome describes either a proven leaking return or the reason the
// candidate was suppressed (distinguishing disproven vs unknown facts).
type leakOutcome struct {
	Witness  *leakWitness
	Suppress string    // non-empty when witness == nil
	Pos      token.Pos // optional source position of the suppressing instruction
}

// LeakingReturn returns a return of fn that the code can reach after the call
// succeeds, without a release, transfer, or unknown escaping use. It returns nil
// if there is none, or if the code does not show that the call can succeed.
func (a Acquisition) LeakingReturn(fn *ssa.Function) (*ssa.Return, *leakWitness) {
	out := a.AnalyzeLeak(fn)
	if out.Witness == nil {
		return nil, nil
	}
	return out.Witness.ret, out.Witness
}

func (a Acquisition) AnalyzeLeak(fn *ssa.Function) leakOutcome {
	if a.Ended {
		return leakOutcome{Suppress: "disproven: the context ends when the function returns"}
	}
	// A deferred function that captures the variable also releases a value that
	// the variable gets later:
	//
	//	var f *os.File
	//	defer func() { if f != nil { f.Close() } }()
	//	f, err = os.Open(name)
	for _, r := range a.Releases {
		if r.scope == nil {
			if _, ok := r.Instr.(*ssa.Defer); ok && engine.MayPrecede(r.Instr, a.Call, nil) {
				return leakOutcome{Suppress: "disproven: deferred release registered", Pos: r.Instr.Pos()}
			}
		}
	}
	// A loop that gives the value to goroutines gives it away.
	for _, act := range a.Unknowns {
		if !startsGoroutine(act.Instr) {
			continue
		}
		for _, h := range loopsThatStart(act.Instr, a.Call) {
			a.AddUnknown(h.Instrs[len(h.Instrs)-1], act.scope)
		}
	}
	blocked := a.NothingAfter()

	// Unconditional stops between a.call and the feasible success check.
	uncondStop := func(instr ssa.Instruction) bool {
		if call, ok := instr.(*ssa.Call); ok && a.requiresError(call) {
			return true
		}
		for _, act := range a.Releases {
			if act.scope == nil && act.Instr == instr {
				return true
			}
		}
		for _, act := range a.Transfers {
			if act.scope == nil && act.Instr == instr {
				return true
			}
		}
		for _, act := range a.Unknowns {
			if act.scope == nil && act.Instr == instr {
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
	if a.Err == nil || a.Unused {
		idx := slices.Index(a.Call.Block().Instrs, ssa.Instruction(a.Call))
		if idx >= 0 {
			starts = []startPoint{{block: a.Call.Block(), startAt: idx + 1}}
		}
	} else {
		var seen []Edge
		for _, e := range append(NilCheckEdges(a.Err, true), NilCheckEdges(a.Value, false)...) {
			if len(e[1].Instrs) == 0 || UnreachableBlock(e[1]) || slices.Contains(seen, e) {
				continue
			}
			first := e[1].Instrs[0]
			if engine.Reaches(a.Call, first, uncondStop, blocked) {
				seen = append(seen, e)
				starts = append(starts, startPoint{block: e[1], startAt: 0, from: e[0]})
			}
		}
	}
	if len(starts) == 0 {
		return leakOutcome{Suppress: "unknown: no proven feasible success path after error check"}
	}
	var lastSuppress string
	var lastPos token.Pos
	var open *leakWitness
	for _, sp := range starts {
		w, sup, supPos := a.SearchLeak(sp.block, sp.startAt, sp.from, uncondStop, blocked)
		if w != nil && w.Open == nil {
			return leakOutcome{Witness: w}
		}
		open = cmp.Or(open, w)
		if sup != "" && lastSuppress == "" {
			lastSuppress, lastPos = sup, supPos
		}
	}
	if open != nil {
		return leakOutcome{Witness: open}
	}
	if lastSuppress != "" {
		return leakOutcome{Suppress: lastSuppress, Pos: lastPos}
	}
	return leakOutcome{Suppress: "disproven: every feasible path releases or transfers ownership"}
}

// NothingAfter returns a function that reports whether there is nothing to
// release after a step from one block to the next: the call failed, or it gave a
// nil value.
func (a Acquisition) NothingAfter() func(from, to *ssa.BasicBlock) bool {
	nothing := slices.Concat(a.Nothing, NilCheckEdges(a.Value, true))
	if a.Err != nil {
		nothing = append(nothing, FailedEdges(a.Err)...)
	}
	return func(from, to *ssa.BasicBlock) bool { return slices.Contains(nothing, Edge{from, to}) }
}

// FailedEdges returns the edges after which err is not nil. An error that errors.Is or
// errors.As finds in err also tells it:
//
//	var target *net.OpError
//	if errors.As(err, &target) && target.Timeout() { ... }
//	if target != nil { ... }
func FailedEdges(err ssa.Value) []Edge {
	edges := NilCheckEdges(err, false)
	for _, v := range LoadsOf(err) {
		for _, ref := range *v.Referrers() {
			call, ok := ref.(*ssa.Call)
			if !ok || call.Call.StaticCallee() == nil || call.Call.Args[0] != v {
				continue
			}
			switch callee := call.Call.StaticCallee(); callee.RelString(nil) {
			case "errors.Is":
				if !engine.IsNilConst(call.Call.Args[1]) {
					edges = append(edges, BoolEdges(call, true)...)
				}
			case "os.IsNotExist", "os.IsExist", "os.IsPermission", "os.IsTimeout":
				edges = append(edges, BoolEdges(call, true)...)
			case "errors.As":
				edges = append(edges, BoolEdges(call, true)...)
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
func foundEdges(target *ssa.MakeInterface) []Edge {
	variable, ok := target.X.(*ssa.Alloc)
	if !ok || engine.Reaches(target, target, func(instr ssa.Instruction) bool { return instr == variable }, nil) {
		return nil
	}
	var edges []Edge
	for _, ref := range *variable.Referrers() {
		load, isLoad := ref.(*ssa.UnOp)
		switch {
		case ref == target:
		case isLoad:
			edges = append(edges, NilCheckEdges(load, false)...)
		default:
			return nil
		}
	}
	return edges
}

// BoolEdges returns the edges after which the bool v has the given value.
func BoolEdges(v ssa.Value, value bool) []Edge {
	var edges []Edge
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.UnOp:
			if x.Op == token.NOT {
				edges = append(edges, BoolEdges(x, !value)...)
			}
		case *ssa.BinOp:
			other, ok := x.Y.(*ssa.Const)
			if !ok {
				other, ok = x.X.(*ssa.Const)
			}
			if ok && other.Value != nil && (x.Op == token.EQL || x.Op == token.NEQ) {
				edges = append(edges, BoolEdges(x, value == (constant.BoolVal(other.Value) == (x.Op == token.EQL)))...)
			}
		case *ssa.If:
			side := 1
			if value {
				side = 0
			}
			edges = append(edges, Edge{x.Block(), x.Block().Succs[side]})
		}
	}
	return edges
}

// succeeded answers f where the call succeeded: the error is nil, and the value
// is not.
func (a Acquisition) succeeded(f Fact) (holds, known bool) {
	if a.Err != nil && (f.X == a.Err && sentinelError(f.Y) != nil || f.Y == a.Err && sentinelError(f.X) != nil) {
		return false, true
	}
	if a.Call == nil || !f.IsNilCheck() {
		return f.Answer(PhiFacts{}, nil)
	}
	switch {
	case a.Err != nil && f.X == a.Err:
		return true, true
	case f.X == a.Value:
		return false, true
	}
	return f.Answer(PhiFacts{}, nil)
}

// knownStatus returns the result of a test of the response that the call gives with its
// value. The dialers of the WebSocket packages fail for each other status.
func (a Acquisition) knownStatus(test statusTest) (holds, known bool) {
	resp, ok := test.resp.(*ssa.Extract)
	if !ok || a.Status == 0 || a.Call == nil || resp.Tuple != a.Call || test.op != token.EQL || test.divisor != "" {
		return false, false
	}
	return test.number == ssa.NewConst(constant.MakeInt64(a.Status), types.Typ[types.Int]).Name(), true
}

// excludedByHelper reports whether the function cannot take the step after the earlier steps of the path, because of the
// result of a helper function before the call or on the path.
func (a Acquisition) excludedByHelper(from, to *ssa.BasicBlock, earlier iter.Seq2[*ssa.BasicBlock, *ssa.BasicBlock]) bool {
	if a.Outcomes == nil || a.Call == nil {
		return false
	}
	var conditions []outcome.Condition
	add := func(from, to *ssa.BasicBlock) {
		if branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If); ok && from.Succs[0] != from.Succs[1] {
			conditions = append(conditions, outcome.Condition{Value: branch.Cond, Holds: from.Succs[0] == to})
		}
	}
	add(from, to)
	if len(conditions) == 0 {
		return false
	}
	for from, to := range earlier {
		add(from, to)
	}
	engine.Conditions(a.Call, func(branch *ssa.If, holds bool) {
		conditions = append(conditions, outcome.Condition{Value: branch.Cond, Holds: holds})
	})
	return a.Outcomes.Contradict(conditions)
}

// leakingReturnFromEntry reports whether fn can reach a return from its entry
// block without releasing, transferring, or escaping a.value. Used to verify
// that a helper function unconditionally releases its parameter.
func (a Acquisition) leakingReturnFromEntry(fn *ssa.Function) bool {
	if len(fn.Blocks) == 0 {
		return true
	}
	blocked := a.NothingAfter()
	w, _, _ := a.SearchLeak(fn.Blocks[0], 0, nil, nil, blocked)
	return w != nil
}

const (
	maxPhiScopes   = 8
	maxVisitStates = 4096
)

// SearchLeak performs a bounded forward CFG search from (startBlock, startAt)
// tracking per-path ownership state (owned vs released/transferred/unknown)
// and phi-carrying edge masks.
func (a Acquisition) SearchLeak(startBlock *ssa.BasicBlock, startAt int, startPred *ssa.BasicBlock, uncondStop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (*leakWitness, string, token.Pos) {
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
			if act.Instr == nil {
				continue
			}
			if act.scope == nil {
				discharges[act.Instr] = append(discharges[act.Instr], actionMask{uncond: true, unknown: isUnknown})
				continue
			}
			idx, ok := scopes.add(act.scope)
			if !ok {
				return false
			}
			discharges[act.Instr] = append(discharges[act.Instr], actionMask{bit: idx, unknown: isUnknown})
		}
		return true
	}
	if !addActions(a.Releases, false) || !addActions(a.Transfers, false) || !addActions(a.Unknowns, true) {
		return nil, "unknown: path-state budget exceeded", token.NoPos
	}

	// discharged returns (stopped, isUnknown). Proven release/transfer wins over
	// unknown if both attach to the same instruction.
	discharged := func(instr ssa.Instruction, mask uint8) (bool, bool) {
		if call, ok := instr.(*ssa.Call); ok && a.requiresError(call) {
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
		phis  PhiFacts
		// again is true if the path executes the call again. Then, a failure of
		// the call does not tell about the value that the path holds.
		again bool
		// status is the last step that tested the status of an HTTP response. Paths
		// with different results can meet after a loop that sends a request again.
		status Edge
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
	if startPred != nil && a.Call != nil && len(scopes.list) > 0 {
		var budgetExceeded bool
		initMasks, budgetExceeded = initialPhiMasks(a.Call, startPred, startBlock, &scopes, uncondStop, blocked)
		if budgetExceeded {
			return nil, "unknown: path-state budget exceeded", token.NoPos
		}
		if len(initMasks) == 0 {
			return nil, "", token.NoPos
		}
	}

	tested := TestedPhis(startBlock.Parent())
	var initPhis PhiFacts
	var decided *ssa.BasicBlock
	if startPred != nil {
		initPhis = LearnAtStep(PhiFacts{}, tested, Edge{startPred, startBlock}, a.succeeded)
		decided = DecidedStep(startPred, startBlock)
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

	before := sync.OnceValue(func() []Fact { return factsBefore(a.Call) })

	var answer func(cur state, f Fact) (holds, known bool)

	// answerLoad is the part of answer for a fact about a load of a variable that
	// can get a new value. It walks back along the path to the last store, or to
	// a branch that examined the variable after its last change.
	answerLoad := func(cur state, f Fact, load *ssa.UnOp, variable *ssa.Alloc) (holds, known bool) {
		child := cur
		for child.block != load.Block() {
			prev, hasPrev := parent[child]
			if !hasPrev {
				return false, false
			}
			child = prev
		}
		changes := ChangesOf(variable)
		for end := slices.Index(child.block.Instrs, ssa.Instruction(load)); ; end = len(child.block.Instrs) {
			if change := lastChange(child.block.Instrs[:end], changes); change != nil {
				store, ok := change.(*ssa.Store)
				if !ok {
					return false, false
				}
				return answer(child, Fact{op: f.op, X: store.Val, Y: f.Y})
			}
			prev, hasPrev := parent[child]
			from := prev.block
			if !hasPrev {
				from = startPred
			}
			if from == nil {
				return false, false
			}
			if earlier, ok := FactAfter(from, child.block); ok && earlier.examinesLast(variable, from, changes) {
				if earlier.sameQuestion(Fact{op: f.op, X: earlier.X, Y: f.Y}) {
					return earlier.Holds, true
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
			if earlier, ok := FactAfter(from, child.block); ok {
				if t, ok := earlier.statusTest(); ok && t == test {
					return earlier.Holds, true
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
	answer = func(cur state, f Fact) (holds, known bool) {
		if holds, known = f.Answer(cur.phis, tested); known {
			return holds, true
		}
		if load, variable, ok := changingVariable(f.X); ok && (f.Y == nil || f.isZeroCheck()) {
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
			for earlier, ok := FactAfter(prev.block, child.block); ok; earlier, ok = earlier.implied() {
				if earlier.sameQuestion(f) {
					return earlier.Holds, true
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
			if cur.mask&(1<<i) != 0 && slices.Contains(scope.nilEdges, Edge{cur.block, succ}) {
				return true
			}
		}
		after, ok := FactAfter(cur.block, succ)
		if !ok {
			return false
		}
		if holds, known := answer(cur, after); known && holds != after.Holds {
			return true
		}
		if a.excludedByHelper(cur.block, succ, func(yield func(from, to *ssa.BasicBlock) bool) {
			child := cur
			for prev, ok := parent[child]; ok && yield(prev.block, child.block); prev, ok = parent[child] {
				child = prev
			}
		}) {
			return true
		}
		// Only a fact that contradicts a branch can show that the function did
		// not get to the call.
		if a.Call == nil || !slices.ContainsFunc(before(), after.Contradicts) || !after.Fixed() {
			return false
		}
		known := []Fact{after}
		for child := cur; ; {
			prev, hasPrev := parent[child]
			if !hasPrev {
				break
			}
			if earlier, ok := FactAfter(prev.block, child.block); ok &&
				slices.ContainsFunc(before(), earlier.Contradicts) && earlier.Fixed() {
				known = append(known, earlier)
			}
			child = prev
		}
		return !possibleBefore(a.Call, known)
	}

	pathTo := func(st state) []state {
		path := []state{st}
		for prev, ok := parent[st]; ok; prev, ok = parent[prev] {
			path = append(path, prev)
		}
		slices.Reverse(path)
		return path
	}

	// The search continues after the first return with the resource, because the other paths tell if a run surely gets to
	// such a return.
	nodes := make(map[state]*outcome.Node[state])
	stops := func(ssa.Instruction) bool { return false }
	if a.Outcomes != nil {
		stops = a.Outcomes.StopsAfter(startBlock)
	}
	stopsAt := make(map[state]ssa.CallInstruction) // calls that possibly do not return
	var leaks []state                              // in the order of the search
	var hitUnknownPos token.Pos
	complete := true
search:
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		b := cur.st.block
		if UnreachableBlock(b) {
			continue
		}

		if len(leaks) > 0 && a.Outcomes == nil {
			break
		}
		at := &outcome.Node[state]{}
		nodes[cur.st] = at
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
			if stopsAt[cur.st] == nil && stops(instr) {
				stopsAt[cur.st] = instr.(ssa.CallInstruction)
			}
			if _, ok := instr.(*ssa.Return); ok {
				at.End = true
				leaks = append(leaks, cur.st)
			}
		}
		if stopped {
			continue
		}

		first := 0
		if a.Outcomes != nil {
			at.Kind, first = a.Outcomes.Step(b)
			if a.asksAboutError(b) {
				at.Kind = outcome.All
			}
		}
		for i, succ := range b.Succs {
			if UnreachableBlock(succ) || !cur.st.again && blocked(b, succ) || slices.Contains(a.Endless, Edge{b, succ}) ||
				impossible(cur.st, succ) {
				continue
			}
			nextMask := scopes.after(cur.st.mask, b, succ)
			again := cur.st.again || a.Call != nil && succ == a.Call.Block()
			status := cur.st.status
			if tested, ok := FactAfter(b, succ); ok {
				if _, ok := tested.statusTest(); ok {
					status = Edge{b, succ}
				}
			}
			next := state{block: succ, mask: nextMask, again: again, status: status, decided: DecidedStep(b, succ), phis: LearnAtStep(cur.st.phis, tested, Edge{b, succ}, func(f Fact) (bool, bool) {
				return answer(cur.st, f)
			})}
			at.Add(next, i == first)
			if visited[next] {
				continue
			}
			if len(visited) >= maxVisitStates {
				if len(leaks) > 0 {
					complete = false
					break search
				}
				// State budget exceeded: stay conservative and suppress.
				return nil, "unknown: path-state budget exceeded", token.NoPos
			}
			visited[next] = true
			parent[next] = cur.st
			queue = append(queue, node{st: next, startAt: 0})
		}
	}
	if len(leaks) > 0 {
		w := &leakWitness{}
		end := leaks[0]
		if a.Outcomes != nil {
			sure := map[state]bool{}
			if complete {
				for st := range stopsAt {
					nodes[st] = &outcome.Node[state]{}
				}
				sure = outcome.Sure(nodes)
			}
			// A path is sure if the search can start at each of its places. Prefer such a path.
			if i := slices.IndexFunc(leaks, func(st state) bool {
				return !slices.ContainsFunc(pathTo(st), func(s state) bool { return !sure[s] })
			}); i >= 0 {
				end = leaks[i]
			}
			path := pathTo(end)
			// From the last step that is not sure, the rest of the path is sure. Thus this step decides.
			for i, st := range path {
				if call := stopsAt[st]; call != nil {
					w.Open = &outcome.Open{Call: call}
				} else if i+1 < len(path) && nodes[st].Kind != outcome.Any && !sure[st] {
					w.Open = &outcome.Open{Branch: st.block.Instrs[len(st.block.Instrs)-1].(*ssa.If), Holds: path[i+1].block == st.block.Succs[0]}
				}
			}
		}
		for _, st := range pathTo(end) {
			w.path = append(w.path, st.block)
		}
		w.ret = end.block.Instrs[len(end.block.Instrs)-1].(*ssa.Return)
		w.Pos = w.ret.Pos()
		return w, "", token.NoPos
	}
	if hitUnknownPos.IsValid() {
		return nil, "unknown: ownership handed to unknown use", hitUnknownPos
	}
	return nil, "", token.NoPos
}

// asksAboutError reports whether the branch at the end of b depends on the error of a in a way that FailedEdges does not know. The
// answer is possibly known for a nil error, although one of the steps stops a test:
//
//	_, err := listen(addr)
//	if !isAddrInUse(err) {
//		t.Fatal("the address is free")
//	}
func (a *Acquisition) asksAboutError(b *ssa.BasicBlock) bool {
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	return ok && a.Err != nil && !a.knownAnswer(branch.Cond) && a.dependsOnError(branch.Cond, make(map[ssa.Value]bool))
}

// knownAnswer reports whether FailedEdges knows for which results of cond the error of a is not nil.
func (a *Acquisition) knownAnswer(cond ssa.Value) bool {
	switch x := cond.(type) {
	case *ssa.UnOp:
		return x.Op == token.NOT && a.knownAnswer(x.X)
	case *ssa.BinOp:
		_, isConst := x.Y.(*ssa.Const)
		return isConst && (a.isError(x.X) || a.knownAnswer(x.X))
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		return callee != nil && callee.Pkg != nil && (callee.Pkg.Pkg.Path() == "os" || callee.Pkg.Pkg.Path() == "errors")
	}
	return false
}

// dependsOnError reports whether the code calculates v from the error of a. A closure or a variable can hold the error. seen has the
// values that the search already examined.
func (a *Acquisition) dependsOnError(v ssa.Value, seen map[ssa.Value]bool) bool {
	if a.isError(v) {
		return true
	}
	instr, ok := v.(ssa.Instruction)
	if !ok || seen[v] || v == a.Call {
		return false
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Alloc:
		return a.holdsError(v, seen)
	case *ssa.UnOp:
		if variable, ok := x.X.(*ssa.Alloc); ok && x.Op == token.MUL {
			// The variable can have only the value of one store here.
			for _, ref := range *variable.Referrers() {
				if store, ok := ref.(*ssa.Store); ok && store.Addr == variable && slices.Contains(LoadsOf(store.Val), v) {
					return a.dependsOnError(store.Val, seen)
				}
			}
		}
	}
	return slices.ContainsFunc(instr.Operands(nil), func(op *ssa.Value) bool { return *op != nil && a.dependsOnError(*op, seen) })
}

// holdsError reports whether the code stores a value that depends on the error of a at the address addr, or in a part of it.
func (a *Acquisition) holdsError(addr ssa.Value, seen map[ssa.Value]bool) bool {
	return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Store:
			return x.Addr == addr && a.dependsOnError(x.Val, seen)
		case *ssa.FieldAddr:
			return a.holdsError(x, seen)
		case *ssa.IndexAddr:
			return x.X == addr && a.holdsError(x, seen)
		}
		return false
	})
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
		if UnreachableBlock(b) {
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
			if UnreachableBlock(succ) || blocked(b, succ) {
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
