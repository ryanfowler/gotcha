package inspect

import (
	"cmp"
	"go/constant"
	"go/token"
	"slices"
	"strings"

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
	Value ssa.Value    // the thing to release, or nil if the call is a statement that ignores each result
	Err   *ssa.Extract // the error of the call, or nil if the code ignores it
	// Unused is true if the code does not use the value.
	Unused    bool
	Releases  []ownedAction
	Transfers []ownedAction
	Unknowns  []ownedAction
	// nothing holds the edges after which there is nothing to release.
	Nothing []Edge
	// endless holds the edges that the function never takes.
	Endless []Edge
	// Status is the status that the HTTP response of the call has after a success, or 0.
	Status int64
	// NoBody tells that there is nothing to release if the status of the response tells that it has no body.
	NoBody bool
	// Outcomes tells which branches a run surely takes. If it is nil, no path has an open branch.
	Outcomes *outcome.Results
	// Ended is true if the value needs no release: its context ends when the function returns, or before the call.
	Ended bool
	// Assumes has the conditions that the code does not show, but that are necessary so that nothing else releases the value.
	Assumes []string
	// given is the parameter with the context whose end is the only such condition, or nil. For a value that stays open after the end of its
	// context, it is the parameter with the context that the call needs. givenMore is true if there is more than one.
	given     *ssa.Parameter
	givenMore bool
	// command has the steps of the command that closes the value, or is nil. commandAtCall is the state of the command after the call.
	command       *commandSteps
	commandAtCall commandState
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
		return len(args) > 3 && engine.ErrorGlobal(args[3]) != nil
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
	// Status names the unusual status that the server must send, or is ""; see outcome.Found.
	Status string
}

// Doubts returns the conditions that possibly prevent the path of w, as the assumptions of a finding.
func (c *Checker) Doubts(w *leakWitness) []string {
	if w.Open == nil {
		return nil
	}
	return []string{outcome.Doubt(c.Pass.Fset, w.Open)}
}

// releasedByEarlier reports whether d, a deferred release, can run before the call of a and then also release the value of this call. In a loop,
// the release of an earlier round does not do this, if it has only values of its own round:
//
//	for _, name := range names {
//		f, err := os.Open(name)
//		...
//		if name == last {
//			return nil // only the files of the earlier rounds are closed
//		}
//		defer f.Close()
//	}
func (a *Acquisition) releasedByEarlier(d *ssa.Defer) bool {
	if !engine.MayPrecede(d, a.Call, nil) {
		return false
	}
	isCall := func(instr ssa.Instruction) bool { return instr == a.Call }
	if !engine.Dominates(a.Call, d) || engine.Reaches(d, d, isCall, nil) {
		return true // in an inner loop, an earlier round of this loop possibly has the same value
	}
	values := d.Call.Args
	switch fn := d.Call.Value.(type) {
	case *ssa.MakeClosure:
		values = append(slices.Clip(values), fn.Bindings...)
	case *ssa.Function:
	default:
		if !d.Call.IsInvoke() {
			return true
		}
		values = append(slices.Clip(values), fn)
	}
	return slices.ContainsFunc(values, func(v ssa.Value) bool {
		_, isConst := v.(*ssa.Const)
		return !isConst && !a.isOfRound(v, d)
	})
}

// isOfRound reports whether v, a value that the deferred call d keeps, comes from the last call of a before d, and does not change with the next
// call. An address in a variable changes with it if the variable lives longer than the round.
func (a *Acquisition) isOfRound(v ssa.Value, d *ssa.Defer) bool {
	isAddress := true // false after a load: d keeps the value that the variable had
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Call:
			return x == a.Call
		case *ssa.Extract:
			v = x.Tuple
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return false
			}
			v, isAddress = x.X, false
		case *ssa.Alloc:
			store := SoleAllocStore(x.Parent(), x)
			if store == nil || isAddress && engine.MayPrecede(d, a.Call, x) {
				return false
			}
			v, isAddress = store.Val, true // the variable can hold an address of another variable
		default:
			return false
		}
	}
	return false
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
		return leakOutcome{Suppress: "disproven: the context ends when the function returns, or before the call"}
	}
	// A deferred function that captures the variable also releases a value that
	// the variable gets later:
	//
	//	var f *os.File
	//	defer func() { if f != nil { f.Close() } }()
	//	f, err = os.Open(name)
	for _, r := range a.Releases {
		if r.scope == nil {
			if d, ok := r.Instr.(*ssa.Defer); ok && a.releasedByEarlier(d) {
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
		w, sup, supPos := a.SearchLeak(sp.block, sp.startAt, sp.from, blocked)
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
	nothing := slices.Clone(a.Nothing)
	if a.Value != nil {
		nothing = append(nothing, NilCheckEdges(a.Value, true)...)
	}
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

// leakingReturnFromEntry reports whether fn can reach a return from its entry
// block without releasing, transferring, or escaping a.value. Used to verify
// that a helper function unconditionally releases its parameter.
func (a Acquisition) leakingReturnFromEntry(fn *ssa.Function) bool {
	if len(fn.Blocks) == 0 {
		return true
	}
	blocked := a.NothingAfter()
	w, _, _ := a.SearchLeak(fn.Blocks[0], 0, nil, blocked)
	return w != nil
}

const maxPhiScopes = 8

// SearchLeak looks for a way from startAt in startBlock to a return with the resource. If startPred is not nil, the function takes the
// step from startPred to startBlock after the call of a. Then, the search starts at the call. The call of a succeeded. If there is no
// way, suppress tells why, and pos is the position of the instruction that prevents a finding.
func (a Acquisition) SearchLeak(startBlock *ssa.BasicBlock, startAt int, startPred *ssa.BasicBlock, blocked func(from, to *ssa.BasicBlock) bool) (witness *leakWitness, suppress string, pos token.Pos) {
	scopes := phiScopes{index: make(map[*phiScope]uint8), byBlock: make(map[*ssa.BasicBlock][]uint8)}

	// discharges has, for each instruction, the uses that end the ownership. Such a use with a bit counts only on a path on which the
	// phi with this bit holds the resource.
	type discharge struct {
		always  bool
		bit     uint8
		unknown bool // not a release, and not a transfer
	}
	discharges := make(map[ssa.Instruction][]discharge)
	addActions := func(actions []ownedAction, isUnknown bool) bool {
		for _, act := range actions {
			if act.Instr == nil {
				continue
			}
			if act.scope == nil {
				discharges[act.Instr] = append(discharges[act.Instr], discharge{always: true, unknown: isUnknown})
				continue
			}
			idx, ok := scopes.add(act.scope)
			if !ok {
				return false
			}
			discharges[act.Instr] = append(discharges[act.Instr], discharge{bit: idx, unknown: isUnknown})
		}
		return true
	}
	if !addActions(a.Releases, false) || !addActions(a.Transfers, false) || !addActions(a.Unknowns, true) {
		return nil, "unknown: path-state budget exceeded", token.NoPos
	}

	// If startBlock unconditionally releases or transfers the resource before
	// any return, no path starting here can reach a return, so skip outcome.Walk.
	if a.command == nil {
		for _, instr := range startBlock.Instrs[startAt:] {
			if _, ok := instr.(*ssa.Return); ok {
				break
			}
			if call, ok := instr.(*ssa.Call); ok && a.requiresError(call) {
				return nil, "", token.NoPos
			}
			if uses := discharges[instr]; len(uses) > 0 {
				if slices.ContainsFunc(uses, func(u discharge) bool { return u.always && !u.unknown }) {
					return nil, "", token.NoPos
				}
				break
			}
		}
	}

	// ownership is what the search knows about the resource.
	type ownership struct {
		mask uint8 // the scopes whose phi holds the resource
		// again is true if the path executes the call again. Then, a failure of
		// the call does not tell about the value that the path holds.
		again   bool
		command commandState
	}
	var unknownUse token.Pos
	visit := func(instr ssa.Instruction, own ownership) (ownership, outcome.Verdict) {
		if call, ok := instr.(*ssa.Call); ok && a.requiresError(call) {
			return own, outcome.Prevented
		}
		ends, isUnknown := false, true
		for _, use := range discharges[instr] {
			if use.always || own.mask&(1<<use.bit) != 0 {
				ends, isUnknown = true, isUnknown && use.unknown
			}
		}
		if ends {
			if isUnknown && !unknownUse.IsValid() {
				unknownUse = instr.Pos()
			}
			return own, outcome.Prevented
		}
		if a.command != nil {
			var closed bool
			if own.command, closed = a.command.after(instr, own.command); closed {
				return own, outcome.Prevented
			}
		}
		if _, ok := instr.(*ssa.Return); ok {
			return own, outcome.Occurs
		}
		return own, outcome.Continues
	}
	step := func(from, to *ssa.BasicBlock, own ownership) (next ownership, possible bool) {
		if UnreachableBlock(to) || !own.again && blocked(from, to) || slices.Contains(a.Endless, Edge{from, to}) || asksIfTest(from, to) {
			return own, false
		}
		// The phi holds the resource, which is not nil.
		for i, scope := range scopes.list {
			if own.mask&(1<<i) != 0 && slices.Contains(scope.nilEdges, Edge{from, to}) {
				return own, false
			}
		}
		if a.command != nil {
			var open bool
			if own.command, open = a.command.step(from, to, own.command); !open {
				return own, false
			}
		}
		return ownership{scopes.after(own.mask, from, to), own.again || a.Call != nil && to == a.Call.Block(), own.command}, true
	}

	way := outcome.Way{Start: outcome.Place{Block: startBlock, Index: startAt}}
	if startPred != nil {
		way.Start, way.Begin = outcome.After(a.Call), &Edge{startPred, startBlock}
	}
	if a.Call != nil {
		if a.Value != nil {
			way.NotNil = []ssa.Value{a.Value}
		}
		if a.Err != nil {
			way.Nil = []ssa.Value{a.Err}
		}
	}
	if a.Status != 0 || a.NoBody {
		way.Response, way.Status = a.response(), a.Status
	}
	found := outcome.Walk(a.Outcomes, way, ownership{command: a.commandAtCall}, outcome.Steps[ownership]{Visit: visit, Step: step})
	switch {
	case found != nil:
		ret := found.End.(*ssa.Return)
		return &leakWitness{ret: ret, Pos: ret.Pos(), path: found.Path, Open: found.Open, Status: found.Status}, "", token.NoPos
	case unknownUse.IsValid():
		return nil, "unknown: ownership handed to unknown use", unknownUse
	}
	return nil, "", token.NoPos
}

// response returns the HTTP response that the call gives, or nil.
func (a *Acquisition) response() ssa.Value {
	if a.Call == nil {
		return nil
	}
	if engine.TypeIs(a.Call.Type(), "*net/http.Response") {
		return a.Call
	}
	for _, ref := range *a.Call.Referrers() {
		if result, ok := ref.(*ssa.Extract); ok && engine.TypeIs(result.Type(), "*net/http.Response") {
			return result
		}
	}
	return nil
}

// asksIfTest reports whether only a test of the program takes the step, as in
//
//	if isUnderTest {
//		return
//	}
func asksIfTest(from, to *ssa.BasicBlock) bool {
	f, ok := FactAfter(from, to)
	if !ok || f.Y != nil || !f.Holds {
		return false
	}
	load, ok := f.X.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	flag, ok := load.X.(*ssa.Global)
	return ok && engine.NamesTest(flag.Name())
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
