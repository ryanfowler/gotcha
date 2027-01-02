package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file has the search for a way through a function. Each place of the search has the knowledge of the way to it; see Known.

// Place is a place in a function: before the instruction Index of Block.
type Place struct {
	Block *ssa.BasicBlock
	Index int
}

// After returns the place after instr.
func After(instr ssa.Instruction) Place {
	return Place{instr.Block(), slices.Index(instr.Block().Instrs, instr) + 1}
}

// Way describes the runs that Walk looks for. A run starts with the function, gets to Start, does the instructions Through, takes the
// step Begin, and gets to an end. Only Start is necessary. A run that gets to Start exists. The walk knows the results of the
// conditions before Start, and asks only if the rest of the way is possible.
type Way struct {
	Start   Place
	Through []ssa.Instruction
	// Begin is a step that the run takes before an end counts. Nil and NotNil have values about which the caller knows something at
	// Begin, or at Start if Begin is nil.
	Begin       *[2]*ssa.BasicBlock
	Nil, NotNil []ssa.Value
	// Response is an HTTP response. A run does not count if the status of the response tells that it has no body. Status is the only
	// status that the response can have, or 0.
	Response ssa.Value
	Status   int64
	// Stop reports whether an instruction prevents the end, and Blocked whether a step does. Free reports whether a branch has the
	// given result in some run. Each one can be nil.
	Stop    func(ssa.Instruction) bool
	Blocked func(from, to *ssa.BasicBlock) bool
	Free    func(branch *ssa.If, holds bool) bool

	// endsFunction tells that the end of the function counts, also by a panic or by the end of the goroutine. A call that can only stop in these
	// ways then prevents nothing.
	endsFunction bool

	into  *ssa.BasicBlock // the block of the instruction for WayInto, or nil
	blind bool            // the walk knows nothing about the conditions
	// asksCalls tells that the walk does not enter a loop that is empty for each call of the function; see emptyLoop.
	asksCalls bool
	limit     int // of the places, or 0 for the usual one
	// from is what the run knows at Start, for a walk that has no way to Start, or nil. passed is also only for this walk; see node.
	from   *Known
	passed string
	// memory is the one of the walk that asks for this one, or nil.
	memory *memory
	leads  []bool // the blocks from which a run possibly gets to an end, by index, or nil if this is not known
	// sources tells if the value that a condition needs can occur, or is nil if the walk does not ask for this.
	sources *sources
}

// Verdict tells what an instruction means for the run.
type Verdict int

const (
	Continues Verdict = iota
	Occurs            // the run gets to an end
	Prevented         // the run cannot get to an end anymore
)

// Steps tells how the state M of the caller changes on the way. Walk calls the functions only after Start.
type Steps[M comparable] struct {
	Visit func(instr ssa.Instruction, state M) (M, Verdict)
	Step  func(from, to *ssa.BasicBlock, state M) (next M, possible bool) // can be nil
	// kindOf replaces Results.kindOf, or is nil. blocked is the index of a step that no run takes, or -1. d and q are only for a walk
	// that knows the conditions.
	kindOf func(branch *ssa.If, state M, d *draft, q question) (kind Kind, first, blocked int)
	// decide tells for each step after a branch of the kind All if the value that it needs can occur; see sources. It can be nil.
	decide func(branch *ssa.If, state M, d *draft, q question) [2]Possibility
}

// Found is a way to an end.
type Found struct {
	End  ssa.Instruction
	Path []*ssa.BasicBlock // from Start, or from the block after Begin
	Open *Open             // a step that possibly prevents the end, or nil if a run surely gets to an end
	// Status names the status that the server must send for this way, such as "a status below 200", or is "" if a usual one is sufficient.
	Status string
}

// maxNodes limits the places of a walk that knows the conditions, and maxBlindNodes those of a walk that knows nothing. The second limit
// is only for the memory: such a walk has few places for each block.
const (
	maxNodes      = 1024
	maxBlindNodes = 1 << 18
)

// Walk looks for a run of the way w. It returns nil if there is none. If the function has too many different ways, Walk searches again,
// and knows nothing about the conditions: each way through the blocks then counts, and a condition that depends on data is open. Thus the
// limit never hides a way. Without r, Walk returns the first way, and does not look for an open step.
//
// If the way has an open step, Walk also looks for the sources of the values that the conditions need. This needs more time.
func Walk[M comparable](r *Results, w Way, start M, steps Steps[M]) *Found {
	found := walkAlone(r, w, start, steps)
	if r == nil || w.blind || found == nil || found.Open != nil || steps.kindOf != nil || steps.decide != nil {
		return found
	}
	if found = r.underCallers(w, found); found.Open == nil {
		found.Open = r.noRunTo(w.Start.next())
	}
	if found.Open == nil && !w.asksCalls {
		if loop := r.emptyLoopOn(w, found); loop != nil {
			w.asksCalls = true
			if other := Walk(r, w, start, steps); other != nil {
				return other
			}
			found.Open = loop
		}
	}
	if found.Open == nil && found.End != nil {
		// A call can give two parameters the same value.
		found.Open = r.sourcesFor(found.End.Parent()).disagreement(found.End.Block(), func(cond ssa.Value) bool { return every(r.originsOf(cond), isParameter) })
	}
	return found
}

// emptyLoopOn returns the first step of found, a run of the way w, to an iteration of a loop that is always empty, or nil.
func (r *Results) emptyLoopOn(w Way, found *Found) *Open {
	path := w.pathOf(found)
	for i := 1; i < len(path); i++ {
		from := path[i-1]
		if branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If); ok && from.Succs[0] != from.Succs[1] {
			if step := r.emptyLoop(branch); step >= 0 && from.Succs[step] == path[i] {
				return &Open{Branch: branch, Holds: step == 0}
			}
		}
	}
	return nil
}

// pathOf returns the blocks of found, a run of the way, and also the block before the step Begin.
func (w *Way) pathOf(found *Found) []*ssa.BasicBlock {
	if w.Begin == nil {
		return found.Path
	}
	return append([]*ssa.BasicBlock{w.Begin[0]}, found.Path...)
}

// next returns the instruction after the place, or the last one of the block.
func (p Place) next() ssa.Instruction { return p.Block.Instrs[min(p.Index, len(p.Block.Instrs)-1)] }

// walkAlone is Walk for a search that does not know the calls of the function.
func walkAlone[M comparable](r *Results, w Way, start M, steps Steps[M]) *Found {
	found, limited := walkOnce(r, w, start, steps)
	if r != nil && !w.blind && found != nil && found.Open == nil && steps.kindOf == nil && steps.decide == nil {
		if open := r.doubtAround(w.Start); open != nil {
			if w.sources = r.sourcesFor(w.Start.Block.Parent()); !w.starts() {
				found.Open = open
			}
			return found
		}
	}
	if limited && !w.blind && (r != nil || found == nil) {
		w.blind = true
		found, _ = walkOnce(r, w, start, steps)
	}
	if found == nil || found.Open == nil || w.blind || steps.kindOf != nil || steps.decide != nil {
		return found
	}
	w.sources = r.sourcesFor(w.Start.Block.Parent())
	again, limited := walkOnce(r, w, start, steps)
	if limited || again != nil && again.Open == nil && !w.starts() {
		return found
	}
	return again
}

// doubtAround returns a condition around the place that possibly excludes each run, or nil. It is a loop if a condition before the loop
// possibly tells that the list has no element:
//
//	if len(s.items) > 0 {
//		return nil
//	}
//	for _, item := range s.items { // no iteration
func (r *Results) doubtAround(at Place) *Open {
	var open *Open
	engine.Conditions(at.Block.Instrs[0], func(branch *ssa.If, holds bool) {
		if open != nil {
			return
		}
		_, list := iterationOf(branch.Cond)
		isLoop := list != nil || slices.Contains([]string{"for.body", "rangeint.body"}, branch.Block().Succs[0].Comment)
		if isLoop && holds && r.isExaminedLoop(branch) {
			open = &Open{Branch: branch, Holds: holds}
		}
	})
	return open
}

// starts reports whether some run gets to Start: the walk itself does not ask for the conditions before it.
func (w *Way) starts() bool {
	return w.sources.passable(w.Start.next()).can == Possible
}

func walkOnce[M comparable](r *Results, w Way, start M, steps Steps[M]) (found *Found, limited bool) {
	k := newWalk(r, w, steps)
	if k.memory != nil {
		defer r.keepMemory(k.memory)
	}
	k.run(start)
	if len(k.ends) == 0 {
		return nil, k.limited
	}
	return k.result(), k.limited
}

func newWalk[M comparable](r *Results, w Way, steps Steps[M]) *walk[M] {
	k := &walk[M]{r: r, w: w, steps: steps, blind: w.blind, memory: w.memory}
	if !k.blind {
		if k.memory == nil {
			k.memory = r.memoryOf(w.Start.Block.Parent(), completeSearch)
		}
		k.blind = !k.branches
	}
	if k.limit = w.limit; k.limit == 0 {
		k.limit = maxNodes
		if k.blind {
			k.limit = maxBlindNodes
		}
	}
	k.ready = 1 + len(w.Through)
	if w.Begin != nil {
		k.ready++
	}
	return k
}

// sure tells for each node if a run surely gets from it to an end. After too many nodes, nothing is sure.
func (k *walk[M]) sure() []bool {
	if k.limited {
		return make([]bool, len(k.nodes))
	}
	return Sure(k.nodes)
}

// leading returns the blocks from which a path of fn leads to a block for which holds is true, or that are such a block, by index.
func leading(fn *ssa.Function, holds func(b *ssa.BasicBlock) bool) []bool {
	leads := make([]bool, len(fn.Blocks))
	var work []*ssa.BasicBlock
	add := func(b *ssa.BasicBlock) {
		if !leads[b.Index] {
			leads[b.Index] = true
			work = append(work, b)
		}
	}
	for _, b := range fn.Blocks {
		if holds(b) {
			add(b)
		}
	}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		for _, pred := range b.Preds {
			add(pred)
		}
	}
	return leads
}

// node is a place of the walk.
type node[M comparable] struct {
	Place
	stage int // 0 before Start, then the number of the instructions Through that the run did, plus 1, and 1 more after Begin
	known *Known
	state M
	// passed has the branches before the place that have a relation to a later one; see relations. It is only for a walk with sources.
	passed string
	// status is Found.Status for the way to the place. It is only for a walk with sources.
	status string
}

type walk[M comparable] struct {
	*memory
	r       *Results // can be nil
	w       Way
	steps   Steps[M]
	ready   int // the stage in which an end counts
	blind   bool
	limit   int
	limited bool
	now     node[M] // the node whose instructions the walk does

	ids    map[node[M]]int
	usual  []int // the numbers of the nodes at the start of a block, by its index, plus 1, if the walk knows nothing and has no state
	places []node[M]
	nodes  []Node
	parent []int
	first  []int                       // the nodes at which the search for an end starts
	ends   []int                       // in the order of the search
	at     []ssa.Instruction           // the instructions of the ends
	stops  func(ssa.Instruction) bool  // reports a call that possibly does not return
	calls  map[int]ssa.CallInstruction // the call before a node
	leads  map[*ssa.BasicBlock][]bool  // the blocks that lead to a block, by index
	// related is only for a walk with sources.
	related *relations
}

func (k *walk[M]) run(start M) {
	entry := k.w.Start.Block.Parent().Blocks[0]
	empty := k.w.from
	if empty == nil && !k.blind {
		empty = (&draft{memory: k.memory}).finish()
	}
	if k.w.from != nil || k.steps.kindOf != nil || k.w.Start == (Place{entry, 0}) || !k.leadsTo(entry, k.w.Start.Block) {
		k.add(node[M]{Place: k.w.Start, stage: 1, known: k.atStart(empty), state: start, passed: k.w.passed}, -1)
	} else {
		k.add(node[M]{Place: Place{entry, 0}, known: empty, state: start}, -1)
	}
	begin := k.w.Start.Block
	if k.w.Begin != nil {
		begin = k.w.Begin[1]
	}
	if k.w.sources != nil {
		k.related = k.w.sources.relatedWithErrors(begin.Parent())
	}
	if k.r != nil && (k.steps.kindOf == nil || k.w.sources != nil) {
		k.stops = k.r.StopsAfter(begin, k.w.into)
		if stops := k.stops; k.w.endsFunction {
			k.stops = func(instr ssa.Instruction) bool { return stops(instr) && !k.r.onlyUnwinds(instr.(ssa.CallInstruction)) }
		}
	}
	for id := 0; id < len(k.places) && !k.limited; id++ {
		k.visit(id)
		if k.r == nil && len(k.ends) > 0 {
			return
		}
	}
}

// add returns the number of n. A new node comes from the node parent.
func (k *walk[M]) add(n node[M], parent int) int {
	var none M
	isUsual := k.blind && n.Block != nil && n.Index == 0 && n.stage == k.ready && n.state == none
	if isUsual {
		if k.usual == nil {
			// Most walks get to most blocks.
			size := len(n.Block.Parent().Blocks)
			k.usual = make([]int, size)
			k.places, k.nodes, k.parent = slices.Grow(k.places, size), slices.Grow(k.nodes, size), slices.Grow(k.parent, size)
		}
		if id := k.usual[n.Block.Index]; id > 0 {
			return id - 1
		}
	} else if id, ok := k.ids[n]; ok {
		return id
	}
	id := len(k.places)
	if id >= k.limit {
		k.limited = true
		return 0
	}
	if isUsual {
		k.usual[n.Block.Index] = id + 1
	} else if parent >= 0 || n.Index == 0 { // no step leads to the start inside a block again
		if k.ids == nil {
			k.ids = make(map[node[M]]int)
		}
		k.ids[n] = id
	}
	k.places, k.nodes, k.parent = append(k.places, n), append(k.nodes, Node{}), append(k.parent, parent)
	start := 1
	if k.w.Begin != nil {
		start = 2
	}
	if n.stage == start && (parent < 0 || k.places[parent].stage < start) {
		k.first = append(k.first, id)
	}
	return id
}

// leadsTo reports whether the function can get from one block to another one, or is already there.
func (k *walk[M]) leadsTo(from, to *ssa.BasicBlock) bool {
	leads, ok := k.leads[to]
	if !ok {
		leads = leading(to.Parent(), func(b *ssa.BasicBlock) bool { return b == to })
		if k.leads == nil {
			k.leads = make(map[*ssa.BasicBlock][]bool)
		}
		k.leads[to] = leads
	}
	return leads[from.Index]
}

// noEnd is the stage of the node from which no run gets to an end.
const noEnd = -1

// passed is the index of a place in the block of Start for a run that starts the rest of the way later.
const passed = -1

func (k *walk[M]) visit(id int) {
	engine.Work(k.w.Start.Block.Parent(), 1)
	n := k.places[id]
	if n.stage == 0 && n.Place == (Place{k.w.Start.Block, 0}) {
		// The rest of the way starts now, or the next time that the run gets here.
		after := node[M]{Place: k.w.Start, stage: 1, known: k.atStart(n.known), state: n.state, passed: n.passed}
		next := []int{k.add(after, id)}
		if slices.ContainsFunc(n.Block.Succs, func(succ *ssa.BasicBlock) bool { return k.leadsTo(succ, n.Block) }) {
			later := n
			later.Index = passed
			next = append(next, k.add(later, id))
		}
		k.nodes[id].Next = next
		return
	} else if n.stage > 0 && !k.runBlock(id, &n) {
		return
	}
	k.leave(id, n)
}

// runBlock does the instructions of the block of n. It returns false if the run does not get to the end of the block.
func (k *walk[M]) runBlock(id int, n *node[M]) bool {
	k.now = *n
	for i, instr := range n.Block.Instrs[n.Index:] {
		if sel, ok := instr.(*ssa.Select); ok && len(casesOf(sel)) == 0 {
			return false // the run waits forever
		}
		state, verdict := k.steps.Visit(instr, n.state)
		n.state = state
		switch {
		case verdict == Prevented:
			return false
		case verdict == Occurs && n.stage == k.ready:
			k.nodes[id].End = true
			k.ends = append(k.ends, id)
			k.at = append(k.at, instr)
			return false
		case n.stage <= len(k.w.Through) && instr == k.w.Through[n.stage-1]:
			n.stage++
		}
		if k.stops != nil && n.stage == k.ready && k.stops(instr) {
			after := *n
			after.Index += i + 1
			dead := k.add(node[M]{stage: noEnd}, id)
			next := k.add(after, id)
			if k.calls == nil {
				k.calls = make(map[int]ssa.CallInstruction)
			}
			k.calls[next] = instr.(ssa.CallInstruction)
			k.nodes[id].Kind, k.nodes[id].Next = All, []int{dead, next}
			return false
		}
	}
	return true
}

// leave adds the steps from the end of the block of n.
func (k *walk[M]) leave(id int, n node[M]) {
	b := n.Block
	if b == nil || len(b.Succs) == 0 {
		return
	}
	var after *ending
	if k.blind {
		after = blindEnding(b)
	} else {
		after = k.endingOf(n.known, b)
	}
	kind, first, blocked := k.kindOf(n, b, after)
	k.nodes[id].Kind = kind
	never := k.neverTaken(b)
	for i, succ := range b.Succs {
		if i == blocked || i == never || engine.NeverTaken(b, i) || i == 1 && succ == b.Succs[0] || !after.possible[i] {
			continue
		}
		if next, ok := k.step(n, i, after); ok {
			to := k.add(next, id) // this can move the nodes
			k.nodes[id].Add(to, i == first)
		}
	}
}

// neverTaken returns the index of the step after b that the package never takes, or -1. Only WayInto asks for more than an empty loop.
func (k *walk[M]) neverTaken(b *ssa.BasicBlock) int {
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok || k.r == nil {
		return -1
	}
	info := k.r.branchOf(branch)
	if info.isEmpty {
		return 0
	}
	if info.unfailing >= 0 {
		return info.unfailing
	}
	if k.w.into != nil {
		return k.r.neverStep(branch)
	}
	if k.w.asksCalls {
		return k.r.emptyLoop(branch)
	}
	return -1
}

// kindOf returns who selects the step from n, a place in the block b. blocked is the index of a step that no run takes, or -1.
func (k *walk[M]) kindOf(n node[M], b *ssa.BasicBlock, after *ending) (kind Kind, first, blocked int) {
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok || b.Succs[0] == b.Succs[1] || !after.possible[0] || !after.possible[1] {
		return Any, 0, -1
	}
	switch {
	case k.steps.kindOf != nil:
		if kind, first, blocked = k.steps.kindOf(branch, n.state, after.at, after.question); kind != All && kind != Ends && kind != Loop || blocked >= 0 {
			return kind, first, blocked
		}
	case k.blind:
		kind = All
		if i, ok := k.r.loopStep(branch); ok {
			kind, first = Ends, i
		}
	case k.r != nil:
		kind, first = after.kindOf(k.r, branch)
	}
	if after.isOpen && k.w.Free != nil && kind != Any {
		switch yes, no := k.w.Free(branch, true), k.w.Free(branch, false); {
		case yes && no:
			return Any, 0, -1
		case yes:
			return First, 0, -1
		case no:
			return First, 1, -1
		}
	}
	if k.w.sources != nil {
		isCount := b.Succs[0].Comment == "rangeint.body" // the condition before the first iteration of for range n
		if kind == Loop || kind == Ends || isCount {
			if k.w.sources.startsLoop(k.related, branch, first, n.passed) != Possible {
				return All, 0, -1
			}
			if kind == Ends {
				kind = Loop // the search found a run in which the list has an element
			}
		}
	}
	if can, ok := k.decide(branch, n, kind, after); ok {
		if kind == First {
			can[first] = Possible
		}

		switch {
		case can[0] == Impossible && can[1] == Impossible:
		case can[0] == Impossible:
			return Any, 0, 0
		case can[1] == Impossible:
			return Any, 0, 1
		case can[0] == Possible && can[1] == Possible:
			return Any, 0, -1
		case can[0] == Possible:
			return First, 0, -1
		case can[1] == Possible:
			return First, 1, -1
		}
	}
	return kind, first, -1
}

// decide tells for each step after the branch if the value that it needs can occur. ok is false if the walk does not ask for this, because
// something that is not the program selects the step.
func (k *walk[M]) decide(branch *ssa.If, n node[M], kind Kind, after *ending) (can [2]Possibility, ok bool) {
	switch {
	case k.blind:
		return can, false
	case k.steps.decide != nil:
		if kind == All {
			return k.steps.decide(branch, n.state, after.at, after.question), true
		}
	case k.w.sources != nil && k.w.Response != nil && after.at.isStatusOf(after.question, k.w.Response):
		return after.at.canSend(after.question), true
	case k.w.sources != nil && k.steps.kindOf == nil && (kind == All || kind == First):
		if can, isError := k.w.sources.sidesOf(after.at, branch, after.question, k.related.resultsBefore(branch, n.passed)); isError {
			return can, true
		}
		fallthrough
	case k.w.sources != nil && kind == All:
		return k.w.sources.decide(k.related, branch, n.passed, after.at, after.question), true
	}
	return can, false
}

// The endings of a walk that knows nothing. No code changes them.
var (
	blindBranch = &ending{possible: [2]bool{true, true}, isOpen: true}
	blindStep   = &ending{possible: [2]bool{true, true}}
)

// blindEnding is endingOf for a walk that knows nothing.
func blindEnding(b *ssa.BasicBlock) *ending {
	if len(b.Succs) == 2 && b.Succs[0] != b.Succs[1] {
		return blindBranch
	}
	return blindStep
}

// step returns the node after the step from n to the next block with the index i. after tells what the way then knows.
func (k *walk[M]) step(n node[M], i int, after *ending) (next node[M], ok bool) {
	succ := n.Block.Succs[i]
	next = node[M]{Place: Place{succ, 0}, stage: n.stage, state: n.state, known: n.known, status: n.status}
	if k.related != nil {
		next.passed = k.related.with(n.passed, n.Block, succ)
	}
	begins := false
	if n.stage == 0 {
		if !k.leadsTo(succ, k.w.Start.Block) {
			// Possibly, the runs that get to Start need a value that they do not have together with the rest of the way.
			return node[M]{stage: noEnd}, true
		}
	} else {
		if k.w.Blocked != nil && k.w.Blocked(n.Block, succ) {
			return next, false
		}
		if k.steps.Step != nil {
			if next.state, ok = k.steps.Step(n.Block, succ, n.state); !ok {
				return next, false
			}
		}
		if k.w.leads != nil && !k.w.leads[succ.Index] {
			return node[M]{stage: noEnd}, true
		}
		if k.w.Begin != nil && n.stage < k.ready {
			if begins = [2]*ssa.BasicBlock{n.Block, succ} == *k.w.Begin; begins {
				next.stage++
			} else if !k.leadsTo(succ, k.w.Begin[0]) {
				return next, false
			}
		}
	}
	if k.blind {
		return next, true
	}
	if n.stage > 0 && k.w.Response != nil || begins {
		d := after.sides[i].clone()
		if begins && !k.begin(d) || k.w.Response != nil && d.hasNoBody(k.w.Response) {
			return next, false
		}
		if k.w.sources != nil && k.w.Response != nil {
			if succ == k.w.Response.(ssa.Instruction).Block() {
				next.status = "" // the call gives a new response
			} else if text := d.unusualStatus(k.w.Response); text != "" {
				next.status = text
			}
		}
		if begins {
			d.enter(n.Block, succ)
			next.known = d.finish()
			return next, true
		}
	}
	next.known = after.enter(n.Block, i)
	return next, true
}

// atStart returns what a way that knows known at the start of the block of Start also knows after Start.
func (k *walk[M]) atStart(known *Known) *Known {
	if k.w.Begin != nil || k.blind {
		return known
	}
	d := k.draftOf(known)
	k.begin(d)
	return d.finish()
}

// begin adds what the caller knows. It returns false if this is not possible.
func (k *walk[M]) begin(d *draft) bool {
	if k.blind {
		return true
	}
	for _, v := range k.w.Nil {
		if !d.learn(question{ask: asksNil, about: d.term(v)}, true) {
			return false
		}
	}
	for _, v := range k.w.NotNil {
		if !d.learn(question{ask: asksNil, about: d.term(v)}, false) {
			return false
		}
	}
	if k.w.Status != 0 && k.w.Response != nil {
		status := d.termOf(termKey{op: opStatus, a: d.term(k.w.Response)}, nil)
		d.update(status, func(f *fact) { f.nums = numbers{{k.w.Status, k.w.Status}} })
	}
	return true
}

// result selects the way for the caller.
func (k *walk[M]) result() *Found {
	isFirst := make(map[int]bool)
	for _, id := range k.first {
		isFirst[id] = true
	}
	// wayTo returns the nodes from the start of the function to id, and the index of the last one that is in first.
	wayTo := func(id int) (way []int, first int) {
		for ; id >= 0; id = k.parent[id] {
			way = append(way, id)
		}
		slices.Reverse(way)
		for i, id := range way {
			if isFirst[id] {
				first = i
			}
		}
		return way, first
	}
	way, first := wayTo(k.ends[0])
	found := &Found{}
	if k.r != nil {
		sure := k.sure()
		// Prefer a way that is sure at each of its places, then one that a run surely takes, and then one with a usual status.
		best := 4
		for _, end := range k.ends {
			other, from := wayTo(end)
			if slices.ContainsFunc(other[from:], func(id int) bool { return !sure[id] }) {
				continue
			}
			doubts := 0
			if k.places[end].status != "" {
				doubts = 1
			}
			for i, id := range other[from+1:] {
				if n := k.nodes[other[from+i]]; n.Kind == First && n.Next[0] != id {
					doubts |= 2 // only the other step is sure
				}
			}
			if doubts < best {
				way, first, best = other, from, doubts
			}
			if best == 0 {
				break
			}
		}
		// It is not known with which knowledge a run gets to Start.
		if !sure[0] && (len(k.first) == 0 || slices.ContainsFunc(k.first, func(id int) bool { return !sure[id] })) {
			found.Open = k.openStep(way, sure)
		}
	}
	for i, id := range way[first:] {
		if i == 0 || k.places[id].Index == 0 {
			found.Path = append(found.Path, k.places[id].Block)
		}
	}
	found.Status = k.places[way[len(way)-1]].status
	found.End = k.at[slices.Index(k.ends, way[len(way)-1])]
	return found
}

// openStep returns the last step of the way that is not sure. After this step, the rest of the way is sure. Thus this step decides.
func (k *walk[M]) openStep(way []int, sure []bool) *Open {
	for i := len(way) - 1; i > 0; i-- {
		from, to := way[i-1], way[i]
		if sure[from] {
			continue
		}
		if call := k.calls[to]; call != nil {
			return &Open{Call: call}
		}
		b := k.places[from].Block
		if branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok && k.nodes[from].Kind != Any {
			return &Open{Branch: branch, Holds: b.Succs[0] == k.places[to].Block}
		}
	}
	// Only the limit of the walk prevents a proof.
	for i := len(way) - 1; i > 0; i-- {
		b := k.places[way[i-1]].Block
		if branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok && b.Succs[0] != b.Succs[1] {
			return &Open{Branch: branch, Holds: b.Succs[0] == k.places[way[i]].Block}
		}
	}
	for _, n := range k.places {
		if n.Block != nil && len(n.Block.Succs) == 2 {
			return &Open{Branch: n.Block.Instrs[len(n.Block.Instrs)-1].(*ssa.If), Holds: true}
		}
	}
	return nil
}
