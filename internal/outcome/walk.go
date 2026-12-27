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

	blind bool   // the walk knows nothing about the conditions
	leads []bool // the blocks from which a run possibly gets to an end, by index, or nil if this is not known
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
}

// Found is a way to an end.
type Found struct {
	End  ssa.Instruction
	Path []*ssa.BasicBlock // from Start, or from the block after Begin
	Open *Open             // a step that possibly prevents the end, or nil if a run surely gets to an end
}

// maxNodes limits the places of a walk. Only the functions of a code generator need more.
const maxNodes = 2048

// Walk looks for a run of the way w. It returns nil if there is none. limited is true if the function has too many different ways;
// then, the result is not complete, and a way has no Open only if this does not matter. Without r, Walk returns the first way, and
// does not look for an open step.
func Walk[M comparable](r *Results, w Way, start M, steps Steps[M]) (found *Found, limited bool) {
	k := &walk[M]{r: r, w: w, steps: steps, ids: make(map[node[M]]int)}
	k.memory = newMemory(r, r.shape(w.Start.Block.Parent()))
	k.blind = w.blind || !k.branches
	k.ready = 1 + len(w.Through)
	if w.Begin != nil {
		k.ready++
	}
	k.run(start)
	if len(k.ends) == 0 {
		return nil, k.limited
	}
	return k.result(), k.limited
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
}

type walk[M comparable] struct {
	*memory
	r       *Results // can be nil
	w       Way
	steps   Steps[M]
	ready   int // the stage in which an end counts
	blind   bool
	limited bool

	ids    map[node[M]]int
	places []node[M]
	nodes  []*Node[int]
	parent []int
	first  []int                       // the nodes at which the search for an end starts
	ends   []int                       // in the order of the search
	at     map[int]ssa.Instruction     // the instruction of an end
	stops  func(ssa.Instruction) bool  // reports a call that possibly does not return
	calls  map[int]ssa.CallInstruction // the call before a node
	leads  map[*ssa.BasicBlock][]bool  // the blocks that lead to a block, by index
}

func (k *walk[M]) run(start M) {
	k.at, k.calls, k.leads = make(map[int]ssa.Instruction), make(map[int]ssa.CallInstruction), make(map[*ssa.BasicBlock][]bool)
	entry := k.w.Start.Block.Parent().Blocks[0]
	empty := (&draft{memory: k.memory}).finish()
	if k.w.Start == (Place{entry, 0}) || !k.leadsTo(entry, k.w.Start.Block) {
		k.add(node[M]{Place: k.w.Start, stage: 1, known: k.atStart(empty), state: start}, -1)
	} else {
		k.add(node[M]{Place: Place{entry, 0}, known: empty, state: start}, -1)
	}
	begin := k.w.Start.Block
	if k.w.Begin != nil {
		begin = k.w.Begin[1]
	}
	if k.r != nil {
		k.stops = k.r.StopsAfter(begin)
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
	if id, ok := k.ids[n]; ok {
		return id
	}
	id := len(k.places)
	if id >= maxNodes {
		k.limited = true
		return 0
	}
	k.ids[n] = id
	k.places, k.nodes, k.parent = append(k.places, n), append(k.nodes, &Node[int]{}), append(k.parent, parent)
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
		k.leads[to] = leads
	}
	return leads[from.Index]
}

// noEnd is the stage of the node from which no run gets to an end.
const noEnd = -1

// passed is the index of a place in the block of Start for a run that starts the rest of the way later.
const passed = -1

func (k *walk[M]) visit(id int) {
	n, out := k.places[id], k.nodes[id]
	if n.stage == 0 && n.Place == (Place{k.w.Start.Block, 0}) {
		// The rest of the way starts now, or the next time that the run gets here.
		after := node[M]{Place: k.w.Start, stage: 1, known: k.atStart(n.known), state: n.state}
		out.Next = append(out.Next, k.add(after, id))
		if slices.ContainsFunc(n.Block.Succs, func(succ *ssa.BasicBlock) bool { return k.leadsTo(succ, n.Block) }) {
			later := n
			later.Index = passed
			out.Next = append(out.Next, k.add(later, id))
		}
		return
	} else if n.stage > 0 && !k.runBlock(id, &n) {
		return
	}
	k.leave(id, n)
}

// runBlock does the instructions of the block of n. It returns false if the run does not get to the end of the block.
func (k *walk[M]) runBlock(id int, n *node[M]) bool {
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
			k.at[id] = instr
			return false
		case n.stage <= len(k.w.Through) && instr == k.w.Through[n.stage-1]:
			n.stage++
		}
		if k.r != nil && n.stage == k.ready && k.stops(instr) {
			after := *n
			after.Index += i + 1
			dead := k.add(node[M]{stage: noEnd}, id)
			next := k.add(after, id)
			k.calls[next] = instr.(ssa.CallInstruction)
			k.nodes[id].Kind, k.nodes[id].Next = All, []int{dead, next}
			return false
		}
	}
	return true
}

// leave adds the steps from the end of the block of n.
func (k *walk[M]) leave(id int, n node[M]) {
	b, out := n.Block, k.nodes[id]
	if b == nil || len(b.Succs) == 0 {
		return
	}
	branch, isBranch := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	isBranch = isBranch && b.Succs[0] != b.Succs[1]
	if !isBranch && !k.blind && k.isQuiet(b, b.Succs[0]) {
		if next, ok := k.step(n, b.Succs[0], nil); ok {
			out.Next = append(out.Next, k.add(next, id))
		}
		return
	}
	var d *draft
	if !k.blind {
		d = k.atEnd(n.known, b)
	}
	var q question
	known := unknown
	var sides [2]*draft
	first, isLoop := 0, false
	if isBranch && !k.blind {
		q = d.question(branch.Cond)
		known = d.answer(q)
		_, isLoop = k.r.loopStep(branch)
		for i := range sides {
			side := d.clone()
			if side.learn(q, i == 0) {
				if !isLoop {
					side.mark(q)
				}
				sides[i] = side
			}
		}
		if sides[0] != nil && sides[1] != nil && k.r != nil {
			out.Kind, first = k.r.kindOf(d, branch, q)
		}
	} else if isBranch {
		out.Kind, first = All, 0
		if i, ok := k.r.loopStep(branch); ok {
			out.Kind, first = Ends, i
		}
	}
	if isBranch && known == unknown && k.w.Free != nil && out.Kind != Any {
		if k.w.Free(branch, true) {
			out.Kind, first = First, 0
		} else if k.w.Free(branch, false) {
			out.Kind, first = First, 1
		}
	}
	for i, succ := range b.Succs {
		if engine.NeverTaken(b, i) || i == 1 && !isBranch && succ == b.Succs[0] {
			continue
		}
		side := d
		if isBranch && !k.blind {
			if side = sides[i]; side == nil {
				continue
			}
		}
		if next, ok := k.step(n, succ, side); ok {
			out.Add(k.add(next, id), i == first)
		}
	}
}

// isQuiet reports whether a way knows the same at the start of from and at the start of its only next block to.
func (k *walk[M]) isQuiet(from, to *ssa.BasicBlock) bool {
	before, after := &k.blocks[from.Index], &k.blocks[to.Index]
	_, asks := to.Instrs[len(to.Instrs)-1].(*ssa.If)
	return !asks && len(from.Succs) == 1 && len(before.events) == 0 && len(after.defines) == 0 && slices.Equal(before.live, after.live) &&
		k.w.Begin == nil && k.w.Response == nil
}

// step returns the node after the step from n to the block succ. d has what the way then knows, or is nil if it knows the same as n.
func (k *walk[M]) step(n node[M], succ *ssa.BasicBlock, d *draft) (next node[M], ok bool) {
	next = node[M]{Place: Place{succ, 0}, stage: n.stage, state: n.state}
	switch {
	case n.stage == 0:
		if !k.leadsTo(succ, k.w.Start.Block) {
			return next, false // the run gets to Start
		}
	default:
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
			if [2]*ssa.BasicBlock{n.Block, succ} == *k.w.Begin {
				next.stage++
				if !k.begin(d) {
					return next, false
				}
			} else if !k.leadsTo(succ, k.w.Begin[0]) {
				return next, false
			}
		}
		if k.w.Response != nil && !k.blind && d.hasNoBody(k.w.Response) {
			return next, false
		}
	}
	if d == nil {
		next.known = n.known
		return next, true
	}
	d.enter(n.Block, succ)
	next.known = d.finish()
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

// hasNoBody reports whether each status that response can have tells that there is no body.
func (d *draft) hasNoBody(response ssa.Value) bool {
	status, ok := d.byKey[termKey{op: opStatus, a: d.term(response)}]
	return ok && len(d.numbers(status).and(numbers{{204, 204}, {304, 304}}.others())) == 0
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
		sure := make(map[int]bool)
		if !k.limited {
			nodes := make(map[int]*Node[int], len(k.nodes))
			for id, n := range k.nodes {
				nodes[id] = n
			}
			sure = Sure(nodes)
		}
		// Prefer a way that is sure at each of its places.
		for _, end := range k.ends {
			other, from := wayTo(end)
			if !slices.ContainsFunc(other[from:], func(id int) bool { return !sure[id] }) {
				way, first = other, from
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
	found.End = k.at[way[len(way)-1]]
	return found
}

// openStep returns the last step of the way that is not sure. After this step, the rest of the way is sure. Thus this step decides.
func (k *walk[M]) openStep(way []int, sure map[int]bool) *Open {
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
