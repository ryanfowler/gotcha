package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file has the fast search for a run that gets to a block. A complete walk examines the combinations of the conditions. This search
// first examines the conditions alone, and selects one short path. Then it follows the path with all that the run knows.

// passage has the steps that a search examines alone.
type passage struct {
	s      *sources
	memory *memory
	passed *relations
	empty  *Known
	leads  []bool
	steps  map[int][2]Possibility // by the index of the block
}

// getsTo tells if a run gets from the start of the function to the block to. The answer Unclear also means that the path of the search has
// conditions that exclude each other. open is then a step that possibly no run takes.
func (s *sources) getsTo(to *ssa.BasicBlock) (can Possibility, open *Open) {
	fn, why := to.Parent(), completeSearch
	if s.brief {
		if why = briefSearch; s.level < briefLevel {
			why = briefInnerSearch
		}
	}
	m := s.r.memoryOf(fn, why)
	defer s.r.keepMemory(m)
	p := &passage{s: s, memory: m, passed: s.relatedOf(fn), steps: make(map[int][2]Possibility)}
	p.empty = (&draft{memory: m}).finish()
	p.leads = leading(fn, func(b *ssa.BasicBlock) bool { return b == to })
	start, at := fn.Blocks[0], arrival{known: p.empty}
	extends := why == briefSearch && s.level == briefLevel // and not for WayInto, which needs the sources of the complete way
	if extends {
		// Each run gets to the block that dominates this one. The last search for that block knows a way to it.
		if known, ok := m.arrivals[to.Idom()]; ok {
			start, at = to.Idom(), known
		}
	}
	path := p.path(start, to, Possible)
	if path == nil {
		if path = p.path(start, to, Unclear); path == nil {
			return Impossible, nil
		}
	}
	if at, open = p.follow(path, at); open == nil && extends {
		m.arrivals[to] = at
	}
	if open == nil {
		open = s.disagreement(to, nil)
	}
	if open != nil {
		return Unclear, open
	}
	return Possible, nil
}

// maxPaths is the number of paths for which the search examines the conditions.
const maxPaths = 32

// path returns the shortest path whose steps are all at least as possible as least, or nil. An answer about a condition can need much time.
// Thus path examines only the conditions of the shortest path, and then looks for a path without the steps that are not possible.
func (p *passage) path(from, to *ssa.BasicBlock, least Possibility) []*ssa.BasicBlock {
	var path []*ssa.BasicBlock
	for range maxPaths {
		if path = p.shortest(from, to, least); path == nil {
			return nil
		}
		isPossible := true
		for i, b := range path[:len(path)-1] {
			if isPossible = p.stepsAfter(b)[min(slices.Index(b.Succs, path[i+1]), 1)] >= least; !isPossible {
				break
			}
		}
		if isPossible {
			return path
		}
	}
	if least == Possible {
		return nil
	}
	return path
}

// shortest is path for the conditions that the search already examined. The other steps are possible.
func (p *passage) shortest(from, to *ssa.BasicBlock, least Possibility) []*ssa.BasicBlock {
	before := map[*ssa.BasicBlock]*ssa.BasicBlock{from: nil}
	work := []*ssa.BasicBlock{from}
	for i := 0; i < len(work); i++ {
		b := work[i]
		if b == to {
			var path []*ssa.BasicBlock
			for ; b != nil; b = before[b] {
				path = append(path, b)
			}
			slices.Reverse(path)
			return path
		}
		can, known := p.steps[b.Index]
		for i, succ := range b.Succs {
			if _, ok := before[succ]; !ok && p.leads[succ.Index] && (!known || can[min(i, 1)] >= least) {
				before[succ] = b
				work = append(work, succ)
			}
		}
	}
	return nil
}

// stepsAfter tells for each step after b if some run takes it.
func (p *passage) stepsAfter(b *ssa.BasicBlock) [2]Possibility {
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok || b.Succs[0] == b.Succs[1] {
		return [2]Possibility{Possible, Possible}
	}
	can, ok := p.steps[b.Index]
	if !ok {
		after := blindBranch
		if p.memory.branches {
			after = p.memory.endingOf(p.empty, b)
			can = p.examine(branch, after, "")
		} else {
			can = [2]Possibility{Unclear, Unclear}
		}
		if p.s.exact {
			if i, ok := p.s.neverStarts(p.passed, branch); ok {
				can[i] = Impossible
			}
		}
		for i := range can {
			if engine.NeverTaken(b, i) || !after.possible[i] || i == p.s.r.branchOf(branch).never {
				can[i] = Impossible
			}
		}
		p.steps[b.Index] = can
	}
	return can
}

// examine tells for each step after branch if a run that knows after takes it. state has the earlier results of related conditions.
func (p *passage) examine(branch *ssa.If, after *ending, state string) [2]Possibility {
	both := [2]Possibility{Possible, Possible}
	kind, first := after.kindOf(p.s.r, branch)
	switch kind {
	case Any:
		return both
	case Loop:
		return both
	case Ends:
		both[first] = Unclear
		return both
	case First:
		both[1-first] = Unclear
		if p.s.brief && after.isOpen {
			// The brief search does not know all that the function which gives an error can do.
			both[1-first] = max(Unclear, p.s.decide(p.passed, branch, state, after.at, after.question)[1-first])
		}
		return both
	}
	if !after.isOpen {
		return both // the conditions before it decide, see follow
	}
	return p.s.decide(p.passed, branch, state, after.at, after.question)
}

// arrival is what a way knows at the start of a block, and its results of related conditions.
type arrival struct {
	known *Known
	state string
}

// follow returns the first step of the path that possibly no run takes, or nil. The way knows start at the first block, and end at the last
// one.
func (p *passage) follow(path []*ssa.BasicBlock, start arrival) (end arrival, open *Open) {
	stops := p.s.r.StopsAfter(path[0], path[len(path)-1])
	known, state := start.known, start.state
	for i, b := range path[:len(path)-1] {
		if at := slices.IndexFunc(b.Instrs, stops); at >= 0 {
			return start, &Open{Call: b.Instrs[at].(ssa.CallInstruction)}
		}
		next := slices.Index(b.Succs, path[i+1])
		if !p.memory.branches {
			continue // no step of the path has a condition
		}
		after := p.memory.endingOf(known, b)
		if branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok && b.Succs[0] != b.Succs[1] {
			if !after.possible[next] || after.isOpen && p.examine(branch, after, state)[next] != Possible {
				return start, &Open{Branch: branch, Holds: next == 0}
			}
		}
		known, state = after.enter(b, min(next, 1)), p.passed.with(state, b, path[i+1])
	}
	return arrival{known, state}, nil
}
