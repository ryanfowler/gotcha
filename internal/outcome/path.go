package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file has the fast search for a run that gets to a block. A complete walk examines the combinations of the conditions. This search first
// examines the conditions alone, and selects one short path. Then it follows the path with all that the run knows.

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
		why = briefSearch
	}
	m := s.r.memoryOf(fn, why)
	defer s.r.keepMemory(m)
	p := &passage{s: s, memory: m, passed: s.relatedOf(fn), steps: make(map[int][2]Possibility)}
	p.empty = (&draft{memory: m}).finish()
	p.leads = leading(fn, func(b *ssa.BasicBlock) bool { return b == to })
	path := p.path(fn.Blocks[0], to, Possible)
	if path == nil {
		if path = p.path(fn.Blocks[0], to, Unclear); path == nil {
			return Impossible, nil
		}
	}
	if open = p.follow(path); open != nil {
		return Unclear, open
	}
	return Possible, nil
}

// maxPaths is the number of paths for which the search examines the conditions.
const maxPaths = 32

// path returns the shortest path whose steps are all at least as possible as least, or nil. An answer about a condition can need much time. Thus
// path examines only the conditions of the shortest path, and then looks for a path without the steps that are not possible.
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
		if p.memory.branches {
			can = p.examine(branch, p.memory.endingOf(p.empty, b), "")
		} else {
			can = [2]Possibility{Unclear, Unclear}
		}
		for i := range can {
			if engine.NeverTaken(b, i) || i == p.s.r.branchOf(branch).never {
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

// follow returns the first step of the path that possibly no run takes, or nil.
func (p *passage) follow(path []*ssa.BasicBlock) *Open {
	stops := p.s.r.StopsAfter(path[0], path[len(path)-1])
	known, state := p.empty, ""
	for i, b := range path[:len(path)-1] {
		if at := slices.IndexFunc(b.Instrs, stops); at >= 0 {
			return &Open{Call: b.Instrs[at].(ssa.CallInstruction)}
		}
		next := slices.Index(b.Succs, path[i+1])
		if !p.memory.branches {
			continue // no step of the path has a condition
		}
		after := p.memory.endingOf(known, b)
		if branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok && b.Succs[0] != b.Succs[1] {
			if !after.possible[next] || after.isOpen && p.examine(branch, after, state)[next] != Possible {
				return &Open{Branch: branch, Holds: next == 0}
			}
		}
		known, state = after.enter(b, min(next, 1)), p.passed.with(state, b, path[i+1])
	}
	return nil
}
