package races

import (
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// markCertain marks each element of items whose instruction depends on program
// state in-place, memoizing dependsOnState per basic block using a stack bitset
// for blocks with index < 256. Every instruction returned by at must belong to
// the same function.
func markCertain[T any](items []T, at func(*T) ssa.Instruction, setUncertain func(*T, bool), stable func(ssa.Value) bool) {
	if len(items) == 0 {
		return
	}
	var seenBits, depBits [4]uint64
	var blockDep map[*ssa.BasicBlock]bool
	var lastB *ssa.BasicBlock
	var lastDep bool
	for i := range items {
		instr := at(&items[i])
		b := instr.Block()
		var dep bool
		if b.Index == 0 {
			// go/ssa guarantees the entry block has no predecessors, so it
			// cannot have any controlling branch guards.
			dep = false
		} else if b == lastB {
			dep = lastDep
		} else if idx := uint(b.Index); idx < 256 {
			w, bit := idx>>6, uint64(1)<<(idx&63)
			if seenBits[w]&bit != 0 {
				dep = depBits[w]&bit != 0
			} else {
				dep = dependsOnState(instr, stable)
				seenBits[w] |= bit
				if dep {
					depBits[w] |= bit
				}
			}
			lastB, lastDep = b, dep
		} else {
			if blockDep == nil {
				blockDep = make(map[*ssa.BasicBlock]bool, 4)
			}
			var ok bool
			dep, ok = blockDep[b]
			if !ok {
				dep = dependsOnState(instr, stable)
				blockDep[b] = dep
			}
			lastB, lastDep = b, dep
		}
		if dep {
			setUncertain(&items[i], true)
		}
	}
}

// markCertainAccesses lazily marks each element of s.accesses whose instruction
// depends on program state. Callers should skip entries with a.uncertain.
func (c *checker) markCertainAccesses(s *summary) {
	if !s.certainAccDone {
		s.certainAccDone = true
		markCertain(s.accesses,
			func(a *access) ssa.Instruction { return a.at },
			func(a *access, v bool) { a.uncertain = v },
			c.stable)
	}
}

// markCertainSpawns lazily marks each element of s.spawns whose instruction
// depends on program state, as in
//
//	if s.closed { return }
//	s.closed = true
//	go s.shutdown()
//
// Callers should skip entries with g.uncertain.
func (c *checker) markCertainSpawns(s *summary) {
	if !s.certainSpwDone {
		s.certainSpwDone = true
		markCertain(s.spawns,
			func(g *spawn) ssa.Instruction { return g.at },
			func(g *spawn, v bool) { g.uncertain = v },
			c.stable)
	}
}

func (c *checker) maySpawnInFunc(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Go:
		return true
	case *ssa.Call:
		if _, isBuiltin := x.Call.Value.(*ssa.Builtin); isBuiltin {
			return false
		}
		if _, ok := groupFunc(x); ok {
			return true
		}
		if c.afterFunc(x) != nil {
			return true
		}
		if _, ok := runParallelFunc(x); ok {
			return true
		}
		if _, _, ok := c.httpHandlerFunc(x); ok {
			return true
		}
		if c.foreignHasSpawns(x) {
			return true
		}
		if callee := c.callee(x); callee != nil {
			return c.starterFns[callee]
		}
		if callee := x.Call.StaticCallee(); callee != nil && callee.Object() != nil && callee.Object().Pkg() != nil {
			if isPurePackage(callee.Object().Pkg().Path()) {
				return false
			}
		}
		return true
	}
	return false
}

// alwaysRuns reports whether instr runs on every returning path of s.
func (s *summary) alwaysRuns(instr ssa.Instruction) bool {
	rets := s.returns()
	if len(rets) == 0 {
		return false
	}
	for _, ret := range rets {
		if !engine.Dominates(instr, ret) {
			return false
		}
	}
	return true
}
