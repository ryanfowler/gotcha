package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file answers one question: does a run that goes through certain calls get to an instruction? The code of a function has a use, but
// possibly only for a different call:
//
//	s.flush(true) // stops at the panic
//
//	func (s *store) flush(locked bool) {
//		if locked {
//			panic("the lock is held")
//		}
//		s.mu.Lock()

// Through tells if a run that does the first step of way also gets to the last one. Each step before the last one is a call, and it runs the
// function of the step after it, possibly through a function that gets this function, as sync.Once.Do does. The caller must know that a run gets to
// the first step. The results are the same as for Together.
func (r *Results) Through(way ...ssa.Instruction) (assumptions []string, possible bool) {
	open, possible := r.through(way, 0)
	return r.assumptionsFor(open), possible
}

// maxThroughCallers is the number of calls before the first step of Through for which the search looks.
const maxThroughCallers = 2

// through is Through for a way with the number callers of calls that the search added.
func (r *Results) through(way []ssa.Instruction, callers int) (open *Open, possible bool) {
	calls := r.startOf(way[0].Parent())
	for i, step := range way[1:] {
		fn := step.Parent()
		// The state can change between a defer statement and its call, so a deferred call tells nothing about the values.
		if call, ok := way[i].(*ssa.Call); ok {
			calls = r.stackOf(stack{call, fn, calls})
		} else {
			calls = nil
		}
		s := r.sourcesFor(fn)
		s.calls, s.now = calls, calls
		needed, found := s.wayInto(nil, step, nil, nil)
		if found && needed == nil {
			needed, found = s.passesStops(step)
		}
		if !found {
			if needed = r.otherBuild(step); needed == nil {
				return nil, false
			}
		}
		if open == nil {
			open = needed
		}
	}
	if open == nil || callers == maxThroughCallers {
		return open, true
	}
	// The values can be right for only some calls of the first function. One such call is sufficient.
	before, _ := r.prog.CallsOf(way[0].Parent())
	for _, call := range before {
		if _, ok := call.(*ssa.Call); !ok || slices.Contains(way, ssa.Instruction(call)) {
			continue
		}
		if conflict, runs := r.runTo(call); !runs || conflict != nil || r.noRunTo(call) != nil {
			continue
		}
		if needed, found := r.through(append([]ssa.Instruction{call}, way...), callers+1); found && needed == nil {
			return nil, true
		}
	}
	return open, true
}

// passesStops tells if a run with the calls of s gets past each condition before to that else stops it, as WayTo does. A walk does not ask this: a
// function that always stops has no use, so some run of it gets past the condition. It is possibly a run with different calls.
func (s *sources) passesStops(to ssa.Instruction) (open *Open, possible bool) {
	for b := to.Block().Idom(); b != nil; b = b.Idom() {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		info := s.r.fullBranchOf(branch)
		if info.stopsAt < 0 || !info.alwaysAsked {
			continue
		}
		cond, _ := engine.PeelNot(branch.Cond, true)
		if test, isTest := errorTestOf(cond); isTest {
			if call := callOf(engine.LastValue(test.err)); call != nil && !s.isOwnCall(call) {
				continue // the walk knows if a function of another package can succeed
			}
		}
		passes := info.stopsAt == 1
		switch s.condition(&relations{}, branch.Cond, passes, "").can {
		case Impossible:
			return nil, false
		case Unclear:
			open = &Open{Branch: branch, Holds: passes}
		}
	}
	return open, true
}
