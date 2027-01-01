package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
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
	open, possible := r.WayThrough(way...)
	return r.assumptionsFor(open), possible
}

// WayThrough is Through, but returns the step that possibly no run takes, or nil.
func (r *Results) WayThrough(way ...ssa.Instruction) (open *Open, possible bool) {
	return r.through(way, 0)
}

// maxThroughCallers is the number of calls before the first step of Through for which the search looks.
const maxThroughCallers = 2

// through is Through for a way with the number callers of calls that the search added.
func (r *Results) through(way []ssa.Instruction, callers int) (open *Open, possible bool) {
	calls := r.startOf(way[0].Parent())
	for i, step := range way[1:] {
		fn := step.Parent()
		calls = r.stackOf(stack{way[i].(ssa.CallInstruction), fn, calls})
		s := r.sourcesFor(fn)
		s.calls, s.now = calls, calls
		needed, found := s.getsPast(step)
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

// getsPast is wayInto from the start of the function, for a run with the calls of s. It also examines each condition before to that else stops the
// run. A walk does not ask this: a function that always stops has no use, so some run of it gets past the condition. It is possibly a run with
// different calls.
func (s *sources) getsPast(to ssa.Instruction) (open *Open, possible bool) {
	if open, possible = s.wayInto(nil, to, nil, nil); open != nil || !possible {
		return open, possible
	}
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
	for b := to.Block(); b != nil; b = b.Idom() {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && instr != to && engine.Dominates(call, to) {
				switch can, aboutArgument := s.returnsFrom(call); {
				case can == Impossible:
					return nil, false
				case can == Unclear && aboutArgument:
					open = &Open{Call: call}
				}
			}
		}
	}
	return open, true
}

// returnsFrom tells if the call of a function of the package returns in this run, as for check(locked). aboutArgument tells that the function
// possibly stops because of a parameter of the caller. An unclear answer for a different reason is no doubt: the code after the call has a use.
func (s *sources) returnsFrom(call *ssa.Call) (can Possibility, aboutArgument bool) {
	callee := call.Call.StaticCallee()
	stop := s.r.stops[callee]
	if stop == nil || len(callee.Blocks) == 0 || callee.Recover != nil {
		return Possible, false
	}
	aboutArgument = slices.ContainsFunc(stop.Only, func(c facts.StopCondition) bool { return parameterOf(call.Parent(), call.Call.Args[c.Param]) >= 0 })
	calls, ok := s.enter(call, callee)
	if !ok {
		return Unclear, aboutArgument
	}
	inner := s.r.sourcesFor(callee)
	inner.calls, inner.now = calls, calls
	for _, ret := range returnsOf(callee) {
		if open, found := inner.getsPast(ret); found && open == nil {
			return Possible, aboutArgument
		} else if found {
			can = Unclear
		}
	}
	return can, aboutArgument
}
