package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file is about code that no run gets to, although the code has a use:
//
//	open(nil, false)
//
//	func open(names []string, all bool) {
//		if all {
//			// no run gets here
//		}
//		for _, name := range names {
//			// no run gets here
//
// A search for the rest of a way starts in the middle of a function, and does not see this. Thus each search with a sure answer asks it.

// noRunTo returns a condition because of which no run gets to instr, or nil. An unclear condition is no reason: the author wrote the code for
// some run.
func (r *Results) noRunTo(instr ssa.Instruction) *Open {
	if open := r.neverAbove(instr, Impossible); open != nil {
		return open
	}
	return r.deadBy(instr, nil)
}

// deadBy is noRunTo for the values that the conditions need. through has the calls that lead to instr.
func (r *Results) deadBy(instr ssa.Instruction, through []ssa.CallInstruction) *Open {
	if open := r.deadInside(instr.Block()); open != nil {
		return open
	}
	return r.deadCalls(instr.Parent(), through)
}

// deadInside is deadBy for the conditions of the function of b.
func (r *Results) deadInside(b *ssa.BasicBlock) (open *Open) {
	if b.Index == 0 {
		return nil
	}
	if known, ok := r.dead.Load(b); ok {
		return known.(*Open)
	}
	s := r.sourcesFor(b.Parent())
	isDead := func(b *ssa.BasicBlock) bool {
		can, _ := s.getsTo(b)
		return can == Impossible
	}
	if isDead(b) {
		engine.VisitConditions(b.Instrs[0], func(branch *ssa.If, holds bool) bool {
			open = &Open{Branch: branch, Holds: holds}
			return isDead(branch.Block())
		})
	}
	r.dead.Store(b, open)
	return open
}

// deadCalls is deadBy for the start of fn: no run gets to a call of it.
func (r *Results) deadCalls(fn *ssa.Function, through []ssa.CallInstruction) (open *Open) {
	calls, known := r.prog.CallsOf(fn)
	if !known || len(through) == maxChain {
		return nil
	}
	for _, call := range calls {
		if call.Parent() == fn || slices.Contains(through, call) {
			continue // a different call starts the recursion
		}
		if open = r.deadBy(call, append(slices.Clip(through), call)); open == nil {
			return nil
		}
	}
	return open
}
