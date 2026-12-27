package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"
)

// Together tells if one run does all the steps, which are instructions of one function. possible is false if no run does.
// Otherwise, assumptions tells which condition possibly prevents this, or is empty if a run surely does all the steps.
//
// The steps are in the order of the run, but the second step can also come before the first one, as a defer statement can. The
// code of the step that comes first has a use, so a run of it exists. Thus the conditions around this step are not open.
func (r *Results) Together(steps ...ssa.Instruction) (assumptions []string, possible bool) {
	steps = slices.Compact(slices.Clone(steps))
	if len(steps) < 2 {
		return nil, true
	}
	open, possible := r.inOrder(steps)
	if !possible {
		steps[0], steps[1] = steps[1], steps[0]
		open, possible = r.inOrder(steps)
	}
	if open != nil {
		assumptions = []string{Doubt(r.pass.Fset, open)}
	}
	return assumptions, possible
}

// inOrder is Together for steps in a fixed order.
func (r *Results) inOrder(steps []ssa.Instruction) (open *Open, possible bool) {
	last := steps[len(steps)-1]
	return r.search(Way{Start: After(steps[0]), Through: steps[1 : len(steps)-1]}, func(instr ssa.Instruction) bool { return instr == last })
}

// Again is Together for a step in a loop and the same step in a later iteration, without an instruction between them for
// which stop is true.
func (r *Results) Again(step ssa.Instruction, stop func(ssa.Instruction) bool) (assumptions []string, possible bool) {
	open, found := r.WayPast(step, step, stop, nil)
	if open != nil {
		assumptions = []string{Doubt(r.pass.Fset, open)}
	}
	return assumptions, found
}
