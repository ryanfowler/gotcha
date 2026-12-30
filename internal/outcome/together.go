package outcome

import (
	"cmp"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// Together tells if one run does all the steps, which are instructions of one function. possible is false if no run does.
// Otherwise, assumptions tells which condition possibly prevents this, or is empty if a run surely does all the steps.
//
// The steps are in the order of the run, but the second step can also come before the first one, as a defer statement can. The
// code of the step that comes first has a use, so a run of it exists, except if a condition around it, or around the calls of the function,
// is always false, or if two conditions around it possibly exclude each other. Other conditions around this step are not open. This is also
// the question for only one step.
//
// A finding must use possible: without a run, there is no assumption either.
func (r *Results) Together(steps ...ssa.Instruction) (assumptions []string, possible bool) {
	var conflict *Open
	for _, step := range steps {
		open, runs := r.runTo(step, nil)
		if !runs {
			return nil, false
		}
		conflict = cmp.Or(conflict, open)
	}
	steps = slices.Compact(slices.Clone(steps))
	var open *Open
	if len(steps) == 1 {
		open = r.noRunTo(steps[0])
	} else if open, possible = r.inOrder(steps); !possible {
		steps[0], steps[1] = steps[1], steps[0]
		if open, possible = r.inOrder(steps); !possible {
			return nil, false
		}
	}
	return r.assumptionsFor(cmp.Or(open, conflict)), true
}

// assumptionsFor returns the assumption of a finding that needs the step open, or nil if open is nil.
func (r *Results) assumptionsFor(open *Open) []string {
	if open == nil {
		return nil
	}
	return []string{Doubt(r.pass.Fset, open)}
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
	return r.assumptionsFor(open), found
}
