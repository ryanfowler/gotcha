package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Together tells if one run does all the steps, which are instructions of one function. possible is false if no run does.
// Otherwise, assumptions tells which condition possibly prevents this, or is empty if a run surely does all the steps.
//
// The steps are in the order of the run, but the second step can also come before the first one, as a defer statement can. The
// code of the step that comes first has a use, so a run of it exists. Thus the conditions around this step are not open.
func (r *Results) Together(steps ...ssa.Instruction) (assumptions []string, possible bool) {
	var all []Condition
	for _, step := range steps {
		engine.Conditions(step, func(branch *ssa.If, holds bool) {
			all = append(all, Condition{branch.Cond, holds})
		})
	}
	if r.Contradict(all) {
		return nil, false
	}
	assumptions, possible = r.inOrder(steps)
	if !possible && len(steps) > 1 {
		steps = slices.Clone(steps)
		steps[0], steps[1] = steps[1], steps[0]
		assumptions, possible = r.inOrder(steps)
	}
	return assumptions, possible
}

// inOrder is Together for steps in a fixed order.
func (r *Results) inOrder(steps []ssa.Instruction) (assumptions []string, possible bool) {
	for i := 1; i < len(steps); i++ {
		if steps[i] == steps[i-1] {
			continue
		}
		open, holds, found := r.WayTo(steps[i-1], steps[i], nil)
		if !found {
			return nil, false
		}
		if open != nil && len(assumptions) == 0 {
			assumptions = []string{Doubt(r.pass.Fset, open, holds)}
		}
	}
	return assumptions, true
}

// Again is Together for a step in a loop and the same step in a later iteration, without an instruction between them for
// which stop is true.
func (r *Results) Again(step ssa.Instruction, stop func(ssa.Instruction) bool) (assumptions []string, possible bool) {
	w := r.after(step)
	w.end = func(instr ssa.Instruction) bool { return instr == step }
	w.stop = stop
	open, holds, found := r.find(w, step)
	if open != nil {
		assumptions = []string{Doubt(r.pass.Fset, open, holds)}
	}
	return assumptions, found
}
