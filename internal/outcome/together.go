package outcome

import (
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Together tells if one run does all the steps, which are instructions of one function. possible is false if no run does.
// Otherwise, assumptions tells which condition possibly prevents this, or is empty if a run surely does all the steps.
//
// The steps are in the order of the run. If there are only two, the order can also be the other one. The code of the first
// step has a use, so a run of it exists. Thus the conditions around this step are not open.
func (r *Results) Together(steps ...ssa.Instruction) (assumptions []string, possible bool) {
	var all []Condition
	for i, step := range steps {
		engine.Conditions(step, func(branch *ssa.If, holds bool) {
			all = append(all, Condition{branch.Cond, holds})
		})
		if i == 0 || step == steps[i-1] {
			continue
		}
		open, holds, found := r.WayTo(steps[i-1], step, nil)
		if !found && len(steps) == 2 {
			open, holds, found = r.WayTo(step, steps[i-1], nil)
		}
		if !found {
			return nil, false
		}
		if open != nil && len(assumptions) == 0 {
			assumptions = []string{Doubt(r.pass.Fset, open, holds)}
		}
	}
	return assumptions, !r.Contradict(all)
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
