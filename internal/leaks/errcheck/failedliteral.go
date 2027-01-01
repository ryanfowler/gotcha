package errcheck

import (
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/outcome"
)

// failedUse returns the code of instr that panics if v, the result of a failed call, is nil, also in a deferred function literal. A literal
// has no such code if a call before it possibly ends the run, because the call can know about the failure:
//
//	defer func() {
//		must(err) // ends the program if the call failed
//		resp.Body.Close()
//	}()
func failedUse(outcomes *outcome.Results, instr ssa.Instruction, v ssa.Value) nilUse {
	if use := panicsOnNil(instr, v); use.pos.IsValid() {
		return use
	}
	deferred, ok := instr.(*ssa.Defer)
	if !ok {
		return nilUse{}
	}
	closure, ok := deferred.Call.Value.(*ssa.MakeClosure)
	if !ok {
		return nilUse{}
	}
	stops := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && (outcomes.MayStop(call) || call.Call.IsInvoke() && mayStop(&call.Call))
	}
	for _, inner := range closure.Fn.(*ssa.Function).Blocks[0].Instrs {
		use := failedUse(outcomes, inner, v)
		switch {
		case !use.pos.IsValid():
			if stops(inner) {
				return nilUse{}
			}
			continue
		case use.deferred && outcomes.MayExitAfter(inner, nil):
			continue // a later use in the literal can still run
		}
		use.instr, use.deferred = instr, true
		return use
	}
	return nilUse{}
}
