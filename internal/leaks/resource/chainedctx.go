package resource

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds a loop that makes each context from the context of the iteration before:
//
//	for _, job := range jobs {
//		ctx, cancel = context.WithTimeout(ctx, time.Second) // := is correct
//		run(ctx, job)
//		cancel() // also ends the contexts of all later iterations
//	}

// makesTimeLimit and makesCancel match the functions that make a context which can end before its parent.
var (
	makesTimeLimit = inspect.NewFuncSet(map[string]string{"context": "WithTimeout WithTimeoutCause WithDeadline WithDeadlineCause"})
	makesCancel    = inspect.NewFuncSet(map[string]string{"context": "WithCancel WithCancelCause"})
)

// CheckChainedContexts reports the calls that make such a context, if the loop also uses the context. If only code
// after the loop uses it, the author wants a context with all the limits.
func CheckChainedContexts(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				made, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				callee := inspect.CalleeOf(&made.Call)
				if callee == nil {
					continue
				}
				limited := makesTimeLimit.HasFunc(callee)
				if !limited && !makesCancel.HasFunc(callee) {
					continue
				}
				if variable := capturedParent(made); variable != nil {
					checkCapturedContext(c, fn, made, variable, limited)
					continue
				}
				canceled := cancelInLoop(made)
				if canceled == nil && !limited {
					continue
				}
				if use := chainedUse(made); use != nil {
					reportChainedContext(c, fn, made, use, canceled)
				}
			}
		}
	}
}

// capturedParent returns the variable of the enclosing function that has the parent of the context from made, if the
// function literal assigns the new context to the same variable:
//
//	retry(func() error {
//		ctx, cancel = context.WithTimeout(ctx, time.Second)
//		defer cancel()
//		return run(ctx)
//	})
func capturedParent(made *ssa.Call) *ssa.FreeVar {
	parent, ok := made.Call.Args[0].(*ssa.UnOp)
	if !ok {
		return nil
	}
	variable, ok := parent.X.(*ssa.FreeVar)
	if !ok {
		return nil
	}
	assigned := false
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok {
			if result, ok := store.Val.(*ssa.Extract); !ok || result.Tuple != made {
				return nil // the code can also reset the variable
			}
			assigned = true
		}
	}
	if !assigned {
		return nil
	}
	return variable
}

// checkCapturedContext reports made, if the enclosing function runs the function literal fn again with the context that
// the last run assigned to variable. A loop that starts goroutines is a data race, which a different rule reports.
func checkCapturedContext(c *inspect.Checker, fn *ssa.Function, made *ssa.Call, variable *ssa.FreeVar, limited bool) {
	if c.RetryOf(fn) == nil && !callsAgain(fn, variable) {
		return
	}
	var canceled ssa.Instruction
	followResult(made, 1, func(v ssa.Value, use ssa.Instruction) {
		if call, ok := use.(ssa.CallInstruction); ok && call.Common().Value == v {
			canceled = call
		}
	})
	if canceled == nil && !limited {
		return
	}
	for _, ref := range *variable.Referrers() {
		if load, ok := ref.(*ssa.UnOp); ok && engine.Reaches(made, load, inspect.Never, nil) {
			reportChainedContext(c, fn, made, load, canceled)
			return
		}
	}
}

// callsAgain reports whether a loop calls the function literal fn again, and does not give the variable a new value
// between the calls.
func callsAgain(fn *ssa.Function, variable *ssa.FreeVar) bool {
	outer, ok := engine.CapturedValue(variable)
	if !ok {
		return false
	}
	replaced := func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && store.Addr == outer || instr == inspect.CreationOf(outer)
	}
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			literal, ok := instr.(*ssa.MakeClosure)
			if !ok || literal.Fn != fn {
				continue
			}
			call, ok := soleCallOrDeferOfClosure(literal).(*ssa.Call)
			if ok && engine.Reaches(call, call, replaced, nil) {
				return true
			}
		}
	}
	return false
}

// cancelInLoop returns the call of the cancel function after which made can run again, or nil.
func cancelInLoop(made *ssa.Call) (canceled ssa.Instruction) {
	followResult(made, 1, func(v ssa.Value, use ssa.Instruction) {
		if call, ok := use.(*ssa.Call); ok && call.Call.Value == v && engine.Reaches(call, made, inspect.Never, nil) {
			canceled = call
		}
	})
	return canceled
}

// chainedUse returns a call in the loop that uses the context from made, if this context is also the parent for the
// next run of made. Otherwise, it returns nil.
func chainedUse(made *ssa.Call) (use ssa.Instruction) {
	chained := false
	followResult(made, 0, func(v ssa.Value, instr ssa.Instruction) {
		call, ok := instr.(ssa.CallInstruction)
		switch {
		case !ok || call.Common().Value != v && !slices.Contains(call.Common().Args, v):
		case instr == made:
			chained = true
		case use == nil && engine.Reaches(call, made, inspect.Never, nil):
			use = call
		}
	})
	if !chained {
		return nil
	}
	return use
}

// followResult calls visit for each instruction that uses the result i of made, also through local variables. v is the
// value that stands for the result there.
func followResult(made *ssa.Call, i int, visit func(v ssa.Value, use ssa.Instruction)) {
	seen := map[ssa.Value]bool{}
	for work := inspect.ResultsOf(made, i); len(work) > 0; work = work[1:] {
		v := work[0]
		if seen[v] {
			continue
		}
		seen[v] = true
		for _, use := range *v.Referrers() {
			switch x := use.(type) {
			case *ssa.Phi:
				work = append(work, x)
			case *ssa.Store:
				if x.Val == v {
					work = append(work, loadsAfter(x)...)
				}
			default:
				visit(v, use)
			}
		}
	}
}

// loadsAfter returns the instructions that can read the value which the store gives to a local variable.
func loadsAfter(store *ssa.Store) (loads []ssa.Value) {
	variable, ok := store.Addr.(*ssa.Alloc)
	if !ok {
		return nil
	}
	replaced := func(instr ssa.Instruction) bool {
		other, ok := instr.(*ssa.Store)
		return ok && other.Addr == variable || instr == variable
	}
	for _, ref := range *variable.Referrers() {
		if load, ok := ref.(*ssa.UnOp); ok && engine.Reaches(store, load, replaced, nil) {
			loads = append(loads, load)
		}
	}
	return loads
}

func reportChainedContext(c *inspect.Checker, fn *ssa.Function, made *ssa.Call, use, canceled ssa.Instruction) {
	why := "the time limit of the first iteration also ends the contexts of all later iterations"
	evidence := []report.Evidence{
		{Pos: made.Pos(), Label: "the parent is the context of the iteration before", Kind: report.StepConflict},
		{Pos: engine.PosOf(use), Label: "this call fails if a context of an earlier iteration ended"},
	}
	if canceled != nil {
		why = "the cancel function at " + c.At(canceled.Pos()) + " also ends the contexts of all later iterations"
		evidence = append(evidence, report.Evidence{Pos: canceled.Pos(), Label: "this ends the context, and thus all contexts that come from it"})
	}
	c.Emit(fn, report.RuleChainedContext, made.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"each iteration makes its context from the context of the iteration before",
		why+", because the loop assigns the new context to the variable of the parent; use a new variable in the loop, for example with :=",
		evidence)
}
