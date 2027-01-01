package errcheck

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// A deferred function literal can use the nil result of a failed call. But a call before the use can end the run because of the error:
//
//	defer func() {
//		must(err) // ends the program if the call failed
//		resp.Body.Close()
//	}()

// failedUse returns the code of instr that panics because the call of a failed, also in a deferred function literal. blocked is true for
// the steps that the function does not take after the failure.
func failedUse(outcomes *outcome.Results, instr ssa.Instruction, a *inspect.Acquisition, blocked func(from, to *ssa.BasicBlock) bool) nilUse {
	return (&failedCall{outcomes, a, blocked}).use(instr)
}

// failedCall is a call that gives a nil result and an error.
type failedCall struct {
	outcomes *outcome.Results
	*inspect.Acquisition
	blocked func(from, to *ssa.BasicBlock) bool
}

func (f *failedCall) use(instr ssa.Instruction) nilUse {
	if use := panicsOnNil(instr, f.Value); use.pos.IsValid() {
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
	literal := closure.Fn.(*ssa.Function)
	mayStop := false
	// stops reports whether instr, which runs before the use, surely prevents it.
	stops := func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if _, isGo := instr.(*ssa.Go); !ok || isGo {
			return false
		}
		surely, possibly := f.stops(call)
		mayStop = mayStop || possibly
		return surely
	}
	for _, inner := range literal.Blocks[0].Instrs {
		use := f.use(inner)
		if !use.pos.IsValid() {
			if _, later := inner.(*ssa.Defer); !later && stops(inner) {
				return nilUse{}
			}
			continue
		}
		// A deferred use in the literal runs after the other code of the literal, also after a panic.
		if use.deferred && engine.AnyInstr(literal, func(other ssa.Instruction) bool {
			return other != inner && engine.MayPrecede(inner, other, nil) && !f.outcomes.Unwinds(other) && stops(other)
		}) {
			return nilUse{}
		}
		use.instr, use.deferred, use.mayStop = instr, true, use.mayStop || mayStop
		return use
	}
	return nilUse{}
}

// stops tells whether a call in a deferred literal ends the run after the failure. If this is not clear, possibly is true.
func (f *failedCall) stops(call ssa.CallInstruction) (surely, possibly bool) {
	if f.outcomes.Ends(call) {
		return true, false
	}
	common := call.Common()
	if !f.outcomes.MayStop(call) && !(common.IsInvoke() && mayStop(common)) {
		return false, false
	}
	args := append(inspect.ArgsOf(common), common.Value)
	if slices.ContainsFunc(args, f.reaches) {
		return f.stopsAlways(inspect.LiteralOf(common.Value)), true
	}
	// A function such as must returns in some run if it gets an error that the failure does not change.
	errs := inspect.StoppingErrors(common.StaticCallee())
	return false, len(errs) == 0 || slices.ContainsFunc(errs, func(i int) bool { return !isFixedBefore(common.Args[i]) })
}

// stopsAlways reports whether each way through fn, which gets the error or the value of the failed call, has a call that possibly ends the
// run. It ignores the ways for an error that is nil, or for a value that is not nil. The code of a different package is not known.
func (f *failedCall) stopsAlways(fn *ssa.Function) bool {
	if fn == nil || len(fn.Blocks) == 0 {
		return true
	}
	succeeds := func(from, to *ssa.BasicBlock) bool {
		fact, ok := inspect.FactAfter(from, to)
		return ok && fact.IsNilCheck() && (fact.Holds && inspect.IsError(fact.X.Type()) || !fact.Holds && types.Identical(fact.X.Type(), f.Value.Type()))
	}
	stops := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && f.outcomes.MayStop(call)
	}
	return !engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		_, returns := instr.(*ssa.Return)
		return returns && inspect.ReachesFromEntry(fn, instr, stops, succeeds)
	})
}

// isFixedBefore reports whether v, a value in a deferred literal, is that of a variable which always gets its only value before the defer
// statement.
func isFixedBefore(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return false
	}
	_, fixed := engine.SoleValueAt(load)
	return fixed
}

// reaches reports whether v, a value in a deferred literal, can come from the error or from the result of the failed call.
func (f *failedCall) reaches(v ssa.Value) bool {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	// stored reports whether the code stores such a value at addr, or in a part of it.
	var stored func(addr ssa.Value) bool
	stored = func(addr ssa.Value) bool {
		return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
			switch x := ref.(type) {
			case *ssa.Store:
				return x.Addr == addr && visit(x.Val) && f.remains(x)
			case *ssa.FieldAddr:
				return stored(x)
			case *ssa.IndexAddr:
				return stored(x)
			}
			return false
		})
	}
	visit = func(v ssa.Value) bool {
		return inspect.DependsOn(v, func(part ssa.Value) bool {
			if part == f.Value || part == f.Err {
				return true
			}
			variable, ok := engine.Variable(part)
			if _, isAlloc := variable.(*ssa.Alloc); !ok || !isAlloc || seen[variable] {
				return false
			}
			seen[variable] = true
			return stored(variable)
		})
	}
	return visit(v)
}

// remains reports whether the variable of store can still have its value when the function ends after the failure.
func (f *failedCall) remains(store *ssa.Store) bool {
	if store.Parent() != f.Value.Parent() {
		return true
	}
	replaces := func(instr ssa.Instruction) bool {
		other, ok := instr.(*ssa.Store)
		return ok && other.Addr == store.Addr && !comesFrom(other.Val, store.Addr) && !comesFrom(other.Val, store.Val)
	}
	return engine.AnyInstr(store.Parent(), func(instr ssa.Instruction) bool {
		switch instr.(type) {
		case *ssa.Return, *ssa.Panic:
			return engine.Reaches(store, instr, replaces, f.blocked)
		}
		return false
	})
}
