package outcome

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells if a variable that a function literal assigns can still have its earlier value:
//
//	var found bool
//	walk(list, func(name string) { found = true })
//	if !found {
//
// The code after the condition runs only if walk does not call the literal in each run.

// startValue looks for runs in which a variable has a value from before the function literals that assign it. replaces reports whether a
// value that the code assigns in the block b is surely not the necessary one.
type startValue struct {
	replaces func(value ssa.Value, b *ssa.BasicBlock) bool
}

// assignments are the instructions of one function that change a variable.
type assignments struct {
	kept     []*ssa.Store             // they give the variable a value that is possibly the necessary one
	surely   map[ssa.Instruction]bool // after them, the variable has a different value
	possibly map[ssa.Instruction]bool // gotcha does not know if they change the variable
	calls    []*ssa.Call              // the part of surely that runs a function literal
	deferred bool                     // a deferred literal changes the variable at the end of the function
}

func (a *assignments) replace(instr ssa.Instruction) bool { return a.surely[instr] }
func (a *assignments) canReplace(instr ssa.Instruction) bool {
	return a.surely[instr] || a.possibly[instr]
}

// of returns the assignments to variable, which is the variable itself or a captured one, in its function. known is false if other code can
// have the address, or if a function literal gives the variable a value that is possibly the necessary one.
func (s startValue) of(variable ssa.Value) (all assignments, known bool) {
	all = assignments{surely: make(map[ssa.Instruction]bool), possibly: make(map[ssa.Instruction]bool)}
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
		case *ssa.Store:
			switch {
			case x.Addr != variable:
				return all, false
			case engine.IsSelfStore(x):
			case s.replaces(x.Val, x.Block()):
				all.surely[x] = true
			default:
				all.kept = append(all.kept, x)
			}
		case *ssa.MakeClosure:
			captured := x.Fn.(*ssa.Function).FreeVars[slices.Index(x.Bindings, variable)]
			inner, ok := s.of(captured)
			if !ok || len(inner.kept) > 0 {
				return all, false
			}
			if len(inner.surely)+len(inner.possibly) == 0 {
				continue
			}
			isSure := every(captured.Parent().Blocks, func(b *ssa.BasicBlock) bool {
				end, returns := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
				return !returns || b == captured.Parent().Recover || !fromStart(captured.Parent(), end, inner.replace)
			})
			for _, use := range *x.Referrers() {
				call, isCall := use.(*ssa.Call)
				isDirect := isCall && call.Call.Value == x
				switch deferred, ok := use.(*ssa.Defer); {
				case ok && deferred.Call.Value == x:
					all.deferred = true
					for _, end := range deferredRuns(use.Parent()) {
						all.possibly[end] = true
					}
				case isSure && isCall && (isDirect || runsArgument(call, slices.Index(call.Call.Args, ssa.Value(x)))):
					all.surely[use] = true
					all.calls = append(all.calls, call)
				case !isDirect || len(inner.possibly) > 0:
					all.possibly[use] = true
				}
			}
		default:
			return all, false
		}
	}
	return all, true
}

// at tells if the variable can have such a value at the instruction at. Unclear means that gotcha does not know if a literal always runs
// before. The answer is Possible if the search does not know all assignments.
func (s startValue) at(variable ssa.Value, at ssa.Instruction) Possibility {
	all, known := s.of(variable)
	if !known {
		return Possible
	}
	can := Impossible
	// The end of a loop whose body runs a literal. A loop such as for range 3 always has an iteration.
	skips := func(from, to *ssa.BasicBlock) bool {
		if len(from.Succs) != 2 || leadsTo(to, from) {
			return false
		}
		body := from.Succs[0]
		if body == to {
			body = from.Succs[1]
		}
		return (leadsTo(body, from) || body.Comment == "rangeint.body") &&
			slices.ContainsFunc(all.calls, func(call *ssa.Call) bool { return body.Dominates(call.Block()) })
	}
	after := func(start ssa.Instruction) {
		if engine.Reaches(start, at, all.canReplace, skips) {
			can = Possible
		} else if engine.Reaches(start, at, all.replace, nil) {
			can = max(can, Unclear)
		}
	}
	for _, store := range all.kept {
		after(store)
	}
	switch x := variable.(type) {
	case *ssa.Alloc:
		if zero := zeroValue(engine.Deref(x.Type())); zero == nil || !s.replaces(zero, x.Block()) {
			after(x)
		}
	case *ssa.FreeVar:
		if can < Possible && fromStart(x.Parent(), at, all.replace) {
			before := s.before(x)
			if !fromStart(x.Parent(), at, all.canReplace) {
				before = min(before, Unclear)
			}
			can = max(can, before)
		}
	}
	return can
}

// before is at for the start of the function literal that captures the variable.
func (s startValue) before(captured *ssa.FreeVar) Possibility {
	literal := engine.ClosureOf(captured.Parent())
	outer, ok := engine.CapturedValue(captured)
	if literal == nil || !ok {
		return Possible
	}
	all, known := s.of(outer)
	if !known {
		return Possible
	}
	can := Impossible
	for _, use := range *literal.Referrers() {
		switch x := use.(type) {
		case *ssa.DebugRef:
			continue
		case *ssa.Call:
			if x.Call.Value == literal {
				can = max(can, s.at(outer, use))
				continue
			}
		case *ssa.Defer:
			if x.Call.Value == literal {
				for _, end := range deferredRuns(use.Parent()) {
					now := s.at(outer, end)
					if all.deferred {
						now = min(now, Unclear) // possibly, the other literal runs first
					}
					can = max(can, now)
				}
				continue
			}
		}
		// The literal can also run after the next assignments.
		follows := func(change ssa.Instruction) bool {
			return engine.Reaches(use, change, func(ssa.Instruction) bool { return false }, nil)
		}
		now := s.at(outer, use)
		if slices.ContainsFunc(all.kept, func(store *ssa.Store) bool { return follows(store) }) {
			now = Possible
		} else if now == Possible && engine.AnyInstr(use.Parent(), func(instr ssa.Instruction) bool { return all.canReplace(instr) && follows(instr) }) {
			now = Unclear
		}
		can = max(can, now)
	}
	return can
}

// deferredRuns returns the instructions of fn that run its deferred calls.
func deferredRuns(fn *ssa.Function) (all []ssa.Instruction) {
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if _, ok := instr.(*ssa.RunDefers); ok {
			all = append(all, instr)
		}
		return false
	})
	return all
}

// fromStart reports whether a path leads from the start of fn to the instruction to, without an instruction for which stop returns true.
func fromStart(fn *ssa.Function, to ssa.Instruction, stop func(ssa.Instruction) bool) bool {
	first := fn.Blocks[0].Instrs[0]
	return first == to || !stop(first) && engine.Reaches(first, to, stop, nil)
}

// isLocalLoad reports whether v loads a local variable, which a function literal possibly captures.
func isLocalLoad(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	switch load.X.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
		return true
	}
	return false
}

// startAround returns a condition around instr that is true only if a variable keeps its value from before a function literal that possibly
// always runs, or nil.
func (r *Results) startAround(instr ssa.Instruction) (open *Open) {
	engine.VisitConditions(instr, func(branch *ssa.If, holds bool) bool {
		isStart := false
		if test, isFirst, ok := nilTest(branch); ok {
			if load, ok := test.err.(*ssa.UnOp); ok && holds == isFirst && isLocalLoad(load) {
				isStart = startValue{r.failures.neverNil}.at(load.X, load) == Unclear
			}
		} else {
			isStart = r.newSources().condition(&relations{}, branch.Cond, holds, "").isStart
		}
		if isStart {
			open = &Open{Branch: branch, Holds: holds}
		}
		return !isStart
	})
	return open
}
