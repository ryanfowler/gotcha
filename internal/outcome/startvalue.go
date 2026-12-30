package outcome

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// maxLiterals is the number of function literals that one search examines. With more of them, a literal possibly assigns the variable.
const maxLiterals = 16

// startAt tells if load can get the value that a variable has before a function literal assigns it:
//
//	var found bool
//	walk(list, func(name string) { found = true })
//	if !found { // only if walk does not always call the literal
//
// It is Impossible if a literal surely assigns the variable before, and Unclear if a literal possibly does. It is Possible if no literal does
// this, or if the search does not know the values of the variable. replaces reports whether the value v, which the code assigns in the block
// b, is surely not the necessary one.
func startAt(load *ssa.UnOp, replaces func(v ssa.Value, b *ssa.BasicBlock) bool) Possibility {
	variable, _ := engine.Variable(load.X)
	made, ok := variable.(*ssa.Alloc)
	if !ok {
		return Possible
	}
	literals, known := assigners(made, replaces)
	if !known {
		return Possible
	}
	can := Possible
	if len(literals) == maxLiterals {
		can = Unclear // possibly, there are more of them
	}
	if load.Parent() != made.Parent() {
		// A literal reads the variable, and a different one possibly ran before.
		if slices.ContainsFunc(literals, func(l *ssa.MakeClosure) bool { return l.Fn != load.Parent() && len(*l.Referrers()) > 0 }) {
			can = Unclear
		}
		return can
	}
	before := engine.Before(load)
	// A store of the function itself can give the variable the necessary value again.
	var beforeAgain []func(use ssa.Instruction) bool
	for _, ref := range *made.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && !engine.IsSelfStore(store) && before(store) && !replaces(store.Val, store.Block()) {
			beforeAgain = append(beforeAgain, engine.Before(store))
		}
	}
	isBeforeAgain := func(use ssa.Instruction) bool {
		return slices.ContainsFunc(beforeAgain, func(before func(ssa.Instruction) bool) bool { return before(use) })
	}
	for _, literal := range literals {
		for _, use := range *literal.Referrers() {
			if deferred, ok := use.(*ssa.Defer); ok && deferred.Call.Value == literal || !before(use) || isBeforeAgain(use) {
				continue
			}
			if can = Unclear; engine.Dominates(use, load) && surelyRuns(use, literal) && assignsFirst(literal, made) {
				return Impossible
			}
		}
	}
	return can
}

// assigners returns the function literals that assign the variable a value that replaces the necessary one. known is false if other code can
// have the address, or if a literal gives the variable a value that is possibly the necessary one.
func assigners(variable ssa.Value, replaces func(v ssa.Value, b *ssa.BasicBlock) bool) (literals []*ssa.MakeClosure, known bool) {
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
		case *ssa.Store:
			if x.Addr != variable {
				return nil, false
			}
		case *ssa.MakeClosure:
			captured := x.Fn.(*ssa.Function).FreeVars[slices.Index(x.Bindings, variable)]
			inner, ok := assigners(captured, replaces)
			assigns := len(inner) > 0
			for _, ref := range *captured.Referrers() {
				if store, isStore := ref.(*ssa.Store); isStore && !engine.IsSelfStore(store) {
					ok, assigns = ok && replaces(store.Val, store.Block()), true
				}
			}
			if !ok {
				return nil, false
			}
			if assigns {
				literals = append(literals, x)
			}
			if len(literals) == maxLiterals {
				return literals, true
			}
		default:
			return nil, false
		}
	}
	return literals, true
}

// surelyRuns reports whether use calls the literal, or a function that surely calls it. A function that recovers from a panic possibly
// returns without this call, and a sync.Once from other code possibly ran before.
func surelyRuns(use ssa.Instruction, literal *ssa.MakeClosure) bool {
	call, ok := use.(*ssa.Call)
	if !ok || call.Call.Value == literal {
		return ok
	}
	callee := call.Call.StaticCallee()
	if engine.SSAFuncIs(callee, "(*sync.Once).Do") {
		once, ok := call.Call.Args[0].(*ssa.Alloc)
		return ok && !isInLoop(use.Block()) && every(*once.Referrers(), func(ref ssa.Instruction) bool { return ref == use })
	}
	return callee != nil && callee.Recover == nil && runsArgument(call, slices.Index(call.Call.Args, ssa.Value(literal)))
}

// assignsFirst reports whether the literal assigns the variable before each instruction that can panic.
func assignsFirst(literal *ssa.MakeClosure, variable ssa.Value) bool {
	fn := literal.Fn.(*ssa.Function)
	captured := fn.FreeVars[slices.Index(literal.Bindings, variable)]
	for _, instr := range fn.Blocks[0].Instrs {
		switch x := instr.(type) {
		case *ssa.Store:
			if x.Addr == captured {
				return true
			}
		case *ssa.UnOp:
			if x.Op == token.ARROW {
				return false
			}
		case *ssa.Alloc, *ssa.MakeInterface, *ssa.DebugRef:
		default:
			return false
		}
	}
	return false
}

// startAround returns a condition around instr that is true only if a variable still has its value from before a function literal, or nil.
func (r *Results) startAround(instr ssa.Instruction) (open *Open) {
	engine.VisitEntryConditions(instr, func(branch *ssa.If, holds bool) bool {
		isStart := false
		if test, isFirst, ok := nilTest(branch); ok {
			load, ok := test.err.(*ssa.UnOp)
			isStart = ok && holds == isFirst && startAt(load, r.failures.neverNil) == Unclear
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
