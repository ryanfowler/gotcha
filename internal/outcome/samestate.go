package outcome

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file compares the conditions of two branches of one run. They have the same result only if nothing changes their state between them:
//
//	if verbose {
//		h.log = print
//	}
//	...
//	if verbose {
//		h.log() // not nil, if verbose did not change
//	}

// excludedBefore returns a function that reports whether a branch cannot have the result holds in a run to the instruction end, because this run has
// a different result of the same condition. This applies to the part of the run after the instruction made, until the run comes to made again.
func excludedBefore(end, made ssa.Instruction) func(branch *ssa.If, holds bool) bool {
	type result struct {
		branch *ssa.If
		holds  bool
	}
	var known []result
	engine.Conditions(end, func(branch *ssa.If, holds bool) { known = append(known, result{branch, holds}) })
	return func(branch *ssa.If, holds bool) bool {
		v, holds := engine.PeelNot(branch.Cond, holds)
		return slices.ContainsFunc(known, func(r result) bool {
			same, needed := engine.PeelNot(r.branch.Cond, r.holds)
			return holds != needed && sameState(v, same, branch, r.branch, made)
		})
	}
}

// isComparedWithNil reports whether the conditions around the instruction at tell that the part with the path of the object is not nil.
func isComparedWithNil(object ssa.Value, path []int, at ssa.Instruction) bool {
	isPart := func(v ssa.Value) bool {
		load, ok := v.(*ssa.UnOp)
		if !ok || load.Op != token.MUL {
			return false
		}
		from, inObject := objectAt(load.X, nil)
		return from == object && slices.Equal(inObject, path)
	}
	found := false
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		v, holds := engine.PeelNot(branch.Cond, holds)
		if test, ok := v.(*ssa.BinOp); ok && (test.Op == token.NEQ && holds || test.Op == token.EQL && !holds) {
			found = found || engine.IsNilConst(test.Y) && isPart(test.X) || engine.IsNilConst(test.X) && isPart(test.Y)
		}
	})
	return found
}

// sameState reports whether a at the instruction atA, and b at the instruction atB, always have the same value after the instruction made. It is
// stricter than sameExpression: it compares the objects, and nothing can change the state between the two instructions.
func sameState(a, b ssa.Value, atA, atB, made ssa.Instruction) bool {
	if a != b {
		switch x := a.(type) {
		case *ssa.UnOp:
			y, ok := b.(*ssa.UnOp)
			return ok && x.Op == token.MUL && y.Op == token.MUL && sameState(x.X, y.X, x, y, made) && !isBetween(x, y, made, changesAt(x.X))
		case *ssa.FieldAddr:
			y, ok := b.(*ssa.FieldAddr)
			return ok && x.Field == y.Field && sameState(x.X, y.X, atA, atB, made)
		}
		return false
	}
	// A loop can calculate the value again.
	again, ok := a.(ssa.Instruction)
	return !ok || again == made || !isBetween(atA, atB, made, func(instr ssa.Instruction) bool { return instr == again })
}

// isBetween reports whether a run can get from one of the instructions a and b to the other one through an instruction for which is is true. The
// run does not come to the instruction made, except if the first instruction is before it.
func isBetween(a, b, made ssa.Instruction, is func(ssa.Instruction) bool) bool {
	return engine.AnyInstr(a.Parent(), func(instr ssa.Instruction) bool {
		through := func(first, second ssa.Instruction) bool {
			stop := func(instr ssa.Instruction) bool { return instr == made && !engine.Dominates(first, made) }
			return engine.Reaches(first, instr, stop, nil) && engine.Reaches(instr, second, stop, nil)
		}
		return is(instr) && (through(a, b) || through(b, a))
	})
}

// changesAt is engine.ChangesOf, but also knows the stores to a field, and to the structs around it. If the function shows all stores to the
// object, only these change it.
func changesAt(addr ssa.Value) func(ssa.Instruction) bool {
	if object, path := objectAt(addr, nil); object != nil {
		if stores, known := storesOf(object, path, 0); known {
			return func(instr ssa.Instruction) bool {
				return slices.ContainsFunc(stores, func(s storeTo) bool { return s.at == instr })
			}
		}
	}
	changes := engine.ChangesOf(addr)
	return func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		if !ok {
			return changes(instr)
		}
		for part := addr; ; {
			if possiblyAlias(store.Addr, part) {
				return true
			}
			field, ok := part.(*ssa.FieldAddr)
			if !ok {
				return false
			}
			part = field.X
		}
	}
}

// possiblyAlias reports whether two addresses are possibly the same.
func possiblyAlias(a, b ssa.Value) bool {
	if a == b || !types.Identical(a.Type(), b.Type()) {
		return a == b
	}
	x, isFieldA := a.(*ssa.FieldAddr)
	y, isFieldB := b.(*ssa.FieldAddr)
	if isFieldA && isFieldB {
		return x.Field == y.Field && types.Identical(x.X.Type(), y.X.Type())
	}
	return !(isFieldA || isVariable(a)) || !(isFieldB || isVariable(b))
}

// isVariable reports whether v is the address of a variable, and not of a part of it.
func isVariable(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Alloc, *ssa.Global:
		return true
	}
	return false
}
