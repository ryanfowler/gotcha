package outcome

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file is about values that the code reads from an object from outside, such as an entry of a map. The object can have each content at the
// start of the function, but not after the function used it:
//
//	delete(m, name)
//	if _, ok := m[name]; ok { // never true
//
// The search does not follow what an earlier use tells about the content. Thus it does not know the value after one.

// isUsedBefore reports whether the function possibly used the object from which v comes before it reads v.
func isUsedBefore(v ssa.Value) bool {
	at, object := readFrom(v)
	if object == nil {
		return false
	}
	var variable ssa.Value // the one that has the object
	if load, ok := object.(*ssa.UnOp); ok && load.Op == token.MUL {
		variable = load.X
	}
	isSame := func(v, other ssa.Value) bool {
		return v != nil && other != nil && types.Identical(v.Type(), other.Type()) && sameExpression(v, other)
	}
	for _, b := range at.Parent().Blocks {
		for _, instr := range b.Instrs {
			isShared := false // a different function possibly uses the variable
			switch instr.(type) {
			case *ssa.DebugRef, *ssa.Defer:
				continue // a deferred call runs later
			case *ssa.MakeClosure, *ssa.Call, *ssa.Go:
				isShared = true
			}
			for _, operand := range instr.Operands(nil) {
				if (isSame(*operand, object) || isShared && isSame(*operand, variable)) && engine.MayPrecede(instr, at, nil) {
					return true
				}
			}
		}
	}
	return false
}

// readFrom returns the instruction that reads v from an object with a changing content, and the object. object is nil for a different value.
func readFrom(v ssa.Value) (at ssa.Instruction, object ssa.Value) {
	if result, ok := v.(*ssa.Extract); ok {
		v = result.Tuple
	}
	switch x := v.(type) {
	case *ssa.Lookup:
		if !isString(x.X.Type()) {
			return x, x.X
		}
	case *ssa.TypeAssert:
		return x, x.X
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			return x, x.X
		}
	case *ssa.Call:
		if atomicLoad(x) != nil {
			return x, x.Call.Args[0]
		}
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "len" {
			switch list := x.Call.Args[0]; list.Type().Underlying().(type) {
			case *types.Map, *types.Chan:
				return x, list
			}
		}
	}
	return nil, nil
}
