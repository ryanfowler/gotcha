package engine

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// GivesSpareCapacity reports whether the code shows that the slice of a store can
// have a capacity that is larger than its length. A later append to the variable
// then writes to the array of the slice, and not to a new array.
func GivesSpareCapacity(store *ssa.Store) bool {
	seen := make(map[ssa.Value]bool)
	var spare func(ssa.Value) bool
	spare = func(v ssa.Value) bool {
		if seen[v] {
			return false
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Call:
			b, ok := x.Call.Value.(*ssa.Builtin)
			if !ok || b.Name() != "append" {
				return false
			}
			if len(x.Call.Args) < 2 || isNilConst(x.Call.Args[1]) {
				return spare(x.Call.Args[0]) // append without elements
			}
			return !fitsExactly(x, store.Addr)
		case *ssa.Convert:
			// The conversion of a string can get a block of memory that is too large.
			_, constant := x.X.(*ssa.Const)
			return !constant
		case *ssa.MakeSlice:
			return x.Cap != x.Len && !sameConst(x.Cap, x.Len)
		case *ssa.Slice:
			if x.Max != nil {
				return false
			}
			if ptr, ok := x.X.Type().Underlying().(*types.Pointer); ok {
				length := ptr.Elem().Underlying().(*types.Array).Len()
				high, isConst := x.High.(*ssa.Const)
				return x.High != nil && (!isConst || high.Int64() < length)
			}
			return x.High != nil && !isLenOf(x.High, x.X) || spare(x.X)
		case *ssa.Phi:
			return slices.ContainsFunc(x.Edges, spare)
		}
		return false
	}
	return spare(store.Val)
}

// fitsExactly reports whether a call of append makes a slice without spare
// capacity: the first slice is empty, and the new elements fill a block of memory.
// If the result goes back to the variable of the first slice, and the call is not in
// a loop, the function assumes that the variable is empty.
func fitsExactly(call *ssa.Call, dst ssa.Value) bool {
	switch first := call.Call.Args[0].(type) {
	case *ssa.Const:
	case *ssa.UnOp:
		if first.Op != token.MUL || !sameVariable(first.X, dst) || Reaches(call, call, func(ssa.Instruction) bool { return false }, nil) {
			return false
		}
	default:
		return false
	}
	added, ok := call.Call.Args[1].(*ssa.Slice)
	if !ok {
		return false
	}
	ptr, ok := added.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	array := ptr.Elem().Underlying().(*types.Array)
	return Sized(array) && slices.Contains(blockSizes, types.SizesFor("gc", "amd64").Sizeof(array))
}

// blockSizes are the sizes of the small blocks of memory that Go allocates.
var blockSizes = []int64{8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256}

// sameVariable reports whether two addresses name one package variable, or one field
// of a type.
func sameVariable(a, b ssa.Value) bool {
	x, ok := a.(*ssa.FieldAddr)
	y, ok2 := b.(*ssa.FieldAddr)
	if !ok || !ok2 {
		return a == b
	}
	return x.Field == y.Field && types.Identical(x.X.Type(), y.X.Type())
}

func isNilConst(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.IsNil()
}

func sameConst(x, y ssa.Value) bool {
	a, ok := x.(*ssa.Const)
	b, ok2 := y.(*ssa.Const)
	return ok && ok2 && a.Int64() == b.Int64()
}

// isLenOf reports whether v is len(s). Two loads of one variable count as the
// same slice.
func isLenOf(v, s ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	b, ok := call.Call.Value.(*ssa.Builtin)
	if !ok || b.Name() != "len" {
		return false
	}
	arg := call.Call.Args[0]
	if arg == s {
		return true
	}
	x, ok := arg.(*ssa.UnOp)
	y, ok2 := s.(*ssa.UnOp)
	return ok && ok2 && x.Op == token.MUL && y.Op == token.MUL && sameVariable(x.X, y.X)
}
