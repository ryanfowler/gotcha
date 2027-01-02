package outcome

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the code that changes a field, but has no store to this field:
//
//	*c = config{}            // the complete struct
//	*flag = false            // if flag can be &c.enabled
//	json.Unmarshal(data, c)

// addIndirect records the instruction if it can be such code, or if it takes the address of a place.
func (u *packageUses) addIndirect(instr ssa.Instruction) {
	switch x := instr.(type) {
	case *ssa.Store:
		if place := placeAt(x.Val); place != nil {
			u.taken[place] = engine.Deref(x.Val.Type())
		}
		if replacesStruct(x) || isThroughPointer(x) {
			u.indirect[x] = true
		}
	case ssa.CallInstruction:
		named := engine.CalleeOf(x.Common())
		if named != nil && named.Pkg() != nil && named.Pkg() != u.pkg.Pkg {
			if _, sets := decodes(named.Pkg().Path()); sets {
				u.indirect[instr] = true
			}
			return
		}
		for _, arg := range x.Common().Args {
			if place := placeAt(arg); place != nil {
				u.taken[place] = engine.Deref(arg.Type())
			}
		}
	}
}

// replacesStruct reports whether the store gives a struct all its fields, and is not the first use of a local variable.
func replacesStruct(store *ssa.Store) bool {
	if _, ok := store.Val.Type().Underlying().(*types.Struct); !ok {
		return false
	}
	local, ok := store.Addr.(*ssa.Alloc)
	return !ok || slices.ContainsFunc(*local.Referrers(), func(use ssa.Instruction) bool { return use != store && comesBefore(use, store) })
}

// isThroughPointer reports whether only the value of a pointer tells which place the store changes.
func isThroughPointer(store *ssa.Store) bool {
	_, isElement := store.Addr.(*ssa.IndexAddr)
	return !isElement && placeAt(store.Addr) == nil
}

// setsIndirectly reports whether the instruction possibly changes the place without a store to it.
func (u *packageUses) setsIndirectly(instr ssa.Instruction, place any) bool {
	if !u.indirect[instr] {
		return false
	}
	owner := u.ownerOf(place)
	hasPlace := func(t types.Type) bool {
		return owner != nil && partsOf(types.NewArray(t, 1), func(part *types.TypeName) bool { return part == owner })
	}
	switch x := instr.(type) {
	case *ssa.Store:
		taken := u.taken[place]
		return replacesStruct(x) && hasPlace(x.Val.Type()) || taken != nil && isThroughPointer(x) && types.Identical(taken, x.Val.Type())
	case ssa.CallInstruction:
		key, isField := place.(engine.FieldKey)
		structs, _ := decodes(engine.CalleeOf(x.Common()).Pkg().Path())
		isDecoded := structs && isField && u.isDecoded(key)
		sets := func(arg ssa.Value) bool {
			if boxed, ok := arg.(*ssa.MakeInterface); ok {
				arg = boxed.X
			}
			_, isGiven := arg.(*ssa.Parameter)
			return placeAt(arg) == place || isDecoded && (isGiven && isAny(arg.Type()) || hasPlace(engine.Deref(arg.Type())))
		}
		return slices.ContainsFunc(x.Common().Args, func(arg ssa.Value) bool {
			list, ok := arg.(*ssa.Slice)
			return sets(arg) || ok && slices.ContainsFunc(variadicOf(list), sets)
		})
	}
	return false
}
