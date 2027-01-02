package outcome

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the code that changes a field, but has no store to this field:
//
//	*c = config{}            // the complete struct
//	*flag = false            // if flag can be &c.enabled
//	json.Unmarshal(data, c)
//	c.count.Store(0) // of sync/atomic

// addIndirect records the instruction if it can be such code, and the places whose address it gives to other code.
func (u *packageUses) addIndirect(instr ssa.Instruction) {
	engine.TakenAddresses(instr, func(addr ssa.Value) {
		if place := placeAt(addr); place != nil {
			u.taken[place] = engine.Deref(addr.Type())
		}
	})
	switch x := instr.(type) {
	case *ssa.Store:
		if replacesStruct(x) || isThroughPointer(x) {
			u.indirect[x] = true
		}
	case *ssa.MakeClosure:
		if method, ok := x.Fn.(*ssa.Function).Object().(*types.Func); ok && method.Pkg() != nil && isAtomicChange(method) && len(x.Bindings) > 0 {
			if place := atomicPlace(x.Bindings[0]); place != nil {
				u.bound[place] = true
			}
		}
	case ssa.CallInstruction:
		if callsValue(x.Common()) {
			u.indirect[instr] = true
			return
		}
		named := engine.CalleeOf(x.Common())
		if named == nil || named.Pkg() == nil || named.Pkg() == u.pkg.Pkg {
			return
		}
		if _, sets := decodes(named); sets || isAtomicChange(named) || isReflectChange(named) {
			u.indirect[instr] = true
		}
	}
}

// callsValue reports whether the call runs a function value.
func callsValue(call *ssa.CallCommon) bool {
	switch call.Value.(type) {
	case *ssa.Function, *ssa.Builtin:
		return false
	}
	return !call.IsInvoke()
}

// isAtomicChange reports whether the function belongs to sync/atomic and can change its first argument.
func isAtomicChange(fn *types.Func) bool {
	return fn.Pkg().Path() == "sync/atomic" && !strings.HasPrefix(fn.Name(), "Load")
}

// isReflectChange reports whether the function changes the variable of a reflect.Value.
func isReflectChange(fn *types.Func) bool {
	return fn.Pkg().Path() == "reflect" && strings.HasPrefix(fn.Name(), "Set")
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
	canPointTo := func(t types.Type) bool {
		taken := u.taken[place]
		if local, ok := place.(*ssa.Alloc); ok {
			taken = engine.Deref(local.Type())
		}
		return taken != nil && types.Identical(taken.Underlying(), t.Underlying())
	}
	switch x := instr.(type) {
	case *ssa.Store:
		return replacesStruct(x) && (hasPlace(x.Val.Type()) || isInside(place, placeAt(x.Addr))) || isThroughPointer(x) && canPointTo(x.Val.Type())
	case ssa.CallInstruction:
		key, isField := place.(engine.FieldKey)
		if callsValue(x.Common()) {
			return u.bound[place]
		}
		named := engine.CalleeOf(x.Common())
		if isAtomicChange(named) {
			object := x.Common().Args[0]
			return atomicPlace(object) == place || placeAt(object) == nil && canPointTo(engine.Deref(object.Type()))
		}
		if isReflectChange(named) {
			return isField && u.isDecoded(key)
		}
		structs, _ := decodes(named)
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

// isInside reports whether the place is a part of the field outer, whose struct type has no name.
func isInside(place, outer any) bool {
	key, ok := place.(engine.FieldKey)
	in, ok2 := outer.(engine.FieldKey)
	return ok && ok2 && key.PkgPath == in.PkgPath && key.TypeName == in.TypeName && strings.HasPrefix(key.FieldName, in.FieldName+".")
}
