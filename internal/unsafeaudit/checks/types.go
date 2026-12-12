package checks

import (
	"go/types"
	"strings"
)

// This file holds the questions about types that several checks ask.

// pointee returns the type that a pointer type points to, or nil.
func pointee(t types.Type) types.Type {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		return ptr.Elem()
	}
	return nil
}

// sized reports whether the size of t is known: t has no type
// parameters. types.Sizes panics on a type parameter.
func sized(t types.Type) bool {
	seen := make(map[types.Type]bool)
	var ok func(t types.Type) bool
	ok = func(t types.Type) bool {
		if seen[t] {
			return true
		}
		seen[t] = true
		switch u := types.Unalias(t).(type) {
		case *types.TypeParam:
			return false
		case *types.Named:
			for i := range u.TypeArgs().Len() {
				if !ok(u.TypeArgs().At(i)) {
					return false
				}
			}
			return ok(u.Underlying())
		case *types.Struct:
			for i := range u.NumFields() {
				if !ok(u.Field(i).Type()) {
					return false
				}
			}
		case *types.Array:
			return ok(u.Elem())
		}
		return true
	}
	return ok(t)
}

func isUnsafePointer(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.UnsafePointer
}

// isCType reports whether t is a type that cgo made from a C
// declaration. The layout of such a type follows the C compiler, and
// the pointers inside it are C pointers by declaration.
func isCType(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && strings.HasPrefix(named.Obj().Name(), "_Ctype_")
}
