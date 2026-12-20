package engine

import "go/types"

// Sized reports whether the size of t is known: t has no type
// parameters. types.Sizes panics on a type parameter.
func Sized(t types.Type) bool {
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
