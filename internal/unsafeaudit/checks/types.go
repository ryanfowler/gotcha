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
