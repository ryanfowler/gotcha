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
// declaration. The layout of such a type follows the C compiler.
func isCType(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && strings.HasPrefix(named.Obj().Name(), "_Ctype_")
}

// join appends a field path to a name: "a" and "b" give "a.b", "a" and
// "[i].b" give "a[i].b".
func join(head, rest string) string {
	if rest == "" || strings.HasPrefix(rest, "[") {
		return head + rest
	}
	return head + "." + rest
}

// isString reports whether t is a string type. t can be nil; see pointee.
func isString(t types.Type) bool {
	if t == nil {
		return false
	}
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

func isByteSlice(t types.Type) bool {
	s, ok := t.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	b, ok := s.Elem().Underlying().(*types.Basic)
	return ok && b.Kind() == types.Byte
}
