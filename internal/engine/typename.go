package engine

import (
	"go/types"
	"strings"
)

// TypeIs reports whether name is the full name of t, such as "error",
// "context.Context", or "*net/http.Request". The name must be that of a declared type
// without type parameters, or of a pointer to one; for all other names, the result is
// false. For such a name, the result is the same as that of a comparison with
// types.TypeString(t, nil), but TypeIs does not build the text. Thus a type alias has
// its own name, and not the name of its type.
func TypeIs(t types.Type, name string) bool {
	if elem, ok := strings.CutPrefix(name, "*"); ok {
		ptr, ok := t.(*types.Pointer)
		return ok && TypeIs(ptr.Elem(), elem)
	}
	switch t := t.(type) {
	case *types.Named:
		// The text of a generic type also has its parameters or arguments.
		return hasName(t.Obj(), name) && t.TypeParams().Len() == 0 && t.TypeArgs().Len() == 0
	case *types.Alias:
		return hasName(t.Obj(), name) && t.TypeParams().Len() == 0 && t.TypeArgs().Len() == 0
	}
	return false
}

// hasName reports whether name is the name of obj after the path of its package.
func hasName(obj *types.TypeName, name string) bool {
	if obj.Pkg() == nil || obj.Pkg().Path() == "" {
		return name == obj.Name()
	}
	path, ok := strings.CutSuffix(name, obj.Name())
	if !ok {
		return false
	}
	path, ok = strings.CutSuffix(path, ".")
	return ok && path == obj.Pkg().Path()
}
