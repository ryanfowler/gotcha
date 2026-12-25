package engine

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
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

// FuncIs reports whether one of names is the full name of fn, such as "errors.Is",
// "(time.Time).Format", or "(*net/http.Client).Do". The result is the same as that of a
// comparison with fn.FullName(), but FuncIs does not build the text. The receiver in a name
// must be a type that TypeIs knows. No name is that of a nil function.
func FuncIs(fn *types.Func, names ...string) bool {
	if fn == nil {
		return false
	}
	recv := fn.Signature().Recv()
	return slices.ContainsFunc(names, func(name string) bool {
		if recv == nil {
			return hasName(fn, name)
		}
		owner, ok := strings.CutSuffix(name, fn.Name())
		if !ok {
			return false
		}
		owner, ok = strings.CutPrefix(owner, "(")
		if !ok {
			return false
		}
		owner, ok = strings.CutSuffix(owner, ").")
		return ok && TypeIs(recv.Type(), owner)
	})
}

// hasName reports whether name is the name of obj after the path of its package.
func hasName(obj types.Object, name string) bool {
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

// IsNamed reports whether t is the named type pkg.name, looking through type aliases.
func IsNamed(t types.Type, pkg, name string) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == pkg && named.Obj().Name() == name
}

// PointsTo reports whether t is a pointer to one of names, looking through type aliases
// on the element type.
func PointsTo(t types.Type, names ...string) bool {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	elem := types.Unalias(ptr.Elem())
	return slices.ContainsFunc(names, func(name string) bool { return TypeIs(elem, name) })
}

// RecvName returns the name of the type of the receiver of fn, without its package and
// without a pointer. It returns "" if fn is not a method of a declared type.
func RecvName(fn *types.Func) string {
	recv := fn.Signature().Recv()
	if recv == nil {
		return ""
	}
	t := types.Unalias(recv.Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	if named, ok := t.(*types.Named); ok {
		return named.Obj().Name()
	}
	return ""
}

// CalleeOf returns the function or interface method named by a call, or nil.
// A call of a bound method value returns nil because it has no receiver argument.
func CalleeOf(call *ssa.CallCommon) *types.Func {
	if call.IsInvoke() {
		return call.Method
	}
	if fn := call.StaticCallee(); fn != nil && !strings.HasPrefix(fn.Synthetic, "bound method") {
		obj, _ := fn.Object().(*types.Func)
		return obj
	}
	return nil
}
