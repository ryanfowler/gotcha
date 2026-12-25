package engine

import "go/types"

// IsSyncPrimitive reports whether t is a type that is safe for concurrent
// use by design: a type of package sync or sync/atomic, a pointer to one,
// or an array of them. A slice or a map of such types is not: the
// container itself is not safe to change.
//
// A channel is safe to use, but a field that holds a channel is not safe
// to assign. Thus a channel is not such a type. A field that keeps its
// channel needs no lock.
func IsSyncPrimitive(t types.Type) bool {
	for range MaxSteps {
		switch u := t.Underlying().(type) {
		case *types.Pointer:
			t = u.Elem()
			continue
		case *types.Array:
			t = u.Elem()
			continue
		}
		named, ok := types.Unalias(t).(*types.Named)
		if !ok || named.Obj().Pkg() == nil {
			return false
		}
		switch named.Obj().Pkg().Path() {
		case "sync/atomic":
			return true
		case "sync":
			switch named.Obj().Name() {
			case "Mutex", "RWMutex", "Once", "WaitGroup", "Cond", "Map", "Pool":
				return true
			}
		}
		return false
	}
	return false
}

// IsSelfLocking reports whether t is a struct value that carries its own
// mutex. Taking the address of such a field to call a method on it is
// not an unsynchronized access: the field's type guards itself.
func IsSelfLocking(t types.Type) bool {
	st, ok := t.Underlying().(*types.Struct)
	return ok && HasMutexField(st)
}

// HasMutexField reports whether the struct has a field, named or
// embedded, whose type is sync.Mutex, sync.RWMutex, or a pointer to one. It
// does not examine the fields of a nested struct: the mutex of a nested struct
// guards that struct, and not the other fields of st.
func HasMutexField(st *types.Struct) bool {
	for i := range st.NumFields() {
		if IsMutex(st.Field(i).Type()) {
			return true
		}
	}
	return false
}

// IsMutex reports whether t is sync.Mutex, sync.RWMutex, or a pointer to one.
func IsMutex(t types.Type) bool {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "sync" {
		return false
	}
	return named.Obj().Name() == "Mutex" || named.Obj().Name() == "RWMutex"
}
