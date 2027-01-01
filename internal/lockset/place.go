package lockset

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file answers one question: can two lock keys with different names lead to the same mutex?
//
//	var mu sync.Mutex
//	var p = &mu
//
//	mu.Lock()
//	p.Unlock() // releases mu
//
// Two different fields or variables that contain the mutex itself are two locks. If one of them is a pointer or an interface, they can be the same.

// LockPlace returns the declaration of the field or the variable that k names in function fn, or nil if the package pkg of fn does not know it.
func LockPlace(fn *ssa.Function, k engine.LockKey, pkg *types.Package) *types.Var {
	var place *types.Var
	if k.IsGlobal() {
		if k.PkgPath != pkg.Path() {
			i := slices.IndexFunc(pkg.Imports(), func(other *types.Package) bool { return other.Path() == k.PkgPath })
			if i < 0 {
				return nil
			}
			pkg = pkg.Imports()[i]
		}
		place, _ = pkg.Scope().Lookup(k.Symbol).(*types.Var)
	} else if params := engine.Frame(fn).Params; k.Origin == engine.LockOriginParamField && k.ParamIdx >= 0 && k.ParamIdx < len(params) {
		place, _ = params[k.ParamIdx].Object().(*types.Var)
	}
	if k.FieldPath != "" {
		for step := range strings.SplitSeq(k.FieldPath, ".") {
			if place == nil {
				return nil
			}
			place = engine.FieldNamed(engine.Deref(place.Type()), step)
		}
	}
	return place
}

// StoresMutex reports whether a place of type t contains a mutex itself, and not a pointer to one.
func StoresMutex(t types.Type) bool {
	_, isPointer := t.Underlying().(*types.Pointer)
	return !isPointer && engine.IsMutex(t)
}

// frame tells to which function the keys of a lock state belong.
type frame struct {
	fn  *ssa.Function
	pkg *types.Package
}

// sameByPointer reports whether the keys a and b have different names, but possibly lead to the same mutex because one of them is a pointer.
// Two objects of one type have the same field, but this function does not compare objects.
func (f *frame) sameByPointer(a, b engine.LockKey) bool {
	if f == nil || a == b {
		return false
	}
	x, y := LockPlace(f.fn, a, f.pkg), LockPlace(f.fn, b, f.pkg)
	if x == nil || y == nil {
		return true
	}
	if types.IsInterface(x.Type()) || types.IsInterface(y.Type()) {
		return true
	}
	// A sync.Mutex is no sync.RWMutex. A different type is an object that a call gives to a sync.Locker: the code shows which object it is.
	return engine.IsMutex(x.Type()) && engine.IsMutex(y.Type()) && !(StoresMutex(x.Type()) && StoresMutex(y.Type())) &&
		types.Identical(engine.Deref(x.Type()), engine.Deref(y.Type()))
}
