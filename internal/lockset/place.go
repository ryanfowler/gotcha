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

// LockPlace returns the declaration of the field or the variable that k names in function fn of the package pkg. It returns nil if pkg does not
// know it, as for a variable of a different package that is not exported.
func LockPlace(fn *ssa.Function, k engine.LockKey, pkg *types.Package) *types.Var {
	var place *types.Var
	if k.IsGlobal() {
		if k.PkgPath != pkg.Path() {
			other := fn.Prog.ImportedPackage(k.PkgPath)
			if other == nil {
				return nil
			}
			pkg = other.Pkg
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
	pkg *pkgAnalysis
}

// isPointer reports whether k leads through a pointer to a mutex, or through an interface. place is its declaration. If the package does not know
// the declaration, only a called function can name the lock, and the summary of this function tells it.
func (f *frame) isPointer(k engine.LockKey, place *types.Var) bool {
	if place != nil {
		return types.IsInterface(place.Type()) || engine.IsMutex(place.Type()) && !StoresMutex(place.Type())
	}
	for _, sum := range f.pkg.foreignSummary {
		if sum != nil && slices.Contains(sum.Pointers, k) {
			return true
		}
	}
	return false
}

// sameByPointer reports whether the keys a and b have different names, but possibly lead to the same mutex because one of them is a pointer.
// Two objects of one type have the same field, but this function does not compare objects.
func (f *frame) sameByPointer(a, b engine.LockKey) bool {
	if f == nil || a == b {
		return false
	}
	x, y := LockPlace(f.fn, a, f.pkg.pass.Pkg), LockPlace(f.fn, b, f.pkg.pass.Pkg)
	if !f.isPointer(a, x) && !f.isPointer(b, y) {
		return false
	}
	isInterface := func(place *types.Var) bool { return place != nil && types.IsInterface(place.Type()) }
	if isInterface(x) || isInterface(y) {
		return true
	}
	// A different type is an object that a call gives to a sync.Locker: the code shows which object it is.
	isOtherType := func(place *types.Var) bool { return place != nil && !engine.IsMutex(place.Type()) }
	if isOtherType(x) || isOtherType(y) {
		return false
	}
	// A sync.Mutex is no sync.RWMutex.
	return x == nil || y == nil || types.Identical(engine.Deref(x.Type()), engine.Deref(y.Type()))
}
