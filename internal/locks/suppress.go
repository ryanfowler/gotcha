package locks

import (
	"go/types"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// Exemption reasons. An exempt access is not counted as evidence and is
// never reported. The reasons appear in the lock-access matrix.
const (
	exemptTest        = "test code"
	exemptSyncType    = "synchronization primitive"
	exemptSelfLocking = "type with its own mutex"
	exemptAtomic      = "sync/atomic access"
	exemptOnce        = "inside sync.Once"
	exemptConstructor = "constructor or init, before the object is shared"
	exemptImmutable   = "field is written only during construction"
	exemptAmbiguous   = "lock state is not known here"
	exemptUnrelated   = "holds a lock whose relation to this struct is not known"

	skipDynamicLocks = "locks are selected by index or map key"
	skipLocalOnly    = "no mutex and no shared instance"
)

// touchExemption runs the per-access filters of the suppression pipeline.
// It returns the reason why the access is exempt, or "".
func (r *runner) touchExemption(t *lockset.Touch) string {
	switch {
	case t.InTest && !r.cfg.IncludeTests:
		return exemptTest
	case isSyncPrimitive(t.Var.Type()):
		return exemptSyncType
	case isSelfLocking(t.Var.Type()):
		return exemptSelfLocking
	case t.Atomic:
		return exemptAtomic
	case t.Once:
		return exemptOnce
	case t.Private:
		return exemptConstructor
	}
	return ""
}

// structExemption runs the per-struct filters. It returns the reason why
// the whole struct is skipped, or "".
func (r *runner) structExemption(s *structStats) string {
	key := lockset.TypeKey{PkgPath: r.pass.Pkg.Path(), TypeName: s.obj.Name()}
	if r.locks.DynamicLockTypes[key] {
		return skipDynamicLocks
	}
	// A struct without a mutex, whose accesses never hold any related
	// lock and all happen on private instances, cannot be shared state.
	st, ok := s.obj.Type().Underlying().(*types.Struct)
	if !ok || hasMutexField(st) {
		return ""
	}
	for _, f := range s.fields {
		for _, a := range f.accesses {
			if len(a.guards) > 0 || !a.touch.Private {
				return ""
			}
		}
	}
	return skipLocalOnly
}

// immutableAfterInit reports whether no write to the field is known to
// happen after the object is shared. Reads of such a field need no lock.
//
// A write in a constructor, in init, or inside sync.Once happens before
// the object is shared, or at most once. A write whose context is not
// known proves nothing: a functional option such as
//
//	func WithLimit(n int) Option { return func(s *S) { s.limit = n } }
//
// writes the field in a closure that only a constructor calls. But a write
// with a related lock held is not part of the construction, even if its
// callers are not known.
func (r *runner) immutableAfterInit(f *fieldStats) bool {
	for _, a := range f.accesses {
		t := a.touch
		if t.Kind != accessWrite || t.Private || t.Once || t.MaybePrivate || t.Ambiguous && len(a.guards) == 0 {
			continue
		}
		if t.InTest && !r.cfg.IncludeTests {
			continue
		}
		return false
	}
	return true
}

// isSyncPrimitive reports whether t is a type that is safe for concurrent
// use by design: a type of package sync or sync/atomic, a pointer to one,
// or an array of them. A slice or a map of such types is not: the
// container itself is not safe to change.
//
// A channel is safe to use, but a field that holds a channel is not safe
// to assign. Thus a channel is not such a type. A field that keeps its
// channel needs no lock; see immutableAfterInit.
func isSyncPrimitive(t types.Type) bool {
	for range engine.MaxSteps {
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

// isSelfLocking reports whether t is a struct value that carries its own
// mutex. Taking the address of such a field to call a method on it is
// not an unsynchronized access: the field's type guards itself.
func isSelfLocking(t types.Type) bool {
	st, ok := t.Underlying().(*types.Struct)
	return ok && hasMutexField(st)
}

// hasMutexField reports whether the struct has a field, named or
// embedded, whose type is sync.Mutex, sync.RWMutex, or a pointer to one.
func hasMutexField(st *types.Struct) bool {
	for i := range st.NumFields() {
		if isMutex(st.Field(i).Type()) {
			return true
		}
	}
	return false
}

func isMutex(t types.Type) bool {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "sync" {
		return false
	}
	return named.Obj().Name() == "Mutex" || named.Obj().Name() == "RWMutex"
}
