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
	case engine.IsSyncPrimitive(t.Var.Type()):
		return exemptSyncType
	case engine.IsSelfLocking(t.Var.Type()):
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
	if !ok || engine.HasMutexField(st) {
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
