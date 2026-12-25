package locks

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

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

// maxMethodDepth is the number of calls through which usesOnlyImmutable follows a struct.
const maxMethodDepth = 3

// usesOnlyImmutable reports whether t only calls methods of a struct in the field, and
// these methods only read fields that do not change after the construction:
//
//	type server struct {
//		state // has the method flush, which reads only state.out
//		mu sync.Mutex
//	}
//
//	func (s *server) tick() { s.flush() }
func (r *runner) usesOnlyImmutable(t *lockset.Touch) bool {
	if t.Kind == accessWrite || !r.readsOnlyImmutable(t.Addr, 0) {
		return false
	}
	// A store of a whole struct also changes its fields.
	return !slices.ContainsFunc(r.structs[t.Field.TypeName].fields[t.Field.FieldName].accesses, func(a *access) bool {
		return a.touch.Addr != nil && r.changesLater(a) && slices.ContainsFunc(*a.touch.Addr.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && store.Addr == a.touch.Addr
		})
	})
}

// readsOnlyImmutable reports whether each use of the struct at addr is such a call.
func (r *runner) readsOnlyImmutable(addr ssa.Value, depth int) bool {
	used := false
	for _, ref := range *addr.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			continue
		case *ssa.FieldAddr:
			if depth == 0 || !r.readsImmutable(x) {
				return false
			}
		case *ssa.Call:
			callee := staticCalleeOrigin(&x.Call)
			if callee == nil || len(callee.Blocks) == 0 || callee.Pkg == nil || callee.Pkg.Pkg != r.pass.Pkg || depth == maxMethodDepth {
				return false
			}
			for i, arg := range x.Call.Args {
				if arg == addr && !r.readsOnlyImmutable(callee.Params[i], depth+1) {
					return false
				}
			}
		default:
			return false
		}
		used = true
	}
	return used || depth > 0
}

// changesLater reports whether a is a write after the construction. Unlike in
// immutableAfterInit, a write whose context is not known counts.
func (r *runner) changesLater(a *access) bool {
	return a.touch.Kind == accessWrite && !a.touch.Private && !a.touch.Once && r.touchExemption(a.touch) != exemptTest
}

// readsImmutable reports whether the code only loads the field, and no code changes the
// field after the construction.
func (r *runner) readsImmutable(field *ssa.FieldAddr) bool {
	key, ok := engine.ResolveFieldKey(field)
	if !ok || r.structs[key.TypeName] == nil || r.structs[key.TypeName].fields[key.FieldName] == nil {
		return false
	}
	changes := slices.ContainsFunc(r.structs[key.TypeName].fields[key.FieldName].accesses, r.changesLater)
	return !changes && !slices.ContainsFunc(*field.Referrers(), func(ref ssa.Instruction) bool {
		load, ok := ref.(*ssa.UnOp)
		_, debug := ref.(*ssa.DebugRef)
		return !debug && (!ok || load.Op != token.MUL)
	})
}
