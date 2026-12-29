package locks

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// ownObject reports whether field f points to an object of a type of this package.
func (r *runner) ownObject(f *fieldStats) bool {
	named, ok := types.Unalias(engine.Deref(f.v.Type())).(*types.Named)
	return ok && named.Obj().Pkg() == r.pass.Pkg
}

// safePointeeOnlyRead reports whether a is an unlocked read of a
// pointer field f that is never reassigned after construction (every post-init
// write is a Pointee mutation of the referenced object and the owning struct
// has no whole-struct overwrites), and a only uses the loaded pointer for a
// nil comparison, to access a non-pointer sync-primitive or non-reassigned
// channel field (such as <-c.entriesExpiryHeap.NotifyCh), to read from a
// connection, or to close a connection. A different package can assign an
// exported field, so only the close counts there.
func (r *runner) safePointeeOnlyRead(s *structStats, f *fieldStats, a *access) bool {
	if a.touch.Kind == accessWrite || f.v == nil {
		return false
	}
	if _, isPtr := f.v.Type().Underlying().(*types.Pointer); !isPtr {
		return false
	}
	if !r.onlyPointeeWrites(f) || r.structHasWholeStore(s.obj.Type()) {
		return false
	}
	load, ok := a.touch.At().(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	refs := load.Referrers()
	if refs == nil {
		return false
	}
	used := false
	for _, ref := range *refs {
		if _, isDbg := ref.(*ssa.DebugRef); isDbg {
			continue
		}
		used = true
		if closesConnection(ref, load) {
			continue
		}
		if f.v.Exported() {
			return false
		}
		switch u := ref.(type) {
		case *ssa.BinOp:
			if !isNilComparison(u, load) {
				return false
			}
		case *ssa.FieldAddr:
			if u.X != load || !r.isSafePointeeSyncField(f, u) {
				return false
			}
		case *ssa.Call:
			callee := u.Call.StaticCallee()
			if callee == nil || !lockset.ReadsConnection(callee, r.pass.Pkg) || u.Call.Args[0] != load || slices.Contains(u.Call.Args[1:], ssa.Value(load)) {
				return false
			}
		default:
			return false
		}
	}
	return used
}

// closesConnection reports whether instr calls the method Close of the connection conn. The
// lock of a connection is often only for the writers, and all goroutines can close it.
func closesConnection(instr ssa.Instruction, conn ssa.Value) bool {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return false
	}
	callee := call.Common().StaticCallee()
	return callee != nil && callee.Name() == "Close" && callee.Signature.Recv() != nil && call.Common().Args[0] == conn &&
		callee.Pkg != nil && callee.Pkg != instr.Parent().Pkg && types.NewMethodSet(conn.Type()).Lookup(nil, "SetWriteDeadline") != nil
}

// onlyPointeeWrites reports whether f has at least one post-init Pointee write
// and no non-Pointee post-init writes (so the pointer field itself is never
// reassigned after construction).
func (r *runner) onlyPointeeWrites(f *fieldStats) bool {
	hasPointee := false
	for _, o := range f.accesses {
		t := o.touch
		if t.Kind != accessWrite || t.Private || t.Once {
			continue
		}
		if t.InTest && !r.cfg.IncludeTests {
			continue
		}
		if !t.Pointee {
			return false
		}
		hasPointee = true
	}
	return hasPointee
}

// comparesMapWithNil reports whether a reads a map field only to compare it with
// nil. A change of the entries of the map does not conflict with such a read:
//
//	if s.cache != nil {
//		s.mu.Lock()
//		s.cache[key] = value
func comparesMapWithNil(a *access) bool {
	load, ok := a.touch.At().(*ssa.UnOp)
	if !ok || a.touch.Kind == accessWrite || load.Op != token.MUL || !engine.IsMap(load.Type()) {
		return false
	}
	used := false
	for _, ref := range *load.Referrers() {
		if _, isDbg := ref.(*ssa.DebugRef); isDbg {
			continue
		}
		used = true
		if b, ok := ref.(*ssa.BinOp); !ok || !isNilComparison(b, load) {
			return false
		}
	}
	return used
}

func isNilComparison(b *ssa.BinOp, v ssa.Value) bool {
	return (b.Op == token.EQL || b.Op == token.NEQ) &&
		(b.X == v && engine.IsNilConst(b.Y) || b.Y == v && engine.IsNilConst(b.X))
}

// isSafePointeeSyncField reports whether fa selects a non-pointer
// sync-primitive or non-reassigned channel field on a pointee struct and is
// only used for non-mutating synchronization (or nil checks), never stored to.
func (r *runner) isSafePointeeSyncField(f *fieldStats, fa *ssa.FieldAddr) bool {
	ptr, ok := fa.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	if !ok || fa.Field < 0 || fa.Field >= st.NumFields() {
		return false
	}
	ft := st.Field(fa.Field).Type()
	refs := fa.Referrers()
	if refs == nil {
		return false
	}
	fk, ok := engine.ResolveFieldKey(fa)
	own := ok && fk.PkgPath == r.pass.Pkg.Path()
	// Reject if the pointee struct itself can be overwritten as a whole.
	if own {
		if r.structHasWholeStore(ptr.Elem()) {
			return false
		}
	} else if !r.pointeeWritesPreserveChanAndWhole(f) {
		return false
	}
	var isChan bool
	switch ft.Underlying().(type) {
	case *types.Pointer:
		return false
	case *types.Basic:
		// A same-package unexported basic-typed field (e.g. string, int, bool)
		// with no post-init writes (including sync.Once) and no escaped field
		// addresses is immutable after construction.
		if !own || st.Field(fa.Field).Exported() || r.fieldMayMutateAfterInit(fk) {
			return false
		}
	case *types.Chan:
		if own && r.fieldMayMutateAfterInit(fk) {
			return false
		}
		isChan = true
	default:
		if !engine.IsSyncPrimitive(ft) {
			return false
		}
		return !slices.ContainsFunc(*refs, func(ref ssa.Instruction) bool {
			st, ok := ref.(*ssa.Store)
			return ok && st.Addr == fa
		})
	}
	used := false
	for _, ref := range *refs {
		if _, isDbg := ref.(*ssa.DebugRef); isDbg {
			continue
		}
		used = true
		load, ok := ref.(*ssa.UnOp)
		if !ok || load.Op != token.MUL || load.X != fa {
			return false
		}
		if isChan && !onlySynchronizes(load) {
			return false
		}
	}
	return used
}

// onlySynchronizes reports whether every non-debug use of load is a channel
// send, receive, select, or nil comparison.
func onlySynchronizes(load *ssa.UnOp) bool {
	lrefs := load.Referrers()
	if lrefs == nil {
		return false
	}
	used := false
	for _, lr := range *lrefs {
		if _, isDbg := lr.(*ssa.DebugRef); isDbg {
			continue
		}
		used = true
		switch u := lr.(type) {
		case *ssa.Send, *ssa.Select:
		case *ssa.UnOp:
			if u.Op != token.ARROW {
				return false
			}
		case *ssa.BinOp:
			if !isNilComparison(u, load) {
				return false
			}
		default:
			return false
		}
	}
	return used
}

// pointeeWritesPreserveChanAndWhole reports whether every post-init Pointee
// write on f is a call to a method whose LockSummary is known, non-opaque,
// and does not overwrite the receiver struct or any channel field.
func (r *runner) pointeeWritesPreserveChanAndWhole(f *fieldStats) bool {
	for _, o := range f.accesses {
		t := o.touch
		if t.Kind != accessWrite || t.Private || t.Once {
			continue
		}
		if t.InTest && !r.cfg.IncludeTests {
			continue
		}
		ci, ok := t.At().(ssa.CallInstruction)
		if !ok {
			return false
		}
		callee := engine.Declared(ci.Common().StaticCallee())
		if callee == nil {
			return false
		}
		var sum *facts.LockSummary
		if fi := r.sched.infos[callee]; fi != nil {
			sum = fi.Summary
		} else if obj, ok := callee.Object().(*types.Func); ok {
			sum, _ = r.locks.ForeignSummary(obj)
		}
		if sum == nil || sum.Opaque || sum.MutatesChanOrWhole {
			return false
		}
	}
	return true
}

// structHasWholeStore reports whether any function in this package performs a
// non-local whole-struct store (*p = ...) into a value of type target (such
// as *q = Queue{}).
func (r *runner) structHasWholeStore(target types.Type) bool {
	if r.stored == nil {
		r.stored = r.wholeStores()
	}
	if r.stored[target] {
		return true
	}
	for t := range r.stored {
		if types.Identical(t, target) {
			return true
		}
	}
	return false
}

func (r *runner) wholeStores() map[types.Type]bool {
	stored := make(map[types.Type]bool)
	for _, fi := range r.locks.Funcs {
		if !r.cfg.IncludeTests && r.inTestFile(fi.Fn.Pos()) {
			continue
		}
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				st, ok := instr.(*ssa.Store)
				if !ok {
					continue
				}
				// Ignore initialization stores into freshly allocated locals.
				if _, isAlloc := st.Addr.(*ssa.Alloc); isAlloc {
					continue
				}
				if ptr, ok := st.Addr.Type().Underlying().(*types.Pointer); ok {
					stored[ptr.Elem()] = true
				}
			}
		}
	}
	return stored
}

// fieldMayMutateAfterInit reports whether field fk has any non-private write
// (including inside sync.Once, since an unlocked reader outside Once can still
// race with lazy initialization) or any escaped field address (&x.f) that
// could be written through indirectly.
func (r *runner) fieldMayMutateAfterInit(fk engine.FieldKey) bool {
	privateAddrs := make(map[*ssa.FieldAddr]bool)
	for _, fi := range r.locks.Funcs {
		for _, t := range fi.Touches {
			if t.Field != fk {
				continue
			}
			if t.InTest && !r.cfg.IncludeTests {
				continue
			}
			if t.Kind == accessWrite {
				if !t.Private {
					return true
				}
				if t.Addr != nil {
					privateAddrs[t.Addr] = true
				}
			}
		}
	}
	for _, fi := range r.locks.Funcs {
		if !r.cfg.IncludeTests && r.inTestFile(fi.Fn.Pos()) {
			continue
		}
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				fa, ok := instr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				if key, ok := engine.ResolveFieldKey(fa); !ok || key != fk {
					continue
				}
				refs := fa.Referrers()
				if refs == nil {
					continue
				}
				for _, ref := range *refs {
					switch u := ref.(type) {
					case *ssa.DebugRef:
					case *ssa.UnOp:
						if u.Op != token.MUL || u.X != fa {
							return true
						}
					case *ssa.Store:
						if u.Addr != fa || !privateAddrs[fa] {
							return true
						}
					default:
						return true
					}
				}
			}
		}
	}
	return false
}
