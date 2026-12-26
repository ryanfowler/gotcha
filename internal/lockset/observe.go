package lockset

import (
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// observe records the field accesses that instr makes. st is the state
// before instr.
func (fa *funcAnalysis) observe(st *State, instr ssa.Instruction) {
	if fa.pkg.mode == modeFull {
		fa.recordPoint(st, instr)
	} else if fa.pkg.hasLocks {
		fa.recordAliasPoint(st, instr)
	}
	if fa.seeksMutation() && !st.mayHoldLocal() && fa.instrMutatesRecv(instr) {
		fa.noteMutation(instr)
	}
	switch x := instr.(type) {
	case *ssa.Store:
		if f := fieldOfAddr(x.Addr); f != nil {
			fa.touch(f, facts.AccessWrite, false, x, st, nil)
		} else if f, load := fieldOfElem(x.Addr); f != nil {
			fa.touch(f, facts.AccessWrite, false, x, st, load)
		}
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return
		}
		if f := fieldOfAddr(x.X); f != nil {
			if fa.pkg.hasLocks {
				if fa.loads == nil {
					fa.loads = make(map[*ssa.UnOp]Held)
				}
				fa.loads[x] = st.Snapshot()
			}
			// The code can load an array only for its length, as in "for i := range s.a".
			_, isArray := x.Type().Underlying().(*types.Array)
			if forLength := isArray && len(*x.Referrers()) == 0; !forLength && !feedsOnlyWrites(x) {
				fa.touch(f, facts.AccessRead, false, x, st, nil)
			}
		}
	case *ssa.MapUpdate:
		if f, load := loadedField(x.Map); f != nil {
			fa.touch(f, facts.AccessWrite, false, x, st, load)
		}
	case ssa.CallInstruction:
		fa.observeCall(st, x)
	}
}

// observeCall records the accesses that a call makes through its
// arguments: a builtin that mutates a map or slice field, and a field
// address that is passed to the callee.
func (fa *funcAnalysis) observeCall(st *State, instr ssa.CallInstruction) {
	call := instr.Common()
	if _, isLockOp := classifyLockOp(call); isLockOp {
		return
	}
	if isMutatingBuiltin(call) && len(call.Args) > 0 {
		if f, load := loadedField(call.Args[0]); f != nil {
			fa.touch(f, facts.AccessWrite, false, instr, st, load)
		}
	}
	if mutArg, ok := fa.mutatingCallArg(call); ok {
		for {
			if ct, isCT := mutArg.(*ssa.ChangeType); isCT {
				mutArg = ct.X
				continue
			}
			break
		}
		if f := fieldOfAddr(mutArg); f != nil {
			fa.touch(f, facts.AccessWrite, false, instr, st, nil)
		} else if f, load := loadedField(mutArg); f != nil {
			if fv := fieldVar(f); fv != nil {
				_, isPtrField := fv.Type().Underlying().(*types.Pointer)
				fa.touchPointee(f, facts.AccessWrite, false, isPtrField, instr, st, load)
			}
		}
	}
	atomic, kind := false, facts.AccessRead
	if callee := call.StaticCallee(); callee != nil {
		if obj := callee.Object(); obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "sync/atomic" {
			atomic = true
			if !strings.HasPrefix(obj.Name(), "Load") {
				kind = facts.AccessWrite
			}
		}
	}
	// The callee can do anything with a field address. Without a
	// summary of its writes, the access counts as a read: that is
	// enough to require the guard and claims nothing that is not known.
	for _, arg := range call.Args {
		if f := fieldOfAddr(arg); f != nil {
			fa.touch(f, kind, atomic, instr, st, nil)
		}
	}
}

// touch records an access to the field that f selects. Each source-level
// selection gives one touch: a write replaces an earlier read of the same
// selection, so that s.n++ counts as one write.
//
// via is the load of the field, if the access goes through a map or
// slice value that was loaded earlier.
func (fa *funcAnalysis) touch(f *ssa.FieldAddr, kind facts.AccessKind, atomic bool, use ssa.Instruction, st *State, via *ssa.UnOp) {
	fa.touchPointee(f, kind, atomic, false, use, st, via)
}

func (fa *funcAnalysis) touchPointee(f *ssa.FieldAddr, kind facts.AccessKind, atomic, pointee bool, use ssa.Instruction, st *State, via *ssa.UnOp) {
	pos := f.Pos()
	if !pos.IsValid() {
		pos = use.Pos()
	}
	if !pos.IsValid() {
		return
	}
	key := touchKey{x: f.X, field: f.Field, pos: pos}
	if t := fa.touches[key]; t != nil {
		t.Atomic = t.Atomic && atomic
		if kind == facts.AccessWrite && t.Kind == facts.AccessRead {
			t.Kind, t.held, t.at = kind, st.Snapshot(), use
			t.detached = fa.detached(f, via, t.held)
			t.Element = isElementStore(use)
			t.Pointee = pointee
			t.Contents = via != nil
		}
		return
	}
	field, ok := engine.ResolveFieldKey(f)
	if !ok {
		return
	}
	fv := fieldVar(f)
	if fv == nil {
		return
	}
	if fa.pkg.mode == modeAccesses {
		// The facts of package races need only these; see Accesses.
		if field.PkgPath != fa.pkg.pass.Pkg.Path() {
			return
		}
		if kind == facts.AccessRead && !atomic && (!fv.Exported() || !mayBeAtomicType(fv.Type())) {
			return
		}
	}
	t := &Touch{
		Fn:       fa.fn,
		Addr:     f,
		Pos:      pos,
		Field:    field,
		Var:      fv,
		Kind:     kind,
		Atomic:   atomic,
		Element:  kind == facts.AccessWrite && isElementStore(use),
		Pointee:  kind == facts.AccessWrite && pointee,
		Contents: kind == facts.AccessWrite && via != nil,
		held:     st.Snapshot(),
		at:       use,
	}
	t.detached = fa.detached(f, via, t.held)
	t.Base, t.BaseOK = engine.ResolveLockKey(f.X, fa.fn)
	if fa.touches == nil {
		fa.touches = make(map[touchKey]*Touch)
	}
	fa.touches[key] = t
	fa.info.Touches = append(fa.info.Touches, t)
}

// detached reports whether an access to the field f, through the loaded value via
// if it is not nil, uses a value from a different lock state; see Touch.detached.
func (fa *funcAnalysis) detached(f *ssa.FieldAddr, via *ssa.UnOp, held Held) bool {
	if len(fa.loads) == 0 {
		return false
	}
	var seen map[*ssa.Phi]bool
	return fa.stale(f.X, held, &seen) || via != nil && fa.stale(via, held, &seen)
}

// mayBeAtomicType reports whether t is a word type or sync/atomic type that
// races.exportAtomicFields inspects.
func mayBeAtomicType(t types.Type) bool {
	if named, ok := types.Unalias(t).(*types.Named); ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "sync/atomic" {
		return true
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return true
	case *types.Basic:
		switch u.Kind() {
		case types.Int32, types.Uint32, types.Int64, types.Uint64, types.Uintptr, types.UnsafePointer:
			return true
		}
	}
	return false
}

// stale reports whether v derives from a field that was loaded while a
// lock was held that is not held any more. The loaded value may then no
// longer be the content of the field: the code took it out of the shared
// structure under the lock and now owns it (the swap-and-process idiom).
// An access through such a value says nothing about the guard of the
// accessed field.
func (fa *funcAnalysis) stale(v ssa.Value, now Held, seen *map[*ssa.Phi]bool) bool {
	for {
		switch x := v.(type) {
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.IndexAddr:
			v = x.X
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return false
			}
			if atLoad, ok := fa.loads[x]; ok && atLoad.lostIn(now) {
				return true
			}
			v = x.X
		case *ssa.Phi:
			if (*seen)[x] {
				return false
			}
			if *seen == nil {
				*seen = make(map[*ssa.Phi]bool)
			}
			(*seen)[x] = true
			for _, edge := range x.Edges {
				if fa.stale(edge, now, seen) {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
}

// isElementStore reports whether instr stores to an element of a slice.
func isElementStore(instr ssa.Instruction) bool {
	store, ok := instr.(*ssa.Store)
	if !ok {
		return false
	}
	ia, ok := store.Addr.(*ssa.IndexAddr)
	if !ok {
		return false
	}
	_, isSlice := ia.X.Type().Underlying().(*types.Slice)
	return isSlice
}

// fieldVar returns the declaration of the field that f selects, or nil if f.X
// does not point to a concrete struct type.
func fieldVar(f *ssa.FieldAddr) *types.Var {
	v, _ := engine.FieldVar(f)
	return v
}

// fieldOfAddr returns the field whose storage addr points into: addr is a
// field address or the address of an element of an array-typed field.
func fieldOfAddr(addr ssa.Value) *ssa.FieldAddr {
	for {
		switch a := addr.(type) {
		case *ssa.FieldAddr:
			return a
		case *ssa.IndexAddr:
			ptr, ok := a.X.Type().Underlying().(*types.Pointer)
			if !ok {
				return nil
			}
			if _, isArray := ptr.Elem().Underlying().(*types.Array); !isArray {
				return nil
			}
			addr = a.X
		default:
			return nil
		}
	}
}

// loadedField returns the field that v was loaded from, and the load, if
// v is the direct result of a field load. v is typically a map or a
// slice.
func loadedField(v ssa.Value) (*ssa.FieldAddr, *ssa.UnOp) {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil, nil
	}
	if f := fieldOfAddr(load.X); f != nil {
		return f, load
	}
	return nil, nil
}

// fieldOfElem returns the slice-typed field whose element addr points to,
// as in s.items[i], and the load of that field.
func fieldOfElem(addr ssa.Value) (*ssa.FieldAddr, *ssa.UnOp) {
	ia, ok := addr.(*ssa.IndexAddr)
	if !ok {
		return nil, nil
	}
	return loadedField(ia.X)
}

// feedsOnlyWrites reports whether every use of a loaded map or slice is a
// write to its contents. Such a load is part of the write and does not
// count as a separate read.
func feedsOnlyWrites(load *ssa.UnOp) bool {
	refs := load.Referrers()
	if refs == nil || len(*refs) == 0 {
		return false
	}
	for _, ref := range *refs {
		switch r := ref.(type) {
		case *ssa.MapUpdate:
			if r.Map != load {
				return false
			}
		case *ssa.IndexAddr:
			if r.X != load || !onlyStoredTo(r) {
				return false
			}
		case ssa.CallInstruction:
			call := r.Common()
			if !isMutatingBuiltin(call) || len(call.Args) == 0 || call.Args[0] != load {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// onlyStoredTo reports whether every use of addr is a store through it.
func onlyStoredTo(addr *ssa.IndexAddr) bool {
	refs := addr.Referrers()
	if refs == nil || len(*refs) == 0 {
		return false
	}
	for _, ref := range *refs {
		if store, ok := ref.(*ssa.Store); !ok || store.Addr != addr {
			return false
		}
	}
	return true
}

// noteDynamicLock records the struct types that own a lock container when
// a lock is acquired through an index or a map lookup, as in
// s.shards[i].mu.Lock().
func (a *pkgAnalysis) noteDynamicLock(recv ssa.Value) {
	indexed := false
	for v := recv; ; {
		switch x := v.(type) {
		case *ssa.FieldAddr:
			if indexed {
				if key, ok := engine.ResolveFieldKey(x); ok {
					a.dynamic[TypeKey{PkgPath: key.PkgPath, TypeName: key.TypeName}] = true
				}
			}
			v = x.X
		case *ssa.IndexAddr:
			indexed, v = true, x.X
		case *ssa.Index:
			indexed, v = true, x.X
		case *ssa.Lookup:
			indexed, v = true, x.X
		case *ssa.UnOp:
			v = x.X
		case *ssa.Extract:
			v = x.Tuple
		default:
			return
		}
	}
}

// isPoolGet reports whether fn is (*sync.Pool).Get.
func isPoolGet(fn *ssa.Function) bool {
	obj, _ := fn.Object().(*types.Func)
	return engine.FuncIs(obj, "(*sync.Pool).Get")
}

// isSyncLockOp reports whether fn is a method of sync.Mutex or sync.RWMutex.
// These calls start no goroutine.
func isSyncLockOp(fn *ssa.Function) bool {
	obj, ok := fn.Object().(*types.Func)
	return ok && engine.IsMutexMethod(obj)
}
