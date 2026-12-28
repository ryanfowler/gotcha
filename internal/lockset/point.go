package lockset

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// recordPoint saves the lock state before an instruction that loads or
// changes memory.
func (fa *funcAnalysis) recordPoint(st *State, instr ssa.Instruction) {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return
		}
	case *ssa.Lookup:
		if _, ok := x.X.Type().Underlying().(*types.Map); !ok {
			return
		}
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); !ok || (b.Name() != "delete" && b.Name() != "clear" && b.Name() != "len" && b.Name() != "append") {
			return
		}
	case *ssa.Next:
		if x.IsString {
			return
		}
	case *ssa.Store, *ssa.MapUpdate, *ssa.Return:
	default:
		return
	}
	if fa.info.points == nil {
		fa.info.points = make(map[ssa.Instruction]Held)
	}
	fa.info.points[instr] = st.Snapshot()
}

// recordAliasPoint saves the lock state for the subset of instructions queried
// by mutatedUnderLock and traceReturnAlias during fact export in non-full modes.
func (fa *funcAnalysis) recordAliasPoint(st *State, instr ssa.Instruction) {
	switch x := instr.(type) {
	case *ssa.UnOp:
		if x.Op != token.MUL || fa.fn.Signature.Results().Len() == 0 || !st.mayHoldLocal() {
			return
		}
		if _, ok := x.X.(*ssa.FieldAddr); !ok {
			return
		}
	case *ssa.MapUpdate:
		if fa.pkg.mode == modeSummaryOnly && !st.mayHoldLocal() {
			return
		}
	case *ssa.Call:
		b, ok := x.Call.Value.(*ssa.Builtin)
		if !ok || (b.Name() != "delete" && b.Name() != "clear") || len(x.Call.Args) == 0 {
			return
		}
		if fa.pkg.mode == modeSummaryOnly && !st.mayHoldLocal() {
			return
		}
	case *ssa.Store:
		ia, ok := x.Addr.(*ssa.IndexAddr)
		if !ok {
			return
		}
		if _, isSlice := ia.X.Type().Underlying().(*types.Slice); !isSlice {
			return
		}
		if fa.pkg.mode == modeSummaryOnly && !st.mayHoldLocal() {
			return
		}
	default:
		return
	}
	if fa.info.points == nil {
		fa.info.points = make(map[ssa.Instruction]Held)
	}
	fa.info.points[instr] = st.Snapshot()
}

// Point is the lock state before one memory access.
type Point struct {
	Locks   LockSet
	Maybe   KeySet
	Unknown bool
	Held    Held // relative to the entry of the function
	// LocalUnknown is true if the function itself may hold a lock that
	// has no name. Unknown also covers the locks of the callers.
	LocalUnknown bool
}

// PointAt returns the lock state before instr. It fails if instr is not a
// reachable memory access.
func (fi *FuncInfo) PointAt(instr ssa.Instruction) (Point, bool) {
	h, ok := fi.points[instr]
	if !ok {
		return Point{}, false
	}
	p := Point{Held: h, LocalUnknown: h.unknown || fi.Opaque}
	p.Locks, p.Maybe, p.Unknown = fi.Entry.extend(h)
	p.Unknown = p.Unknown || fi.Opaque
	return p, true
}

// Names returns the names of the locks that the function fn possibly holds in this state, and that it took itself.
func (h Held) Names(fn *ssa.Function) claim.Locks {
	if h.unknown {
		return ""
	}
	var ids []string
	for k, st := range h.locks {
		if st.bits&facts.MayIfFree == 0 {
			continue
		}
		id, ok := engine.StoredLockID(fn, k)
		if !ok {
			return ""
		}
		ids = append(ids, id)
	}
	return claim.NamedLocks(ids...)
}

// HoldsOnly reports whether the function possibly holds no other lock that it took itself than k.
func (h Held) HoldsOnly(k engine.LockKey) bool {
	for other, st := range h.locks {
		if other != k && st.bits&facts.MayIfFree != 0 {
			return false
		}
	}
	return !h.unknown
}

// AtCall returns the lock state in which the callee of a call of fi starts.
func (fi *FuncInfo) AtCall(site *CallSite) Point {
	p := Point{Held: site.Held, LocalUnknown: site.Held.unknown || fi.Opaque}
	p.Locks, p.Maybe, p.Unknown = fi.Entry.extend(site.Held)
	p.Unknown = p.Unknown || fi.Opaque
	return p
}

// PrivateAt reports whether the object behind addr can be one that no
// other goroutine sees when instr executes.
func (fi *FuncInfo) PrivateAt(addr ssa.Value, instr ssa.Instruction) bool {
	a := fi.pkg
	a.queries.Lock()
	defer a.queries.Unlock()
	return fi.Entry.Once || a.runsInInit(fi.Fn) || a.private(fi, fi.maybeFresh, addr, instr) || a.beforeGoroutines(instr)
}

// NewAt reports whether the object behind addr is new for certain, and no
// other goroutine can see it yet when instr executes.
func (fi *FuncInfo) NewAt(addr ssa.Value, instr ssa.Instruction) bool {
	if fi.fresh == nil {
		return false
	}
	fi.pkg.queries.Lock()
	defer fi.pkg.queries.Unlock()
	return fi.pkg.private(fi, fi.fresh, addr, instr)
}

// NewIfParamAt is like NewAt, but also takes parameter param of the function
// for a new object. The whole program can show that every call of the
// function passes such an object.
func (fi *FuncInfo) NewIfParamAt(param int, addr ssa.Value, instr ssa.Instruction) bool {
	if fi.fresh == nil || param < 0 || param >= len(fi.Fn.Params) {
		return false
	}
	fi.pkg.queries.Lock()
	defer fi.pkg.queries.Unlock()
	fresh := fi.freshParam[param]
	if fresh == nil {
		p, base := fi.Fn.Params[param], fi.fresh.IsPrivateParam
		fresh = &engine.Freshness{
			IsFreshCall: fi.fresh.IsFreshCall,
			IsPrivateParam: func(q *ssa.Parameter) bool {
				return q == p || base != nil && base(q)
			},
		}
		if fi.freshParam == nil {
			fi.freshParam = make(map[int]*engine.Freshness)
		}
		fi.freshParam[param] = fresh
	}
	return fi.pkg.private(fi, fresh, addr, instr)
}

// Acquired returns the locks that the function itself took before this
// state and still holds for certain.
func (h Held) Acquired() KeySet {
	out := make(KeySet)
	for k := range h.locks {
		if h.MustLocal(k) {
			out[k] = true
		}
	}
	return out
}

// anyLock reports whether any lock in locks has one of bits set.
func anyLock(locks map[engine.LockKey]status, bits facts.EffectBits) bool {
	for _, st := range locks {
		if st.bits&bits != 0 {
			return true
		}
	}
	return false
}

// MustHold is like MayHold, but a lock with a name counts only if the function holds
// it on every path to this state.
func (h Held) MustHold() bool {
	return h.unknown || anyLock(h.locks, facts.MustIfFree)
}

// MayHold reports whether the function may hold a lock that it took before
// this state.
func (h Held) MayHold() bool {
	return h.unknown || anyLock(h.locks, facts.MayIfFree)
}
