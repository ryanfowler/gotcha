package locks

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// This file answers one question for the rule self-deadlock: does the name of a lock still refer to a locked mutex? The lock state does not
// know all the code that changes this:
//
//	sync.Locker(s).Unlock() // releases s.Mutex, which s embeds
//	*s.mu = sync.Mutex{}    // the mutex is new, and nobody holds it
//	*s = Store{mu: new(sync.Mutex)}
//
// The same code for a different object changes nothing. If only some runs execute the code, the others still hold the lock.

// lockChange is what an instruction does to a lock.
type lockChange uint8

const (
	changesNothing lockChange = iota
	takesLock                 // the lock is held after the instruction
	releasesLock              // a release that the lock state knows
	freesLock                 // a release that the lock state possibly does not know, or a new mutex
	givesLockBack             // the name refers to the same mutex as before; this is important only after freesLock
)

// maxFreeHelpers is the number of functions that call each other in the search for a change of a lock.
const maxFreeHelpers = 4

// heldUntil tells if a run gets to the instruction at of fn with the lock key. The lock state shows that fn takes this lock, or, if onEntry is
// true, that its callers hold it. assumptions has the condition that such a run possibly needs.
func (ds *deadlockState) heldUntil(fn *ssa.Function, key engine.LockKey, at ssa.Instruction, onEntry bool) (assumptions []string, held bool) {
	changes := make(map[ssa.Instruction]lockChange)
	var starts, frees, returned []ssa.Instruction
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			change := ds.changeOf(fn, key, instr, 0)
			switch change {
			case changesNothing:
				continue
			case takesLock:
				starts = append(starts, instr)
			case freesLock:
				frees = append(frees, instr)
			case givesLockBack:
				returned = append(returned, instr)
			}
			changes[instr] = change
		}
	}
	if len(frees) == 0 || len(starts) == 0 && !onEntry {
		return nil, true // the lock state is correct, or the lock comes from code that this search does not know
	}
	stop := func(instr ssa.Instruction) bool { return changes[instr] == freesLock || changes[instr] == releasesLock }
	gets := func(to ssa.Instruction) (open *outcome.Open, found bool) {
		if onEntry {
			if open, found = ds.r.outcomes.WayTo(nil, to, stop, nil); found && open == nil {
				return nil, true
			}
		}
		for _, start := range starts {
			next, ok := ds.r.outcomes.WayPast(start, to, stop, nil)
			if ok && next == nil {
				return nil, true
			}
			if ok && !found {
				open, found = next, true
			}
		}
		return open, found
	}
	// A new mutex can go away again: old := s.mu; s.mu = other; s.mu = old. The name then refers to the locked mutex.
	for _, back := range returned {
		if slices.ContainsFunc(frees, func(free ssa.Instruction) bool {
			_, isStore := free.(*ssa.Store)
			if !isStore || !engine.MayPrecede(free, back, nil) {
				return false
			}
			_, found := gets(free)
			return found
		}) {
			starts = append(starts, back)
		}
	}
	open, held := gets(at)
	if open != nil {
		assumptions = []string{outcome.Doubt(ds.r.pass.Fset, open)}
	}
	return assumptions, held
}

// changeOf returns what instr does to the lock key of fn. A deferred call does nothing at its place.
func (ds *deadlockState) changeOf(fn *ssa.Function, key engine.LockKey, instr ssa.Instruction, depth int) lockChange {
	switch x := instr.(type) {
	case *ssa.Store:
		return changeByStore(key, x)
	case *ssa.Call:
		return ds.changeByCall(fn, key, &x.Call, depth)
	}
	return changesNothing
}

// changeByStore returns what a store does to the lock key. A store to an object that contains the lock, or the pointer to it, also changes it.
func changeByStore(key engine.LockKey, store *ssa.Store) lockChange {
	place, ok := engine.ResolveLockKey(store.Addr, store.Parent())
	if !ok {
		return changesNothing
	}
	path, ok := key.Under(place)
	if !ok {
		return changesNothing
	}
	if hasLock(store.Val, path, key, make(map[ssa.Value]bool)) {
		return givesLockBack
	}
	return freesLock
}

// hasLock reports whether the part of v with this field path is possibly the lock key, or a copy of it. The path is "" for v itself.
func hasLock(v ssa.Value, path string, key engine.LockKey, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	if from, ok := engine.ResolveLockKey(v, v.Parent()); ok {
		return from.Append(path) == key
	}
	switch x := v.(type) {
	case *ssa.Phi:
		return slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return hasLock(edge, path, key, seen) })
	case *ssa.Call: // s.with(name) can return a copy of its receiver
		return slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool {
			from, ok := engine.ResolveLockKey(loadedFrom(arg), x.Parent())
			if !ok {
				return false
			}
			_, ok = key.Under(from)
			return ok
		})
	case *ssa.UnOp:
		if from, ok := engine.ResolveLockKey(loadedFrom(x), x.Parent()); ok {
			return from.Append(path) == key // *s
		}
		if variable, ok := x.X.(*ssa.Alloc); ok {
			values := storedIn(variable, path)
			return slices.ContainsFunc(values, func(val partValue) bool { return hasLock(val.v, val.path, key, seen) })
		}
	}
	return false
}

// loadedFrom returns the address from which v is loaded, or v itself.
func loadedFrom(v ssa.Value) ssa.Value {
	if load, ok := v.(*ssa.UnOp); ok {
		if _, isPointer := load.X.Type().Underlying().(*types.Pointer); isPointer {
			return load.X
		}
	}
	return v
}

// partValue is the part of v with a field path.
type partValue struct {
	v    ssa.Value
	path string
}

// storedIn returns the values that the code gives to the part of a variable with this field path. A value for the field itself replaces the
// one from a value for the complete variable.
func storedIn(addr ssa.Value, path string) []partValue {
	var whole, parts []partValue
	name, rest, _ := strings.Cut(path, ".")
	for _, ref := range *addr.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr == addr {
				whole = append(whole, partValue{x.Val, path})
			}
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(x); ok && path != "" && field.Name() == name {
				parts = append(parts, storedIn(x, rest)...)
			}
		}
	}
	if len(parts) > 0 {
		return parts
	}
	return whole
}

// changeByCall returns what a call in fn does to the lock key when it returns. The functions of the package can also call each other.
func (ds *deadlockState) changeByCall(fn *ssa.Function, key engine.LockKey, call *ssa.CallCommon, depth int) lockChange {
	if lock, op, isKnown, ok := lockCall(call); ok {
		if used, ok := lockBehind(lock, make(map[ssa.Value]bool)); !ok || used != key || op.Try {
			return changesNothing
		}
		switch {
		case op.Acquire:
			return takesLock
		case isKnown:
			return releasesLock
		}
		return freesLock
	}
	callee := engine.Declared(call.StaticCallee())
	info := ds.r.sched.infos[callee]
	if info == nil || info.Opaque || info.Summary == nil || depth == maxFreeHelpers {
		return changesNothing
	}
	for _, inCallee := range keysInCallee(fn, key, call, callee) {
		isKey := func(t facts.LockTransition) bool { return t.Lock == inCallee }
		switch {
		case slices.ContainsFunc(info.Summary.Acquires, isKey):
			return takesLock
		case slices.ContainsFunc(info.Summary.Releases, isKey), ds.alwaysFrees(callee, inCallee, depth+1):
			return freesLock
		}
	}
	return changesNothing
}

// alwaysFrees reports whether no run of fn returns with the lock key, if its caller holds the lock. It looks only for code that the lock state
// does not know.
func (ds *deadlockState) alwaysFrees(fn *ssa.Function, key engine.LockKey, depth int) bool {
	type point struct {
		block *ssa.BasicBlock
		held  bool
	}
	frees := false
	seen := make(map[point]bool)
	var returnsHeld func(at point) bool // whether a run from at returns with the lock
	returnsHeld = func(at point) bool {
		if seen[at] {
			return false
		}
		seen[at] = true
		for _, instr := range at.block.Instrs {
			change := ds.changeOf(fn, key, instr, depth)
			if later, ok := instr.(*ssa.Defer); ok {
				change = ds.changeByCall(fn, key, &later.Call, depth)
			}
			switch change {
			case takesLock:
				if at.held {
					return true // the run waits here
				}
				at.held = true
			case givesLockBack:
				at.held = true
			case freesLock:
				frees, at.held = true, false
			case releasesLock:
				at.held = false
			}
			if _, returns := instr.(*ssa.Return); returns {
				return at.held
			}
		}
		for i, next := range at.block.Succs {
			if !engine.NeverTaken(at.block, i) && returnsHeld(point{next, at.held}) {
				return true
			}
		}
		return false
	}
	return !returnsHeld(point{fn.Blocks[0], true}) && frees
}

// keysInCallee returns the names of the lock key of fn in the function that call calls.
func keysInCallee(fn *ssa.Function, key engine.LockKey, call *ssa.CallCommon, callee *ssa.Function) (keys []engine.LockKey) {
	if callee.Parent() != nil {
		if key.IsGlobal() || engine.Frame(callee) == engine.Frame(fn) {
			keys = append(keys, key)
		}
		return keys
	}
	if key.IsGlobal() {
		keys = append(keys, key)
	}
	for i := range callee.Params {
		arg, ok := lockset.CallArg(call, callee, i)
		if !ok {
			continue
		}
		place, ok := lockBehind(arg, make(map[ssa.Value]bool))
		if !ok {
			continue
		}
		if path, ok := key.Under(place); ok {
			keys = append(keys, engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: i, FieldPath: path})
		}
	}
	return keys
}

// lockCall returns the lock and the operation of a call of a lock method, also through an interface or a method value. isKnown is true for a
// method of a mutex, for which the lock state is correct.
func lockCall(call *ssa.CallCommon) (lock ssa.Value, op engine.LockOp, isKnown, ok bool) {
	if call.IsInvoke() {
		op, ok = engine.LockOpOf(call.Method)
		return call.Value, op, false, ok
	}
	callee := call.StaticCallee()
	if callee == nil {
		return nil, op, false, false
	}
	method, isFunc := callee.Object().(*types.Func)
	if !isFunc {
		return nil, op, false, false
	}
	args := call.Args
	if value, isClosure := call.Value.(*ssa.MakeClosure); isClosure { // unlock := l.Unlock
		args = value.Bindings
	}
	if len(args) == 0 {
		return nil, op, false, false
	}
	if types.IsInterface(args[0].Type()) {
		op, ok = engine.LockOpOf(method)
		return args[0], op, false, ok
	}
	op, ok = engine.MutexOpOf(method)
	return args[0], op, true, ok
}

// lockBehind is engine.ResolveLockKey for a value that can also be an interface. For an interface with an object that embeds a mutex, such as
// sync.Locker(s), it returns the name of the mutex.
func lockBehind(v ssa.Value, seen map[ssa.Value]bool) (engine.LockKey, bool) {
	if seen[v] {
		return engine.LockKey{}, false
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.MakeInterface:
		key, ok := engine.ResolveLockKey(x.X, x.Parent())
		return key.Append(embeddedMutex(x.X.Type())), ok
	case *ssa.ChangeInterface:
		return lockBehind(x.X, seen)
	case *ssa.TypeAssert:
		if !x.CommaOk {
			return lockBehind(x.X, seen)
		}
	case *ssa.UnOp:
		if types.IsInterface(x.Type()) {
			if value, ok := engine.SoleValueAt(x); ok {
				return lockBehind(value, seen)
			}
		}
	case *ssa.Phi:
		if !types.IsInterface(x.Type()) {
			break
		}
		var key engine.LockKey
		for i, edge := range x.Edges {
			next, ok := lockBehind(edge, seen)
			if !ok || i > 0 && next != key {
				return engine.LockKey{}, false
			}
			key = next
		}
		return key, true
	}
	return engine.ResolveLockKey(v, v.Parent())
}

// embeddedMutex returns the field path of the embedded mutex whose method Unlock is a method of t, or "".
func embeddedMutex(t types.Type) string {
	method, index, _ := types.LookupFieldOrMethod(t, true, nil, "Unlock")
	if fn, ok := method.(*types.Func); !ok || !engine.IsMutexMethod(fn) {
		return ""
	}
	var path []string
	for _, i := range index[:len(index)-1] {
		owner, ok := engine.Deref(t).Underlying().(*types.Struct)
		if !ok {
			return ""
		}
		path = append(path, owner.Field(i).Name())
		t = owner.Field(i).Type()
	}
	return strings.Join(path, ".")
}
