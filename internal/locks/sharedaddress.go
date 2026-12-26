package locks

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// The lock state of a function does not know the code that gets a lock, or its owner, in a place that the analysis does not follow:
//
//	kept = &s.mu
//	release() // kept.Unlock()
//	s.mu.Lock()
//
// A finding about a lock that is still held needs an assumption if the package has such code.

// assumesHeld is the assumption about a lock that other code possibly releases.
const assumesHeld = "The other code that can get the lock does not lock or unlock it before."

// heldAssumption returns the assumption of a finding that needs the lock key of fn to stay held, or nil if the package shows all
// the code that can release it.
func (ds *deadlockState) heldAssumption(fn *ssa.Function, key engine.LockKey) []string {
	if ds.sharedLocks == nil {
		ds.findSharedLocks()
	}
	id, _, ok := engine.CanonicalLockID(fn, key)
	if ok && (ds.sharedLocks[id] || isExported(key) && ds.callsUnknown(fn, make(map[*ssa.Function]bool))) {
		return []string{assumesHeld}
	}
	return nil
}

// isExported reports whether other packages can use the lock.
func isExported(key engine.LockKey) bool {
	path := key.FieldPath
	if path == "" {
		path = key.Symbol
	}
	return path != "" && !slices.ContainsFunc(strings.Split(path, "."), func(name string) bool { return !token.IsExported(name) })
}

// callsUnknown reports whether fn, or a function that it calls, calls a function value that the package does not know, or gives one to
// a different package. The function can be from a package that releases a lock. seen has the functions that need no examination.
func (ds *deadlockState) callsUnknown(fn *ssa.Function, seen map[*ssa.Function]bool) bool {
	seen[fn] = true
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if !ok || call.Common().IsInvoke() {
			return false
		}
		if callee := call.Common().StaticCallee(); callee != nil {
			if len(callee.Blocks) == 0 {
				return slices.ContainsFunc(call.Common().Args, isUnknownFunc)
			}
			return !seen[callee] && ds.callsUnknown(callee, seen)
		}
		_, isBuiltin := call.Common().Value.(*ssa.Builtin)
		return !isBuiltin && !ds.r.prog.KnowsCallees(call)
	})
}

// isUnknownFunc reports whether v is a function, but the code does not show which one.
func isUnknownFunc(v ssa.Value) bool {
	_, isFunc := v.Type().Underlying().(*types.Signature)
	return isFunc && engine.FuncValue(v) == nil && !engine.IsNilConst(v)
}

// findSharedLocks finds the locks that code can release in a way that the lock state does not show.
func (ds *deadlockState) findSharedLocks() {
	ds.sharedLocks = make(map[string]bool)
	for _, fi := range ds.r.locks.Funcs {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				var key engine.FieldKey
				ok := false
				switch x := instr.(type) {
				case *ssa.MakeInterface:
					key, ok = embeddedLock(x)
				case ssa.CallInstruction:
					key, ok = releasedOnly(fi, x)
				case *ssa.Store:
					key, ok = keptPointer(x)
				}
				if ok {
					ds.sharedLocks[lockIDOfField(key)] = true
				}
				for _, op := range instr.Operands(nil) {
					switch (*op).(type) {
					case *ssa.FieldAddr, *ssa.Global, *ssa.UnOp: // also a field with a pointer to a mutex
						ptr, ok := (*op).Type().Underlying().(*types.Pointer)
						if !ok || !engine.IsMutex(ptr.Elem()) || onlyLocks(instr, *op, 0) || isKeptPointer(instr, *op) {
							continue
						}
						if id, ok := lockIDFromValue(fi.Fn, *op); ok {
							ds.sharedLocks[id] = true
						}
					}
				}
			}
		}
	}
}

func lockIDOfField(k engine.FieldKey) string { return k.PkgPath + "." + k.TypeName + "." + k.FieldName }

// releasedOnly returns the lock that call releases, if the function fi does not surely acquire it before. The owner of the lock can be
// from a place such as a package variable.
func releasedOnly(fi *lockset.FuncInfo, call ssa.CallInstruction) (engine.FieldKey, bool) {
	callee := call.Common().StaticCallee()
	if callee == nil || !lockset.IsLockOp(call.Common()) || callee.Name() != "Unlock" && callee.Name() != "RUnlock" {
		return engine.FieldKey{}, false
	}
	lock := call.Common().Args[0]
	field := fieldOf(lock)
	if field == nil {
		return engine.FieldKey{}, false
	}
	if acquiresBefore(fi, lock, field, call) {
		return engine.FieldKey{}, false
	}
	return engine.ResolveFieldKey(field)
}

// acquiresBefore reports whether the function fi acquires the lock before release, which releases it. The lock is the value lock, from
// field.
func acquiresBefore(fi *lockset.FuncInfo, lock ssa.Value, field *ssa.FieldAddr, release ssa.CallInstruction) bool {
	before := func(acquire ssa.Instruction) bool {
		return engine.Dominates(acquire, release) || isDeferredUntil(release, acquire)
	}
	key, known := engine.ResolveLockKey(lock, fi.Fn)
	if known {
		return slices.ContainsFunc(fi.Acquires, func(acq *lockset.LockAcquire) bool { return acq.Key == key && before(acq.Instr) })
	}
	// The object has no name, for example in a goroutine.
	return engine.AnyInstr(fi.Fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !lockset.IsLockOp(&call.Call) || !before(call) {
			return false
		}
		if name := call.Call.StaticCallee().Name(); name != "Lock" && name != "RLock" {
			return false
		}
		acquired := fieldOf(call.Call.Args[0])
		return acquired != nil && acquired.Field == field.Field && engine.Origin(acquired.X) == engine.Origin(field.X)
	})
}

// isDeferredUntil reports whether call is a deferred call that runs only after the instruction at.
func isDeferredUntil(call ssa.CallInstruction, at ssa.Instruction) bool {
	if _, ok := call.(*ssa.Defer); !ok || !engine.Dominates(call, at) {
		return false
	}
	return !engine.AnyInstr(call.Parent(), func(instr ssa.Instruction) bool {
		_, isReturn := instr.(*ssa.Return)
		return isReturn && engine.Dominates(call, instr) && !engine.Dominates(at, instr)
	})
}

// fieldOf returns the address of the field that has the lock, or a pointer to it. It returns nil for a different lock.
func fieldOf(lock ssa.Value) *ssa.FieldAddr {
	if load, ok := lock.(*ssa.UnOp); ok {
		lock = load.X
	}
	field, _ := lock.(*ssa.FieldAddr)
	return field
}

func isMutexValue(t types.Type) bool {
	_, isPointer := t.Underlying().(*types.Pointer)
	return !isPointer && engine.IsMutex(t)
}

// keptPointer returns the lock whose field gets a pointer to a mutex that other code can also have.
func keptPointer(store *ssa.Store) (engine.FieldKey, bool) {
	field, ok := store.Addr.(*ssa.FieldAddr)
	ptr, ok2 := store.Val.Type().Underlying().(*types.Pointer)
	if !ok || !ok2 || !engine.IsMutex(ptr.Elem()) {
		return engine.FieldKey{}, false
	}
	if made, ok := store.Val.(*ssa.Alloc); ok && !slices.ContainsFunc(*made.Referrers(), func(ref ssa.Instruction) bool {
		_, isDebug := ref.(*ssa.DebugRef)
		return ref != store && !isDebug
	}) {
		return engine.FieldKey{}, false
	}
	return engine.ResolveFieldKey(field)
}

// isKeptPointer reports whether instr gives a value to the field addr, which has a pointer to a mutex; see keptPointer.
func isKeptPointer(instr ssa.Instruction, addr ssa.Value) bool {
	store, ok := instr.(*ssa.Store)
	_, isField := addr.(*ssa.FieldAddr)
	return ok && isField && store.Addr == addr && !isMutexValue(store.Val.Type())
}

// embeddedLock returns the embedded mutex of a value that becomes an interface with the method Unlock, such as sync.Locker.
func embeddedLock(boxed *ssa.MakeInterface) (engine.FieldKey, bool) {
	unlock := func(t types.Type) []int {
		obj, index, _ := types.LookupFieldOrMethod(t, true, nil, "Unlock")
		if _, ok := obj.(*types.Func); !ok {
			return nil
		}
		return index
	}
	index := unlock(boxed.X.Type())
	if len(index) < 2 || unlock(boxed.Type()) == nil {
		return engine.FieldKey{}, false
	}
	t := boxed.X.Type()
	for i, field := range index[:len(index)-1] {
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		owner, ok := t.Underlying().(*types.Struct)
		if !ok {
			break
		}
		if named, ok := types.Unalias(t).(*types.Named); ok && i == len(index)-2 && named.Obj().Pkg() != nil {
			return engine.FieldKey{PkgPath: named.Obj().Pkg().Path(), TypeName: named.Obj().Name(), FieldName: owner.Field(field).Name()}, true
		}
		t = owner.Field(field).Type()
	}
	return engine.FieldKey{}, false
}

const maxLockHelpers = 4 // functions that give the address of a lock to each other

// onlyLocks reports whether instr, which uses the address lock of a mutex, only locks or unlocks it. The analysis of the lock state
// knows such a use, also in a function of the program that gets the address.
func onlyLocks(instr ssa.Instruction, lock ssa.Value, depth int) bool {
	switch x := instr.(type) {
	case *ssa.DebugRef:
		return true
	case *ssa.UnOp:
		return x.Op == token.MUL
	case *ssa.MakeInterface: // sync.NewCond(&s.mu)
		for _, ref := range *x.Referrers() {
			call, ok := ref.(*ssa.Call)
			if !ok || !engine.SSAFuncIs(call.Call.StaticCallee(), "sync.NewCond") {
				return false
			}
		}
		return true
	case *ssa.Go:
		return false
	case ssa.CallInstruction:
		common := x.Common()
		if common.IsInvoke() {
			return false
		}
		if lockset.IsLockOp(common) {
			return true
		}
		fn := common.StaticCallee()
		if fn == nil || depth == maxLockHelpers {
			return false
		}
		for i, arg := range common.Args {
			if arg != lock {
				continue
			}
			if i >= len(fn.Params) || len(fn.Blocks) == 0 {
				return false
			}
			for _, ref := range *fn.Params[i].Referrers() {
				if !onlyLocks(ref, fn.Params[i], depth+1) {
					return false
				}
			}
		}
		return true
	}
	return false
}
