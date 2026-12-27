package engine

import "go/types"

// IsSyncPrimitive reports whether t is a type that is safe for concurrent
// use by design: a type of package sync or sync/atomic, a pointer to one,
// or an array of them. A slice or a map of such types is not: the
// container itself is not safe to change.
//
// A channel is safe to use, but a field that holds a channel is not safe
// to assign. Thus a channel is not such a type. A field that keeps its
// channel needs no lock.
func IsSyncPrimitive(t types.Type) bool {
	for range MaxSteps {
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

// IsSelfLocking reports whether t is a struct value that carries its own
// mutex. Taking the address of such a field to call a method on it is
// not an unsynchronized access: the field's type guards itself.
func IsSelfLocking(t types.Type) bool {
	st, ok := t.Underlying().(*types.Struct)
	return ok && HasMutexField(st)
}

// HasMutexField reports whether the struct has a field, named or
// embedded, whose type is sync.Mutex, sync.RWMutex, or a pointer to one. It
// does not examine the fields of a nested struct: the mutex of a nested struct
// guards that struct, and not the other fields of st.
func HasMutexField(st *types.Struct) bool {
	for i := range st.NumFields() {
		if IsMutex(st.Field(i).Type()) {
			return true
		}
	}
	return false
}

// IsMutex reports whether t is sync.Mutex, sync.RWMutex, or a pointer to one.
func IsMutex(t types.Type) bool {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "sync" {
		return false
	}
	return named.Obj().Name() == "Mutex" || named.Obj().Name() == "RWMutex"
}

// LockOp is what a method such as RLock or TryLock does to its lock.
type LockOp struct {
	Acquire bool // false for a release
	Shared  bool // the operation is for readers
	Try     bool // the method does not wait, and returns whether it got the lock
}

// LockOpOf returns the operation of a method that has the name and the signature of a lock
// method of sync.RWMutex. The method can be of any type, such as an interface. ok is false
// for all other methods.
func LockOpOf(m *types.Func) (op LockOp, ok bool) {
	switch m.Name() {
	case "Lock":
		op = LockOp{Acquire: true}
	case "RLock":
		op = LockOp{Acquire: true, Shared: true}
	case "TryLock":
		op = LockOp{Acquire: true, Try: true}
	case "TryRLock":
		op = LockOp{Acquire: true, Shared: true, Try: true}
	case "Unlock":
	case "RUnlock":
		op = LockOp{Shared: true}
	default:
		return LockOp{}, false
	}
	sig := m.Signature()
	if sig.Params().Len() != 0 {
		return LockOp{}, false
	}
	if op.Try {
		ok = sig.Results().Len() == 1 && types.Identical(sig.Results().At(0).Type(), types.Typ[types.Bool])
	} else {
		ok = sig.Results().Len() == 0
	}
	if !ok {
		return LockOp{}, false
	}
	return op, true
}

// IsLockMethod reports whether m is a lock method, see LockOpOf, of a type that has the methods Lock and Unlock, as sync.Locker does.
func IsLockMethod(m *types.Func) bool {
	if _, ok := LockOpOf(m); !ok || m.Signature().Recv() == nil {
		return false
	}
	named, ok := types.Unalias(Deref(m.Signature().Recv().Type())).(*types.Named)
	if !ok {
		return false
	}
	var lock, unlock bool
	for method := range named.Methods() {
		if op, ok := LockOpOf(method); ok && !op.Shared && !op.Try {
			lock, unlock = lock || op.Acquire, unlock || !op.Acquire
		}
	}
	return lock && unlock
}

// MutexOpOf is like LockOpOf, but only for the methods of sync.Mutex and sync.RWMutex.
func MutexOpOf(m *types.Func) (op LockOp, ok bool) {
	if !IsMutexMethod(m) {
		return LockOp{}, false
	}
	return LockOpOf(m)
}

// IsMutexMethod reports whether m is a method of sync.Mutex or sync.RWMutex. The method
// RLocker is one too, but it is no lock operation.
func IsMutexMethod(m *types.Func) bool {
	recv := m.Signature().Recv()
	return recv != nil && IsMutex(recv.Type())
}

// Deref returns the element type of t if it is a pointer, or t itself.
func Deref(t types.Type) types.Type {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		return ptr.Elem()
	}
	return t
}

// IsMap reports whether the underlying type of t is a map.
func IsMap(t types.Type) bool {
	_, ok := t.Underlying().(*types.Map)
	return ok
}

// IsChan reports whether the underlying type of t is a channel.
func IsChan(t types.Type) bool {
	_, ok := t.Underlying().(*types.Chan)
	return ok
}

// FieldNamed returns the field of struct type t with the given name, or nil.
func FieldNamed(t types.Type, name string) *types.Var {
	if st, ok := t.Underlying().(*types.Struct); ok {
		for f := range st.Fields() {
			if f.Name() == name {
				return f
			}
		}
	}
	return nil
}
