package locks

import (
	"go/token"
	"go/types"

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
const assumesHeld = "The other code that can get the lock does not release it before."

// heldAssumption returns the assumption of a finding that needs the lock key of fn to stay held, or nil if the package shows all
// the code that can release it.
func (ds *deadlockState) heldAssumption(fn *ssa.Function, key engine.LockKey) []string {
	if ds.sharedLocks == nil {
		ds.findSharedLocks()
	}
	if id, _, ok := engine.CanonicalLockID(fn, key); ok && ds.sharedLocks[id] {
		return []string{assumesHeld}
	}
	return nil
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
				}
				if ok {
					ds.sharedLocks[lockIDOfField(key)] = true
				}
				for _, op := range instr.Operands(nil) {
					switch (*op).(type) {
					case *ssa.FieldAddr, *ssa.Global:
						ptr, ok := (*op).Type().Underlying().(*types.Pointer)
						if !ok || !engine.IsMutex(ptr.Elem()) || onlyLocks(instr, *op, 0) {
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

// releasedOnly returns the lock that call releases, if the function fi did not surely acquire it before. The owner of the lock can be
// from a place such as a package variable.
func releasedOnly(fi *lockset.FuncInfo, call ssa.CallInstruction) (engine.FieldKey, bool) {
	callee := call.Common().StaticCallee()
	if callee == nil || !lockset.IsLockOp(call.Common()) || callee.Name() != "Unlock" && callee.Name() != "RUnlock" {
		return engine.FieldKey{}, false
	}
	field, ok := call.Common().Args[0].(*ssa.FieldAddr)
	if !ok {
		return engine.FieldKey{}, false
	}
	if key, ok := engine.ResolveLockKey(field, fi.Fn); ok && dominatingAcquire(fi.Acquires, key, call) != nil {
		return engine.FieldKey{}, false
	}
	return engine.ResolveFieldKey(field)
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
