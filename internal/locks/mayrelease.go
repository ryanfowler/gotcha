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

// This file answers one question: can a call release a lock that its caller holds? The answer is no only if the code shows it. The answer is
// yes if the function can get the lock in a way that does not show its name: the lock, its sync.Cond, or a function that releases it is an
// argument, or goes into a variable. If gotcha does not know which function runs, the answer is no only for a lock that no code can release for
// a caller; see releaseSearch.isPrivate.
//
//	func runHook(hook func()) { hook() }
//
//	s.mu.Lock()
//	runHook(s.mu.Unlock)

// releaseSearch looks for a release of a lock in the functions that a call runs.
type releaseSearch struct {
	r    *runner
	name string // see searchRelease
	// counts reports whether a release is possibly one of the lock.
	counts func(*lockset.LockRelease) bool
	seen   map[*ssa.Function]bool
	// isPrivate is true if other packages cannot get the lock, and if in this package only the function that takes the lock releases it. A
	// function that gotcha does not know then never releases it for a caller.
	isPrivate bool
}

// searchRelease returns the search for the lock with this name; see lockset.LockClassName. The name is "" if it is not known.
func (r *runner) searchRelease(name string) *releaseSearch {
	counts := func(rel *lockset.LockRelease) bool {
		other, _, ok := lockset.LockClassName(rel.Fn, rel.Key, r.pass.Pkg, (*types.Named).Obj)
		return name == "" || !ok || other == name
	}
	isPrivate, ok := r.privateLocks[name]
	if !ok {
		isPrivate = name != "" && !token.IsExported(name[strings.LastIndexByte(name, '.')+1:])
		for fn, info := range r.sched.infos {
			isPrivate = isPrivate && !givesLock(fn, name) && !waitsForCond(fn) && !releasesForCaller(info, counts)
		}
		r.privateLocks[name] = isPrivate
	}
	return &releaseSearch{r: r, name: name, counts: counts, seen: make(map[*ssa.Function]bool), isPrivate: isPrivate}
}

// releasesForCaller reports whether the function releases a lock that it did not take. Only the releases for which counts is true count.
func releasesForCaller(fi *lockset.FuncInfo, counts func(*lockset.LockRelease) bool) bool {
	return slices.ContainsFunc(fi.Releases, func(rel *lockset.LockRelease) bool { return counts(rel) && !rel.HeldState().StrictLocal(rel.Key) })
}

// waitsForCond reports whether the code of fn has a call of the method Wait of sync.Cond.
func waitsForCond(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			return ok && engine.SSAFuncIs(call.Common().StaticCallee(), "(*sync.Cond).Wait")
		})
	})
}

// mayRelease reports whether the call possibly releases the lock. For a call in a function to whose arguments the search already looked,
// isKnown is true.
func (s *releaseSearch) mayRelease(call ssa.CallInstruction, isKnown bool) bool {
	common := call.Common()
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return false
	}
	if common.IsInvoke() {
		if op, ok := engine.LockOpOf(common.Method); ok {
			return !op.Acquire
		}
		if isWait(common.Method) {
			return !s.isPrivate
		}
	} else if callee := common.StaticCallee(); callee != nil {
		if method, ok := callee.Object().(*types.Func); ok {
			if op, ok := engine.MutexOpOf(method); ok {
				// The caller examines the releases that have a name.
				_, isNamed := engine.ResolveLockKey(common.Args[0], call.Parent())
				return !op.Acquire && !isNamed
			}
			if ofCond(method) {
				return isWait(method)
			}
		}
	}
	if slices.ContainsFunc(common.Args, func(arg ssa.Value) bool { return s.argumentMayRelease(arg) }) {
		return true
	}
	if callees := s.r.prog.Callees(call); len(callees) > 0 {
		return slices.ContainsFunc(callees, func(fn *ssa.Function) bool { return s.functionMayRelease(fn, true) })
	}
	if callee := common.StaticCallee(); callee != nil {
		return s.functionMayRelease(callee, true)
	}
	_, isParameter := common.Value.(*ssa.Parameter)
	return !s.isPrivate && (!isKnown || !isParameter || common.IsInvoke())
}

// argumentMayRelease reports whether a function that gets the value v can release the lock with it.
func (s *releaseSearch) argumentMayRelease(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return false
	case *ssa.ChangeType:
		return s.argumentMayRelease(x.X)
	case *ssa.MakeInterface:
		return isLockOrCond(x.X.Type()) || canRelease(x.X.Type()) || s.methodMayRelease(x) || s.argumentMayRelease(x.X)
	case *ssa.Slice:
		return slices.ContainsFunc(elementsOf(x), s.argumentMayRelease)
	}
	switch v.Type().Underlying().(type) {
	case *types.Signature:
		fn := engine.FuncValue(v)
		return fn == nil && !s.isPrivate || fn != nil && s.functionMayRelease(fn, false)
	case *types.Interface:
		return !s.isPrivate && canRelease(v.Type())
	}
	return isLockOrCond(v.Type())
}

// methodMayRelease reports whether code that gets the interface value can release the lock with a method of the object in it.
func (s *releaseSearch) methodMayRelease(box *ssa.MakeInterface) bool {
	if s.isPrivate {
		return false
	}
	prog := box.Parent().Prog
	methods := prog.MethodSets.MethodSet(box.X.Type())
	for i := range methods.Len() {
		if fn := prog.MethodValue(methods.At(i)); fn != nil && s.functionMayRelease(fn, false) {
			return true
		}
	}
	return false
}

// functionMayRelease reports whether a run of fn possibly releases the lock of its caller. isKnown is true if the search already examined the
// arguments.
func (s *releaseSearch) functionMayRelease(fn *ssa.Function, isKnown bool) bool {
	if isRelease(fn) {
		return true
	}
	if s.seen[fn] {
		return false
	}
	s.seen[fn] = true
	info := s.r.sched.infos[fn]
	if info == nil {
		if method, ok := fn.Object().(*types.Func); ok && fn.Synthetic != "" { // s.free without a call
			if source := fn.Prog.FuncValue(method.Origin()); source != nil && source != fn {
				return s.functionMayRelease(source, isKnown)
			}
		}
		// The package has no result for the code. A different package does not know the lock, but it can call a function of this package: with
		// an object that it got before, or with an argument of a type parameter. The standard library calls only what its arguments give.
		named := fn.Object()
		return !s.isPrivate && (len(fn.Blocks) > 0 || named == nil || named.Pkg() == nil || !engine.IsStdlibPkg(named.Pkg().Path()))
	}
	if givesLock(fn, s.name) || releasesForCaller(info, s.counts) {
		return true
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(ssa.CallInstruction); ok && s.mayRelease(call, isKnown) {
				return true
			}
		}
	}
	return false
}

// givesLock reports whether fn uses the lock with the name, a sync.Cond, or a function that releases the lock as a value. A call of a method of
// the lock is no such use.
func givesLock(fn *ssa.Function, name string) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			var receiver *ssa.Value
			switch x := instr.(type) {
			case *ssa.DebugRef:
				continue
			case *ssa.FieldAddr, *ssa.BinOp:
				continue
			case *ssa.UnOp:
				if x.Op == token.MUL {
					continue
				}
			case ssa.CallInstruction:
				if callee := x.Common().StaticCallee(); callee != nil && len(x.Common().Args) > 0 && isLockMethod(callee) {
					receiver = &x.Common().Args[0]
				}
			}
			for _, operand := range instr.Operands(nil) {
				if operand == receiver || *operand == nil {
					continue
				}
				if call, ok := instr.(ssa.CallInstruction); ok && operand == &call.Common().Value {
					continue
				}
				if closure, ok := instr.(*ssa.MakeClosure); ok && operand == &closure.Fn {
					continue // the bindings tell which lock it is
				}
				used, gives := *operand, isLockOrCond((*operand).Type())
				if value := engine.FuncValue(used); value != nil && isRelease(value) {
					gives = true
					if closure, ok := used.(*ssa.MakeClosure); ok {
						used = closure.Bindings[0] // the object of a method value such as s.mu.Unlock
					}
				}
				if gives && !isOtherLock(used, name) {
					return true
				}
			}
		}
	}
	return false
}

// isOtherLock reports whether v is surely not the lock with the name: it is a local variable, or a different field or package
// variable.
func isOtherLock(v ssa.Value, name string) bool {
	if bound, ok := v.(*ssa.FreeVar); ok {
		if v, ok = engine.CapturedValue(bound); !ok {
			return false
		}
	}
	if box, ok := v.(*ssa.MakeInterface); ok {
		v = box.X
	}
	switch x := v.(type) {
	case *ssa.Alloc:
		return name != "" && engine.IsMutex(engine.Deref(x.Type()))
	case *ssa.Global:
		return name != "" && engine.IsMutex(engine.Deref(x.Type())) && !strings.HasSuffix(name, "."+x.Name())
	case *ssa.FieldAddr:
		key, ok := engine.ResolveFieldKey(x)
		if !ok || name == "" || !engine.IsMutex(engine.Deref(x.Type())) {
			return false
		}
		if strings.Count(name, ".") == 2 { // pkg.Type.field
			return !strings.HasSuffix(name, "."+key.String())
		}
		return !strings.HasSuffix(name, "."+key.FieldName)
	}
	return false
}

// isLockMethod reports whether fn is a method of a lock or of sync.Cond.
func isLockMethod(fn *ssa.Function) bool {
	method, ok := fn.Object().(*types.Func)
	return ok && (engine.IsMutexMethod(method) || ofCond(method))
}

// isRelease reports whether fn is itself a method that releases a lock, also for a method value.
func isRelease(fn *ssa.Function) bool {
	method, ok := fn.Object().(*types.Func)
	if !ok {
		return false
	}
	op, isOp := engine.MutexOpOf(method)
	return isOp && !op.Acquire || ofCond(method) && isWait(method)
}

func ofCond(method *types.Func) bool {
	recv := method.Signature().Recv()
	return recv != nil && engine.TypeIs(recv.Type(), "*sync.Cond")
}

// isWait reports whether the method has the name and the signature of the method Wait of sync.Cond, which releases the lock during the wait.
func isWait(method *types.Func) bool {
	return method.Name() == "Wait" && method.Signature().Params().Len() == 0 && method.Signature().Results().Len() == 0
}

// canRelease reports whether the methods of the type t can release a lock, for all that its names and signatures tell.
func canRelease(t types.Type) bool {
	methods := types.NewMethodSet(t)
	for i := range methods.Len() {
		method, ok := methods.At(i).Obj().(*types.Func)
		if !ok {
			continue
		}
		if op, isOp := engine.LockOpOf(method); isOp && !op.Acquire || isWait(method) {
			return true
		}
	}
	return false
}

// isLockOrCond reports whether t is a pointer to a lock or to a sync.Cond, or the interface sync.Locker. A copy of a lock is a different lock.
func isLockOrCond(t types.Type) bool {
	_, isPointer := t.Underlying().(*types.Pointer)
	return isPointer && (engine.IsMutex(t) || engine.TypeIs(engine.Deref(t), "sync.Cond")) || engine.TypeIs(t, "sync.Locker")
}

// elementsOf returns the values that the code puts into the array of list, as for a call with a variable number of arguments.
func elementsOf(list *ssa.Slice) (elements []ssa.Value) {
	array, ok := list.X.(*ssa.Alloc)
	if !ok {
		return nil
	}
	for _, ref := range *array.Referrers() {
		if element, ok := ref.(*ssa.IndexAddr); ok {
			for _, use := range *element.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == ssa.Value(element) {
					elements = append(elements, store.Val)
				}
			}
		}
	}
	return elements
}
