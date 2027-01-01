package races

import (
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// applyForeign updates the held locks for a static call of a function of another package, and reports whether *held changed. The lock
// summary of the function tells what it does, so its name has no effect here:
//
//	guard.Enter(&s.mu) // func Enter(mu *sync.Mutex) { mu.Lock() }
//	s.n++
//	guard.Leave(&s.mu)
func (c *checker) applyForeign(call *ssa.Call, held *heldLocks, shared *bool) bool {
	callee := call.Call.StaticCallee()
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg() == c.pass.Pkg || engine.IsStdlibPkg(obj.Pkg().Path()) {
		return false
	}
	sum := c.foreignLocks[obj.Origin()]
	if sum == nil || sum.Opaque {
		return false
	}
	args := call.Call.Args
	if mc, ok := call.Call.Value.(*ssa.MakeClosure); ok && strings.HasPrefix(callee.Synthetic, "bound method") {
		args = append(slices.Clip(mc.Bindings), args...) // the receiver of a method value
	}
	changed := false
	for _, e := range sum.Effects() {
		switch {
		case e.Bits&facts.MayIfFree != 0:
			if e.Bits&facts.MustIfFree == 0 && !knowsOfLock(call, args, e) {
				continue
			}
			id := c.foreignLock(e.Lock, callee, args)
			exclusive := e.Mode != facts.LockShared || (*held)[id] || id == unknownLock
			changed = setHeld(held, shared, id, exclusive) || changed
		case e.Bits == facts.EffectRelease:
			if id := c.foreignLock(e.Lock, callee, args); id != unknownLock {
				changed = deleteHeld(held, shared, id) || changed
			}
		}
	}
	if sum.UnknownAcquired && sum.UnknownSurely {
		changed = setHeld(held, shared, unknownLock, true) || changed
	}
	return changed
}

// knowsOfLock reports whether the caller can know that a function took a lock that it takes only on some paths: the caller asks for the
// lock with a constant argument, or it uses a result that can tell, as for TryLock. A condition that the caller does not see, such as a
// setting of the other package, is no evidence of a lock.
func knowsOfLock(call *ssa.Call, args []ssa.Value, e facts.LockEffect) bool {
	if e.If != 0 {
		asks := true
		for i, arg := range args {
			if i >= 64 || e.If&(1<<i) == 0 {
				continue
			}
			k, ok := arg.(*ssa.Const)
			known := ok && k.Value != nil && k.Value.Kind() == constant.Bool
			if known && !constant.BoolVal(k.Value) {
				return false
			}
			asks = asks && known
		}
		if asks {
			return true
		}
	}
	tells := false
	for result := range call.Call.Signature().Results().Variables() {
		t := result.Type()
		basic, ok := t.Underlying().(*types.Basic)
		tells = tells || ok && basic.Kind() == types.Bool || types.Identical(t, types.Universe.Lookup("error").Type())
	}
	return tells && slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
		_, debug := ref.(*ssa.DebugRef)
		return !debug
	})
}

// foreignLock returns the name that the caller has for a lock of callee, or unknownLock.
func (c *checker) foreignLock(k engine.LockKey, callee *ssa.Function, args []ssa.Value) lockID {
	if k.IsGlobal() {
		return c.foreignVariable(k, callee)
	}
	if k.ParamIdx >= len(args) {
		return unknownLock
	}
	arg := args[k.ParamIdx]
	path := ""
	if k.FieldPath != "" {
		ptr, ok := arg.Type().Underlying().(*types.Pointer)
		if !ok {
			return unknownLock
		}
		if path, ok = locationPath(ptr.Elem(), k.FieldPath); !ok {
			return unknownLock
		}
	}
	return c.lockBehind(arg, path)
}

// foreignVariable is foreignLock for a lock that a package variable holds.
func (c *checker) foreignVariable(k engine.LockKey, callee *ssa.Function) lockID {
	// The program has only the variables that the package names.
	if pkg := callee.Prog.ImportedPackage(k.PkgPath); pkg != nil {
		if v := pkg.Var(k.Symbol); v != nil {
			path, ok := locationPath(engine.Deref(v.Type()), k.FieldPath)
			if !ok {
				return unknownLock
			}
			return c.lockBehind(v, path)
		}
	}
	return lockID{hidden: k.PkgPath + "." + k.String()}
}

// lockBehind returns the name of the lock at a path from v.
func (c *checker) lockBehind(v ssa.Value, path string) lockID {
	loc, ok := c.locator().Rebase(engine.Location{Path: path}, v)
	if !ok {
		return unknownLock
	}
	return newLockID(loc)
}

// locationPath returns the path of an engine.Location that leads from a variable of type t to the lock at the field path of a LockKey. A
// LockKey does not show the loads of pointers, but a Location does.
func locationPath(t types.Type, fields string) (path string, ok bool) {
	follow := func() {
		switch u := t.Underlying().(type) {
		case *types.Pointer:
			path, t = path+"*", u.Elem()
		case *types.Interface:
			path += "*"
		}
	}
	follow()
	if fields == "" {
		return path, true
	}
	for name := range strings.SplitSeq(fields, ".") {
		field := engine.FieldNamed(t, name)
		if field == nil {
			return "", false
		}
		path, t = path+"."+name, field.Type()
		follow()
	}
	return path, true
}
