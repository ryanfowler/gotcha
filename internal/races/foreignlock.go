package races

import (
	"go/constant"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// foreignCall is a static call of a function of another package.
type foreignCall struct {
	callee *ssa.Function
	sum    *facts.LockSummary // nil if the function has no effect on a lock, or if the effect is not known
	args   []ssa.Value        // also the receiver
}

// foreignCallOf returns the description of a call, or false if it is not a static call of a function of another package. The functions of the
// standard library do not return with a lock that is important for their caller, apart from those of package sync.
func (c *checker) foreignCallOf(call *ssa.Call) (foreignCall, bool) {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return foreignCall{}, false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg() == c.pass.Pkg || engine.IsStdlibPkg(obj.Pkg().Path()) {
		return foreignCall{}, false
	}
	f := foreignCall{callee: callee, sum: c.foreignLocks[obj.Origin()], args: call.Call.Args}
	if mc, ok := call.Call.Value.(*ssa.MakeClosure); ok && strings.HasPrefix(callee.Synthetic, "bound method") {
		f.args = append(slices.Clip(mc.Bindings), f.args...) // the receiver of a method value
	}
	return f, true
}

// applyForeign updates the held locks for a static call of a function of another package, and reports whether *held changed. The lock
// summary of the function tells what it does, so its name has no effect here:
//
//	guard.Enter(&s.mu) // func Enter(mu *sync.Mutex) { mu.Lock() }
//	s.n++
//	guard.Leave(&s.mu)
//
// A lock that the function takes or releases only on some paths becomes a possible lock. known is true if the facts of the function tell each
// lock that it takes. Its name then tells nothing more.
func (c *checker) applyForeign(call *ssa.Call, held *heldLocks, shared *bool) (changed, known bool) {
	f, ok := c.foreignCallOf(call)
	if !ok {
		return false, false
	}
	// A lock can also use other operations, such as a compare-and-swap next to a read lock.
	fact, ok := c.orders.foreignFact(f.callee)
	known = ok && channel(fact.Acquire)&^byLock == 0
	if f.sum == nil {
		return false, known
	}
	if f.sum.Opaque {
		return false, false
	}
	for _, e := range f.sum.Effects() {
		asked := asks(f.args, e.If)
		if asked == asksNot {
			continue
		}
		surely := e.Sure && asked == asksSurely
		id := c.foreignLock(e.Lock, f)
		switch {
		case e.Bits&facts.MayIfFree != 0:
			// A lock that the user can disable has a method such as Lock. The caller then knows that it needs no lock.
			optional := nameLooksLikeLock(f.callee.Name()) && !tellsSuccess(f.callee)
			surely = surely || e.Bits&facts.MustIfFree != 0 || optional
			exclusive := e.Mode != facts.LockShared || (*held)[id] || id == unknownLock
			id.possible = !surely
			changed = setHeld(held, shared, id, exclusive) || changed
		case e.Bits == facts.EffectRelease || surely:
			changed = releaseForeign(held, shared, id) || changed
		case e.Bits&facts.MustIfHeld == 0:
			changed = doubtHeld(held, shared, id) || changed
		}
	}
	if f.sum.UnknownAcquired {
		changed = setHeld(held, shared, lockID{possible: !f.sum.UnknownSurely}, true) || changed
	}
	if f.sum.UnknownReleased {
		changed = doubtHeld(held, shared, unknownLock) || changed
		if slices.ContainsFunc(f.args, hasLockPointers) {
			for _, id := range slices.Collect(maps.Keys(*held)) {
				if !id.possible {
					changed = doubtHeld(held, shared, id) || changed
				}
			}
		}
	}
	return changed, known
}

// releaseForeign removes a lock that a function surely releases. If the function that takes it gave it no name, it is possibly the unknown
// lock.
func releaseForeign(held *heldLocks, shared *bool, id lockID) bool {
	possible := id
	possible.possible = true
	sure, maybe := id != unknownLock && deleteHeld(held, shared, id), id != unknownLock && deleteHeld(held, shared, possible)
	return sure || maybe || doubtHeld(held, shared, unknownLock)
}

// hasLockPointers reports whether v is a list or a map of pointers to locks. A function that releases one of them possibly releases a lock
// that the caller holds under a different name.
func hasLockPointers(v ssa.Value) bool {
	t := engine.Deref(v.Type()).Underlying()
	var elem types.Type
	switch t := t.(type) {
	case *types.Slice:
		elem = t.Elem()
	case *types.Array:
		elem = t.Elem()
	case *types.Map:
		elem = t.Elem()
	default:
		return false
	}
	_, isPointer := elem.Underlying().(*types.Pointer)
	return isPointer && engine.IsMutex(elem) || engine.IsNamed(elem, "sync", "Locker")
}

// heldOnEdge returns the locks that can be held on the edge from b to its successor i. A possible lock is sure there if the edge tells that
// the function which takes it was successful, as in if guard.Attempt(&s.mu).
func (c *checker) heldOnEdge(b *ssa.BasicBlock, i int, held heldLocks) heldLocks {
	if !held.hasPossible() {
		return held
	}
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok {
		return held
	}
	v, success := engine.SuccessTest(branch.Cond, i == 0)
	call, result := engine.ResultOf(v)
	if call == nil || !success {
		return held
	}
	f, ok := c.foreignCallOf(call)
	if !ok || f.sum == nil {
		return held
	}
	shared := true
	for _, e := range f.sum.Effects() {
		if e.Result != result+1 {
			continue
		}
		id := c.foreignLock(e.Lock, f)
		possible := id
		possible.possible = true
		if exclusive, ok := held[possible]; ok { // no other call released it
			deleteHeld(&held, &shared, possible)
			setHeld(&held, &shared, id, exclusive || held[id])
		}
	}
	return held
}

// asking tells whether the arguments of a call ask for a change that depends on boolean parameters.
type asking uint8

const (
	asksMaybe asking = iota
	asksSurely
	asksNot
)

// asks tells whether args has the constant true for all the parameters params, or false for one of them.
func asks(args []ssa.Value, params uint64) asking {
	result := asksSurely
	if params>>len(args) != 0 {
		result = asksMaybe // the call does not show all arguments
	}
	for i, arg := range args {
		if i >= 64 || params&(1<<i) == 0 {
			continue
		}
		k, ok := arg.(*ssa.Const)
		if !ok || k.Value == nil || k.Value.Kind() != constant.Bool {
			result = asksMaybe
		} else if !constant.BoolVal(k.Value) {
			return asksNot
		}
	}
	return result
}

// tellsSuccess reports whether a result of fn can tell that it took a lock.
func tellsSuccess(fn *ssa.Function) bool {
	for result := range fn.Signature.Results().Variables() {
		if isBool, isError := engine.TellsSuccess(result.Type()); isBool || isError {
			return true
		}
	}
	return false
}

// foreignLock returns the name that the caller has for a lock k in the summary of the function, or unknownLock.
func (c *checker) foreignLock(k engine.LockKey, f foreignCall) lockID {
	if k.IsGlobal() {
		return c.foreignVariable(k, f)
	}
	if k.ParamIdx >= len(f.args) {
		return unknownLock
	}
	arg := f.args[k.ParamIdx]
	if k.FieldPath == "" {
		return c.lockBehind(arg, "")
	}
	if ptr, ok := arg.Type().Underlying().(*types.Pointer); ok {
		if path, ok := k.LocationPath(ptr.Elem()); ok {
			return c.lockBehind(arg, path)
		}
	} else if path, ok := k.LocationPath(arg.Type()); ok && strings.Contains(path, "*") {
		return c.lockBehind(arg, path) // a struct with a pointer to the lock: each copy leads to one lock
	}
	return unknownLock
}

// foreignVariable is foreignLock for a lock that a package variable holds.
func (c *checker) foreignVariable(k engine.LockKey, f foreignCall) lockID {
	// The program has only the variables that the package names.
	if pkg := f.callee.Prog.ImportedPackage(k.PkgPath); pkg != nil {
		if v := pkg.Var(k.Symbol); v != nil {
			if path, ok := k.LocationPath(engine.Deref(v.Type())); ok {
				return c.lockBehind(v, path)
			}
			return unknownLock
		}
	}
	id := lockID{hidden: k.PkgPath + "." + k.Symbol}
	if k.FieldPath != "" {
		id.path = "." + k.FieldPath
	}
	if !slices.Contains(f.sum.Direct, k) {
		id.path = "*" + id.path // a different variable can have a pointer to the same lock
	}
	return id
}

// lockBehind returns the name of the lock at a path from v.
func (c *checker) lockBehind(v ssa.Value, path string) lockID {
	loc, ok := c.locator().Rebase(engine.Location{Path: path}, v)
	if !ok {
		return unknownLock
	}
	return newLockID(loc)
}
