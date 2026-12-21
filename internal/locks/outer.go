package locks

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// This file finds a second lock that orders two accesses: a lock that all the
// callers hold, and that the functions of the accesses cannot name. In
//
//	func (c *client) On(id string) bool {
//		c.mu.Lock()
//		defer c.mu.Unlock()
//		return c.table.on(id)
//	}
//
// table has its own lock. An access of table without that lock is still
// ordered if each caller holds c.mu.

// outerLock is a lock that can order the accesses to the data of an object.
type outerLock struct {
	class lockClass
	// global is the lock, if it is in a package variable. If it is not, the
	// lock is in a struct that contains the object.
	global engine.LockKey
}

// ordered reports whether a lock other than c orders access a and each known
// write to the same data. It returns the reason.
//
// The premise of a finding is that the object with lock c owns the data. Thus
// it is enough to show that the other lock is one lock for each such object:
// a package variable, or a lock of the one object that contains the owner.
func (p *protection) ordered(a *dataAccess, c lockClass) (string, bool) {
	if a.from != nil && a.from.foreignMutated {
		return "", false // another package writes the data too
	}
	var writes []*dataAccess
	for _, w := range p.data[a.data] {
		if w.write && !w.private {
			writes = append(writes, w)
		}
	}
	if len(writes) == 0 {
		return "", false
	}
	// Each write must hold the lock, so the first one names all of them.
	for _, outer := range p.outerLocks(writes[0]) {
		if outer.class == c || p.aliased[outer.class] {
			continue
		}
		mode, way, ok := p.heldFor(a, c, outer)
		if !ok || !p.soleContainer(way) {
			continue
		}
		if !slices.ContainsFunc(writes, func(w *dataAccess) bool {
			wmode, wway, ok := p.heldFor(w, c, outer)
			// Two read locks do not order a write.
			return !ok || wway.steps != way.steps || mode != facts.LockExclusive && wmode != facts.LockExclusive
		}) {
			return fmt.Sprintf("all runs of the access and of the writes hold %s", outer.class), true
		}
	}
	return "", false
}

// outerLocks returns the locks that some run of a holds, in a fixed order.
func (p *protection) outerLocks(a *dataAccess) []outerLock {
	classes := make(map[lockClass]bool)
	if holder, ok := holderOf(a); ok {
		p.lockCandidates(a, holder, classes)
	}
	var out []outerLock
	for c := range classes {
		out = append(out, outerLock{class: c})
	}
	for k := range a.point.Locks {
		if c, ok := p.class(a.fi.Fn, k); ok && p.isOneLock(k) {
			out = append(out, outerLock{class: c, global: k})
		}
	}
	slices.SortFunc(out, func(a, b outerLock) int {
		return cmp.Or(strings.Compare(string(a.class), string(b.class)), strings.Compare(a.global.String(), b.global.String()))
	})
	return out
}

// isOneLock reports whether k always names the same lock: it is in a variable
// of this package, and no pointer leads to it. Code can assign another object
// to a pointer.
func (p *protection) isOneLock(k engine.LockKey) bool {
	if !k.IsGlobal() || k.PkgPath != p.pass.Pkg.Path() {
		return false
	}
	variable, ok := p.pass.Pkg.Scope().Lookup(k.Symbol).(*types.Var)
	if !ok {
		return false
	}
	t := variable.Type()
	for _, name := range splitPath(k.FieldPath) {
		field := fieldNamed(t, name)
		if field == nil {
			return false
		}
		t = field.Type()
	}
	_, isStruct := t.Underlying().(*types.Struct) // a pointer on the way has no such field
	return isStruct
}

// fieldNamed returns the field of struct type t with a name, or nil.
func fieldNamed(t types.Type, name string) *types.Var {
	if st, ok := t.Underlying().(*types.Struct); ok {
		for f := range st.Fields() {
			if f.Name() == name {
				return f
			}
		}
	}
	return nil
}

// holderOf names the object of the access, or the object with the map or slice
// that leads there.
func holderOf(a *dataAccess) (engine.LockKey, bool) {
	if key, ok := engine.ResolveLockKey(a.object(), a.fi.Fn); ok {
		return key, true
	}
	if a.from == nil || a.from.recv == nil {
		return engine.LockKey{}, false
	}
	key, ok := engine.ResolveLockKey(a.from.recv, a.fi.Fn)
	path, _, _ := strings.Cut(a.from.fieldPath, "[*]")
	return key.Append(path), ok
}

// container tells where an object is in the struct that has a lock. It is
// empty for the lock of a package variable.
type container struct {
	fn    *ssa.Function
	outer engine.LockKey // the struct, in the frame of fn
	steps string         // the fields from the struct to the object
}

// containerOf finds the struct with a lock of class c that contains object,
// and that lock.
func (p *protection) containerOf(fn *ssa.Function, object engine.LockKey, c lockClass) (container, engine.LockKey, bool) {
	lock, ok := p.lockOf(fn, object, c)
	if !ok {
		return container{}, engine.LockKey{}, false
	}
	outer := lock
	outer.FieldPath = strings.TrimSuffix(strings.TrimSuffix(lock.FieldPath, strings.SplitN(string(c), ".", 3)[2]), ".")
	steps := strings.TrimPrefix(strings.TrimPrefix(object.FieldPath, outer.FieldPath), ".")
	return container{fn: fn, outer: outer, steps: steps}, lock, true
}

// heldFor returns the weakest mode in which the runs that reach a hold the
// lock outer, and the place in the owner of that lock of the object that owns
// the data and lock c. It fails if some run is not known, does not hold the
// lock, or has the object in another place.
func (p *protection) heldFor(a *dataAccess, c lockClass, outer outerLock) (mode facts.LockMode, place container, ok bool) {
	var object engine.LockKey
	global := outer.global != engine.LockKey{}
	if !global {
		holder, ok := holderOf(a)
		if !ok {
			return facts.LockNone, container{}, false
		}
		owner, _, ok := p.containerOf(a.fi.Fn, holder, c)
		if !ok {
			return facts.LockNone, container{}, false
		}
		object = owner.outer
	}
	mode, found := facts.LockExclusive, false
	seen := make(map[wayKey]bool)
	var walk func(fn *ssa.Function, held lockset.Held, object engine.LockKey) bool
	walk = func(fn *ssa.Function, held lockset.Held, object engine.LockKey) bool {
		here, lock, named := container{}, outer.global, global
		if !global {
			here, lock, named = p.containerOf(fn, object, outer.class)
		}
		if m, ok := held.LocalMode(lock); named && ok {
			if found && here.steps != place.steps {
				return false
			}
			mode, place, found = min(mode, m), here, true
			return true
		}
		if p.mayRelease(fn, held, outer.class) || !p.callersKnown(fn) {
			return false
		}
		key := wayKey{fn: fn, object: object, c: outer.class}
		if seen[key] {
			return true // the other callers decide
		}
		seen[key] = true
		for _, site := range p.sched.callers[fn] {
			if p.inTestFile(site.Caller.Pos()) {
				continue
			}
			var arg engine.LockKey
			if !global {
				caller, inCaller, ok := p.objectAt(site, object)
				if !ok {
					return false
				}
				if caller.PrivateAt(site.Instr.Common().Args[object.ParamIdx], site.Instr) {
					continue
				}
				arg = inCaller
			}
			if !walk(site.Caller, site.Held, arg) {
				return false
			}
		}
		return true
	}
	ok = walk(a.fi.Fn, a.point.Held, object)
	return mode, place, ok && found
}

// mayRelease reports whether the change held to the locks of the callers of fn
// can release a lock of class c, under any name.
func (p *protection) mayRelease(fn *ssa.Function, held lockset.Held, c lockClass) bool {
	released, all := held.MayRelease()
	return all || slices.ContainsFunc(released, func(k engine.LockKey) bool {
		got, ok := p.class(fn, k)
		return !ok || got == c
	})
}

// callersKnown reports whether the package shows each call of fn. Code that
// the package does not contain cannot call a function without an exported
// name. A function that is a value, that runs as a goroutine, or that has the
// name of an interface method that the package calls has unknown callers.
func (p *protection) callersKnown(fn *ssa.Function) bool {
	return fn.Parent() == nil && !ast.IsExported(fn.Name()) && fn.Synthetic == "" && fn.Object() != nil &&
		fn.TypeParams().Len() == 0 && len(fn.TypeArgs()) == 0 &&
		len(p.sched.callers[fn]) > 0 && len(p.sched.starts[fn]) == 0 &&
		!p.sched.values[fn.Object()] && (fn.Signature.Recv() == nil || !p.sched.invokes[fn.Name()])
}

// soleContainer reports whether an object can be in one container only. This is
// true for a struct in the container. It is also true for a pointer if the
// package only assigns new objects to its field, each to one container.
func (p *protection) soleContainer(way container) bool {
	if way.steps == "" {
		return true
	}
	params := engine.Frame(way.fn).Params
	if way.outer.IsGlobal() || way.outer.ParamIdx >= len(params) {
		return false
	}
	t := params[way.outer.ParamIdx].Type()
	step := func(name string) *types.Var {
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		field := fieldNamed(t, name)
		if field != nil {
			t = field.Type()
		}
		return field
	}
	for _, name := range splitPath(way.outer.FieldPath) {
		if step(name) == nil {
			return false
		}
	}
	for i, name := range splitPath(way.steps) {
		field := step(name)
		if field == nil {
			return false
		}
		switch field.Type().Underlying().(type) {
		case *types.Struct:
		case *types.Pointer:
			// A copy of a struct also copies its pointers, and two objects then
			// share the pointee. Correct code does not copy the container,
			// because it has a lock. It can copy a struct in the container.
			if i > 0 || !p.ownsPointee(field) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ownsPointee reports whether each object behind field belongs to one struct:
// the package only assigns new objects to the field, and each object one time.
func (p *protection) ownsPointee(field *types.Var) bool {
	if field.Exported() || field.Pkg() != p.pass.Pkg {
		return false
	}
	assigned := false
	for _, fi := range p.locks.Funcs {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				fa, ok := instr.(*ssa.FieldAddr)
				if !ok || fieldVarOf(fa) != field {
					continue
				}
				for _, use := range *fa.Referrers() {
					switch x := use.(type) {
					case *ssa.UnOp:
						if x.Op == token.MUL {
							continue
						}
					case *ssa.FieldAddr, *ssa.DebugRef:
						continue
					case *ssa.Store:
						if x.Addr == fa && storesNewObject(x) {
							assigned = true
							continue
						}
					}
					return false // another alias of the field can change it
				}
			}
		}
	}
	return assigned
}

// storesNewObject reports whether store writes nil, or a new object that its
// function allocates and stores in no other place.
func storesNewObject(store *ssa.Store) bool {
	if c, ok := store.Val.(*ssa.Const); ok {
		return c.IsNil()
	}
	alloc, ok := store.Val.(*ssa.Alloc)
	if !ok || !alloc.Heap || alloc.Block() != store.Block() && inLoop(store.Block()) {
		return false
	}
	for _, use := range *alloc.Referrers() {
		switch x := use.(type) {
		case *ssa.FieldAddr, *ssa.DebugRef:
		case *ssa.Store:
			if x != store && x.Val == ssa.Value(alloc) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
