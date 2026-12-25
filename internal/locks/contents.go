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

// This file separates a field from the data behind it. A lock often protects
// the contents of a map or of an object, and the field with the reference
// never changes after construction. In
//
//	func (t *table) get(k string) int {
//		m := t.items // no lock is necessary
//		t.mu.Lock()
//		defer t.mu.Unlock()
//		return m[k]
//	}
//
// only the use of the contents needs the lock.

// loadsReference reports whether access a without lock g only loads a
// reference from field f, and no code can change the field at the same time.
// Each use of the contents that a leads to must hold g.
func (r *runner) loadsReference(s *structStats, f *fieldStats, a *access, g guardID) bool {
	load, ok := a.touch.At().(*ssa.UnOp)
	if !ok || a.touch.Kind == accessWrite || !r.assignedOnlyBeforeUse(s, f) {
		return false
	}
	switch t := f.v.Type().Underlying().(type) {
	case *types.Map, *types.Slice:
	case *types.Pointer:
		if r.foreignObject(t) && (!contentsNeed(f, g) || onlyCallsMethods(load) && locksItself(t.Elem(), 0)) {
			return true
		}
	default:
		return false
	}
	u := contentUses{runner: r, access: a, guard: g, seen: make(map[usedValue]bool)}
	return u.follow(load, &useFrame{fi: r.sched.infos[a.touch.Fn]})
}

// assignedOnlyBeforeUse reports whether the package assigns field f only
// while it makes the object. Changes to the contents do not count.
func (r *runner) assignedOnlyBeforeUse(s *structStats, f *fieldStats) bool {
	if f.v.Exported() && s.obj.Exported() || r.structHasWholeStore(s.obj.Type()) || r.addressTaken(f.v) {
		return false
	}
	return !slices.ContainsFunc(f.accesses, func(o *access) bool {
		t := o.touch
		return t.Kind == accessWrite && !t.Contents && !t.Private && (!t.InTest || r.cfg.IncludeTests) &&
			!completes(t.Addr, t.At())
	})
}

// addressTaken reports whether the package uses the address of field v for
// more than a load or a store. Other code can then change the field.
func (r *runner) addressTaken(v *types.Var) bool {
	if r.taken == nil {
		r.taken = make(map[*types.Var]bool)
		for _, fi := range r.locks.Funcs {
			for _, b := range fi.Fn.Blocks {
				for _, instr := range b.Instrs {
					if fa, ok := instr.(*ssa.FieldAddr); ok && slices.ContainsFunc(*fa.Referrers(), func(use ssa.Instruction) bool { return !loadsOrStores(use, fa) }) {
						r.taken[fieldVarOf(fa)] = true
					}
				}
			}
		}
	}
	return r.taken[v]
}

// loadsOrStores reports whether use only loads or stores the variable at addr.
func loadsOrStores(use ssa.Instruction, addr ssa.Value) bool {
	switch x := use.(type) {
	case *ssa.DebugRef:
		return true
	case *ssa.UnOp:
		return x.Op == token.MUL
	case *ssa.Store:
		return x.Addr == addr
	}
	return false
}

// foreignObject reports whether t points to a struct of another package. That
// package decides how its object is safe.
func (r *runner) foreignObject(t *types.Pointer) bool {
	named, ok := types.Unalias(t.Elem()).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg() != r.pass.Pkg
}

// onlyReceives reports whether access a only receives from the connection in field f,
// and the accesses with lock g do not receive. Each direction of a connection has its
// own state, and a lock for the senders is not for the one goroutine that receives:
//
//	msg, err := s.stream.Recv()
//
//	s.sendMu.Lock()
//	err := s.stream.Send(msg)
//	s.sendMu.Unlock()
func (r *runner) onlyReceives(s *structStats, f *fieldStats, a *access, g guardID) bool {
	ptr, ok := f.v.Type().Underlying().(*types.Pointer)
	if !ok || !r.foreignObject(ptr) || !receives(a) || !r.assignedOnlyBeforeUse(s, f) {
		return false
	}
	return !slices.ContainsFunc(f.accesses, func(o *access) bool {
		_, holds := o.guards[g]
		return (holds || o.maybe[g]) && receives(o)
	})
}

// receives reports whether access a only calls methods of a connection that receive a
// message. A method Read is not enough: the data of a bytes.Buffer has one state.
func receives(a *access) bool {
	receiving := func(use ssa.Instruction) bool {
		site, ok := use.(ssa.CallInstruction)
		if !ok || site.Common().StaticCallee() == nil || len(site.Common().Args) == 0 {
			return false
		}
		conn, ok := site.Common().Args[0].(*ssa.UnOp)
		if !ok || conn.X != a.touch.Addr {
			return false
		}
		switch site.Common().StaticCallee().Name() {
		case "Receive", "Recv", "RecvMsg", "ReceiveMessage", "ReadMessage":
			return true
		}
		return false
	}
	// The access is the call itself if the method changes the object.
	load, ok := a.touch.At().(*ssa.UnOp)
	if !ok {
		return receiving(a.touch.At())
	}
	return !slices.ContainsFunc(*load.Referrers(), func(use ssa.Instruction) bool {
		_, debug := use.(*ssa.DebugRef)
		return !debug && !receiving(use)
	})
}

// onlyCallsMethods reports whether the code uses the object that load gets only
// as the receiver of method calls.
func onlyCallsMethods(load *ssa.UnOp) bool {
	calls := 0
	for _, use := range *load.Referrers() {
		if _, ok := use.(*ssa.DebugRef); ok {
			continue
		}
		site, ok := use.(ssa.CallInstruction)
		if !ok {
			return false
		}
		callee := site.Common().StaticCallee()
		if callee == nil || callee.Signature.Recv() == nil || slices.Index(site.Common().Args, ssa.Value(load)) != 0 ||
			slices.Contains(site.Common().Args[1:], ssa.Value(load)) {
			return false
		}
		calls++
	}
	return calls > 0
}

// locksItself reports whether an object of struct type t has a lock of its own,
// or keeps its data in a part of the same package that has one. The methods of
// such an object do not depend on a lock of their caller. The lock of the caller
// then has another purpose, such as to keep two calls together. This looks only at
// the types, and not at the code of the methods.
func locksItself(t types.Type, depth int) bool {
	const maxParts = 2 // a store with a manager that has the lock
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || depth == maxParts {
		return false
	}
	st, ok := named.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for field := range st.Fields() {
		if isLock(field.Type()) {
			return true
		}
	}
	for field := range st.Fields() {
		ptr, ok := field.Type().Underlying().(*types.Pointer)
		if !ok {
			continue
		}
		part, ok := types.Unalias(ptr.Elem()).(*types.Named)
		if ok && part.Obj().Pkg() == named.Obj().Pkg() && locksItself(part, depth+1) {
			return true
		}
	}
	return false
}

// isLock reports whether t is a lock of package sync, a pointer to one, or a
// condition variable, which has a lock.
func isLock(t types.Type) bool {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != "sync" {
		return false
	}
	name := named.Obj().Name()
	return name == "Mutex" || name == "RWMutex" || name == "Cond"
}

// contentsNeed reports whether some change to the contents of f holds lock g.
// If no change does, the accesses with the lock are reads that need it for
// another reason, and the lock on one more read orders nothing.
func contentsNeed(f *fieldStats, g guardID) bool {
	return slices.ContainsFunc(f.accesses, func(o *access) bool {
		_, holds := o.guards[g]
		return o.touch.Kind == accessWrite && !o.touch.Private && (holds || o.maybe[g] || o.touch.Ambiguous)
	})
}

// completes is like constructs. It also accepts an object that a function of
// the package made and returned, and an object in a named result.
func completes(addr ssa.Value, at ssa.Instruction) bool {
	if constructs(addr, at) {
		return true
	}
	switch root := engine.ObjectRoot(addr).(type) {
	case *ssa.UnOp:
		cell, ok := root.X.(*ssa.Alloc)
		if !ok || cell.Parent() != at.Parent() {
			return false
		}
		object, ok := soleObject(cell)
		return ok && engine.Dominates(object, at) && noGoBefore(at, object)
	case *ssa.Call:
		return root.Parent() == at.Parent() && returnsNewObject(root, 0) && noGoBefore(at, root)
	case *ssa.Extract:
		call, ok := root.Tuple.(*ssa.Call)
		return ok && call.Parent() == at.Parent() && returnsNewObject(call, root.Index) && noGoBefore(at, call)
	}
	return false
}

// soleObject returns the one object that the function assigns to the variable
// cell. The other assignments, such as those of return statements, are nil or
// the variable itself.
func soleObject(cell *ssa.Alloc) (*ssa.Alloc, bool) {
	var object *ssa.Alloc
	for _, use := range *cell.Referrers() {
		switch x := use.(type) {
		case *ssa.Store:
			if x.Addr != cell {
				return nil, false
			}
			if c, ok := x.Val.(*ssa.Const); ok && c.IsNil() {
				continue
			}
			if load, ok := x.Val.(*ssa.UnOp); ok && load.Op == token.MUL && load.X == cell {
				continue
			}
			alloc, ok := x.Val.(*ssa.Alloc)
			if !ok || object != nil {
				return nil, false
			}
			object = alloc
		case *ssa.MakeClosure:
			fv := x.Fn.(*ssa.Function).FreeVars[slices.Index(x.Bindings, ssa.Value(cell))]
			for _, inner := range *fv.Referrers() {
				if load, ok := inner.(*ssa.UnOp); !ok || load.Op != token.MUL {
					return nil, false
				}
			}
		case *ssa.UnOp, *ssa.DebugRef:
		default:
			return nil, false
		}
	}
	return object, object != nil
}

// returnsNewObject reports whether result i of call is always an object that
// the callee makes, or nil, and the callee starts no goroutine.
func returnsNewObject(call *ssa.Call, i int) bool {
	callee := staticCalleeOrigin(&call.Call)
	if callee == nil || callee.Pkg == nil || callee.Pkg != call.Parent().Pkg {
		return false
	}
	found := false
	for _, b := range callee.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Go:
				return false
			case *ssa.Return:
				if b == callee.Recover {
					continue
				}
				v := engine.ReturnedValue(x, i)
				if c, ok := v.(*ssa.Const); ok && c.IsNil() {
					continue
				}
				object, ok := engine.ObjectRoot(v).(*ssa.Alloc)
				if !ok || object.Parent() != callee {
					return false
				}
				found = true
			}
		}
	}
	return found
}

// useFrame is a function that gets the reference, with the call that passes
// it. The function of the load has no call.
type useFrame struct {
	fi   *lockset.FuncInfo
	call *lockset.CallSite
	up   *useFrame
}

// maxUseDepth is the maximum number of calls that contentUses follows.
const maxUseDepth = 3

// contentUses follows a reference from its load to the uses of the contents.
type contentUses struct {
	*runner
	access *access
	guard  guardID
	seen   map[usedValue]bool
}

// usedValue is a value in one run of its function. Two calls of one function
// can hold different locks.
type usedValue struct {
	v  ssa.Value
	at *useFrame
}

// follow reports whether each use of reference v, a value of the function of
// at, is safe: it does not use the contents, or it holds the guard.
func (u *contentUses) follow(v ssa.Value, at *useFrame) bool {
	if at.fi == nil || v.Referrers() == nil {
		return false
	}
	if u.seen[usedValue{v, at}] {
		return true
	}
	u.seen[usedValue{v, at}] = true
	for _, use := range *v.Referrers() {
		if !u.safe(v, use, at) {
			return false
		}
	}
	return true
}

func (u *contentUses) safe(v ssa.Value, use ssa.Instruction, at *useFrame) bool {
	switch x := use.(type) {
	case *ssa.DebugRef:
		return true
	case *ssa.BinOp:
		return isNilComparison(x, v)
	case *ssa.Phi, *ssa.ChangeType, *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.Slice, *ssa.Range:
		return u.follow(x.(ssa.Value), at)
	case *ssa.Lookup, *ssa.Next:
		return u.holds(use, at)
	case *ssa.MapUpdate:
		return x.Map == v && u.holds(use, at)
	case *ssa.UnOp:
		return x.Op == token.MUL && u.holds(use, at)
	case *ssa.IndexAddr:
		return u.partSafe(x, at)
	case *ssa.FieldAddr:
		return u.fixedPart(x, at) || u.partSafe(x, at)
	case *ssa.Store:
		return x.Val == v && u.keeps(x.Addr, at)
	case ssa.CallInstruction:
		return u.callSafe(v, x, at)
	}
	return false
}

// partSafe reports whether each use of addr, a part of the contents, holds the
// guard.
func (u *contentUses) partSafe(addr ssa.Value, at *useFrame) bool {
	for _, use := range *addr.Referrers() {
		if call, ok := use.(ssa.CallInstruction); ok {
			if !u.callSafe(addr, call, at) {
				return false
			}
		} else if _, debug := use.(*ssa.DebugRef); !debug && (!loadsOrStores(use, addr) || !u.holds(use, at)) {
			return false
		}
	}
	return true
}

// fixedPart reports whether fa selects a field of the contents that is safe
// without a lock: a synchronization primitive, or a field that never changes
// after construction. If the field is a reference, the uses of the data behind
// it must be safe too.
func (u *contentUses) fixedPart(fa *ssa.FieldAddr, at *useFrame) bool {
	fv := fieldVarOf(fa)
	key, ok := engine.ResolveFieldKey(fa)
	if fv == nil || !ok {
		return false
	}
	// Code can replace a pointer to a primitive.
	if _, ptr := fv.Type().Underlying().(*types.Pointer); !ptr && engine.IsSyncPrimitive(fv.Type()) {
		return true
	}
	if key.PkgPath != u.pass.Pkg.Path() || fv.Exported() || u.structHasWholeStore(deref(fa.X.Type())) || u.fieldMayMutateAfterInit(key) {
		return false
	}
	switch t := fv.Type().Underlying().(type) {
	case *types.Basic, *types.Chan, *types.Interface, *types.Signature:
		return true
	case *types.Pointer:
		if u.foreignObject(t) {
			return true
		}
	case *types.Map, *types.Slice:
	default:
		return false
	}
	return !slices.ContainsFunc(*fa.Referrers(), func(use ssa.Instruction) bool {
		load, ok := use.(*ssa.UnOp)
		return ok && !u.follow(load, at)
	})
}

// keeps reports whether a store of the reference at addr is safe. addr is a
// local variable, or the same field of another object with the same lock. The
// rule checks the accesses to that field too.
func (u *contentUses) keeps(addr ssa.Value, at *useFrame) bool {
	switch x := addr.(type) {
	case *ssa.FieldAddr:
		key, ok := engine.ResolveFieldKey(x)
		return ok && key == u.access.touch.Field && u.sharesGuard(x.X)
	case *ssa.IndexAddr: // the arguments of a variadic call
		cell, ok := x.X.(*ssa.Alloc)
		return ok && u.keeps(cell, at)
	case *ssa.Alloc:
		if u.seen[usedValue{x, at}] {
			return true
		}
		u.seen[usedValue{x, at}] = true
		for _, use := range *x.Referrers() {
			switch y := use.(type) {
			case *ssa.DebugRef, *ssa.IndexAddr:
				continue
			case *ssa.Store:
				if y.Addr == x {
					continue
				}
			case *ssa.UnOp:
				if y.Op == token.MUL && u.follow(y, at) {
					continue
				}
			case *ssa.Slice:
				if u.follow(y, at) {
					continue
				}
			}
			return false
		}
		return true
	}
	return false
}

func (u *contentUses) callSafe(v ssa.Value, call ssa.CallInstruction, at *useFrame) bool {
	if _, ok := call.(*ssa.Call); !ok {
		return false // a go or defer statement uses the reference later
	}
	if readsHeader(v, call.Common()) {
		return true
	}
	callee := call.Common().StaticCallee()
	if callee != nil && callee.Origin() != nil {
		callee = callee.Origin()
	}
	if callee == nil || u.sched.infos[callee] == nil {
		// Code of another package seldom keeps the reference.
		return u.holds(call, at)
	}
	site := siteOf(at.fi, call)
	depth := 0
	for f := at; f != nil; f = f.up {
		depth++
	}
	if site == nil || depth > maxUseDepth || callee.Parent() != nil {
		return false
	}
	args := call.Common().Args
	if len(args) != len(callee.Params) {
		return false
	}
	for i, arg := range args {
		if arg == v && !u.follow(callee.Params[i], &useFrame{fi: u.sched.infos[callee], call: site, up: at}) {
			return false
		}
	}
	return true
}

// readsHeader reports whether call only gets the length or the capacity of slice
// v. They are part of the reference. The length of a map is part of its contents.
func readsHeader(v ssa.Value, call *ssa.CallCommon) bool {
	b, ok := call.Value.(*ssa.Builtin)
	if !ok || b.Name() != "len" && b.Name() != "cap" {
		return false
	}
	_, ok = v.Type().Underlying().(*types.Slice)
	return ok
}

// holds reports whether the guard of the access is held at instr. A caller in
// the chain of calls can hold it.
func (u *contentUses) holds(instr ssa.Instruction, at *useFrame) bool {
	for f := at; f != nil; f = f.up {
		var locks lockset.LockSet
		if point, ok := f.fi.PointAt(instr); ok {
			locks = point.Locks
		} else if site := siteOf(f.fi, instr); site != nil {
			locks, _, _ = f.fi.Entry.Extend(site.Held)
		}
		for k := range locks {
			ok := true
			for g := f; ok && g.up != nil; g = g.up {
				k, ok = lockset.KeyInCaller(k, g.call.Instr.Common(), g.fi.Fn, g.up.fi.Fn)
			}
			if !ok {
				continue
			}
			if got, ok := guardOf(u.access.touch, k); ok && got == u.guard {
				return true
			}
		}
		if f.up == nil || len(f.fi.Releases) > 0 {
			return false // the function can release the lock of its caller
		}
		instr = f.call.Instr
	}
	return false
}

// sharesGuard reports whether object, which gets a copy of the reference, has
// the lock of the original. An object with a nil lock is safe too: its methods
// cannot take a lock.
func (u *contentUses) sharesGuard(object ssa.Value) bool {
	load, ok := u.access.touch.At().(*ssa.UnOp)
	if !ok || object.Parent() != load.Parent() {
		return false
	}
	if u.guard.global {
		return true
	}
	original := load.X.(*ssa.FieldAddr).X
	st, ok := deref(object.Type()).Underlying().(*types.Struct)
	if !ok || object.Referrers() == nil {
		return false
	}
	i := 0
	for i < st.NumFields() && st.Field(i).Name() != u.guard.name {
		i++
	}
	if i == st.NumFields() {
		return false
	}
	if _, ok := st.Field(i).Type().Underlying().(*types.Pointer); !ok {
		return false // each object has its own lock
	}
	for _, use := range *object.Referrers() {
		fa, ok := use.(*ssa.FieldAddr)
		if !ok || fa.Field != i {
			continue
		}
		for _, use := range *fa.Referrers() {
			store, ok := use.(*ssa.Store)
			if !ok {
				continue
			}
			lock, ok := store.Val.(*ssa.UnOp)
			if !ok {
				return false
			}
			from, ok := lock.X.(*ssa.FieldAddr)
			if !ok || from.Field != i || from.X != original {
				return false
			}
		}
	}
	return true
}

func siteOf(fi *lockset.FuncInfo, instr ssa.Instruction) *lockset.CallSite {
	if i := slices.IndexFunc(fi.Calls, func(c *lockset.CallSite) bool { return ssa.Instruction(c.Instr) == instr }); i >= 0 {
		return fi.Calls[i]
	}
	return nil
}

func deref(t types.Type) types.Type {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		return ptr.Elem()
	}
	return t
}

// setBefore reports whether field f has its final value at access a: the
// function of a called a function that assigns the field if it is nil, always
// with lock g held, and no other code assigns it, as in
//
//	q.mu.Lock()
//	q.init() // if q.ch == nil { q.ch = make(chan int) }
//	q.mu.Unlock()
//	q.ch <- 1
//
// The setter can also take the lock itself.
func (r *runner) setBefore(s *structStats, f *fieldStats, a *access, g guardID) bool {
	if a.touch.Kind == accessWrite || !a.touch.BaseOK || f.v.Exported() && s.obj.Exported() ||
		r.structHasWholeStore(s.obj.Type()) || r.addressTaken(f.v) {
		return false
	}
	var setter *ssa.Function
	for _, o := range f.accesses {
		t := o.touch
		if t.Kind != accessWrite || t.Contents || t.InTest && !r.cfg.IncludeTests || t.Private && !setsNil(t) {
			continue
		}
		if _, holds := o.guards[g]; !holds || !setsNil(t) || setter != nil && setter != t.Fn {
			return false
		}
		setter = t.Fn
	}
	if setter == nil || setter.Parent() != nil {
		return false
	}
	fi, own := r.sched.infos[a.touch.Fn], r.sched.infos[setter]
	if fi == nil || own == nil {
		return false
	}
	takesLock := len(own.Entry.Locks) == 0 && len(own.Entry.Maybe) == 0
	for _, site := range fi.Calls {
		if site.Async || staticCalleeOrigin(site.Instr.Common()) != setter || !engine.Dominates(site.Instr, a.touch.At()) {
			continue
		}
		if _, deferred := site.Instr.(*ssa.Defer); deferred {
			continue
		}
		if takesLock && sameReceiver(site, a) {
			return true
		}
		held, _, _ := fi.Entry.Extend(site.Held)
		for k := range held {
			if got, ok := guardOf(a.touch, k); ok && got == g && sameReceiver(site, a) {
				return true
			}
		}
	}
	return false
}

// setBeforeStart reports whether field f has its final value at access a: only
// goroutines run a, and the one function that assigns the field, with lock g held
// and only if it has no value, starts them after that:
//
//	if d.timer == nil {
//		d.timer = time.NewTimer(d.period)
//	}
//	go d.wait()
func (r *runner) setBeforeStart(s *structStats, f *fieldStats, a *access, g guardID) bool {
	store := r.soleStore(s, f, a, g)
	if store == nil || !r.isSetOnce(store) {
		return false
	}
	check := store.Block().Idom()
	return r.startedOnlyBy(a, func(site ssa.Instruction) bool {
		return site.Parent() == store.Parent() && check.Dominates(site.Block())
	})
}

// setByStarter is like setBeforeStart, but the function that starts the goroutines always
// assigns the field, as a method Start does. The code seldom calls it two times.
func (r *runner) setByStarter(s *structStats, f *fieldStats, a *access, g guardID) bool {
	store := r.soleStore(s, f, a, g)
	return store != nil && r.startedOnlyBy(a, func(site ssa.Instruction) bool {
		return site.Parent() == store.Parent() && engine.Dominates(store, site)
	})
}

// isSetOnce reports whether a store to a field runs only if the field has its zero value.
func (r *runner) isSetOnce(store *ssa.Store) bool {
	field, ok := store.Addr.(*ssa.FieldAddr)
	return ok && onlyIfZero(store, func(fa *ssa.FieldAddr) bool { return fa.X == field.X && fa.Field == field.Field })
}

// soleStore returns the one store that assigns field f after the construction, if a reads
// the field and the store holds lock g. It returns nil otherwise.
func (r *runner) soleStore(s *structStats, f *fieldStats, a *access, g guardID) *ssa.Store {
	if a.touch.Kind == accessWrite || f.v.Exported() && s.obj.Exported() || r.structHasWholeStore(s.obj.Type()) || r.addressTaken(f.v) {
		return nil
	}
	var sole *ssa.Store
	for _, o := range f.accesses {
		t := o.touch
		if t.Kind != accessWrite || t.Contents || t.Private || t.InTest && !r.cfg.IncludeTests {
			continue
		}
		store, ok := t.At().(*ssa.Store)
		if _, holds := o.guards[g]; !ok || !holds || sole != nil {
			return nil
		}
		sole = store
	}
	return sole
}

// startedOnlyBy reports whether only goroutines run access a, and isStart accepts each
// instruction that starts one of them.
func (r *runner) startedOnlyBy(a *access, isStart func(ssa.Instruction) bool) bool {
	sched := r.sched
	runs := sched.roots(a.touch.At(), anyRoot)
	return len(runs) > 0 && !slices.ContainsFunc(runs, func(run root) bool {
		return !run.started || slices.ContainsFunc(sched.starts[run.fn], func(site *lockset.CallSite) bool {
			return !isStart(site.Instr)
		})
	})
}

// sameReceiver reports whether site calls a method of the object of access a.
func sameReceiver(site *lockset.CallSite, a *access) bool {
	args := site.Instr.Common().Args
	if len(args) == 0 {
		return false
	}
	key, ok := engine.ResolveLockKey(args[0], site.Caller)
	return ok && key == a.touch.Base
}

// setsNil reports whether write t gives a new value to a field of the receiver
// if the field is nil, and the function does this in each run.
func setsNil(t *lockset.Touch) bool {
	store, ok := t.At().(*ssa.Store)
	if !ok || !t.BaseOK || t.Base.ParamIdx != 0 || t.Base.FieldPath != "" || t.Base.IsGlobal() {
		return false
	}
	switch x := store.Val.(type) {
	case *ssa.MakeChan, *ssa.MakeMap, *ssa.Alloc:
	case *ssa.Slice: // make([]byte, 10)
		if size, ok := x.High.(*ssa.Const); !ok || size.Int64() == 0 {
			return false
		}
	default:
		return false
	}
	if !onlyIfZero(store, func(fa *ssa.FieldAddr) bool { return fa.X == t.Addr.X && fa.Field == t.Addr.Field }) {
		return false
	}
	// The check is the last branch before the store. It must run before each
	// return.
	check := store.Block().Idom()
	return check != nil && !slices.ContainsFunc(t.Fn.Blocks, func(b *ssa.BasicBlock) bool {
		_, returns := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return returns && b != t.Fn.Recover && !check.Dominates(b)
	})
}

// startsUse reports whether access a is in a Start method, before the method
// can start a goroutine, and no other code assigns the field after construction. The
// other code that uses the object runs after Start.
func (r *runner) startsUse(s *structStats, f *fieldStats, a *access) bool {
	fn := a.touch.Fn
	if fn.Parent() != nil || fn.Signature.Recv() == nil || !strings.EqualFold(fn.Name(), "start") ||
		r.structHasWholeStore(s.obj.Type()) || r.addressTaken(f.v) || r.mayStartBefore(a.touch.At()) {
		return false
	}
	return !slices.ContainsFunc(f.accesses, func(o *access) bool {
		t := o.touch
		return t.Kind == accessWrite && !t.Contents && !t.Private && t.Fn != fn && (!t.InTest || r.cfg.IncludeTests)
	})
}

// mayStartBefore reports whether the function of at can start a goroutine
// before at, also in a function of the package that it calls.
func (r *runner) mayStartBefore(at ssa.Instruction) bool {
	for _, b := range at.Parent().Blocks {
		for _, instr := range b.Instrs {
			starts := false
			switch x := instr.(type) {
			case *ssa.Go:
				starts = true
			case *ssa.Call:
				callee := x.Call.StaticCallee()
				starts = callee != nil && r.localFuncMaySpawn(callee, nil)
			}
			if starts && engine.MayPrecede(instr, at, nil) {
				return true
			}
		}
	}
	return false
}
