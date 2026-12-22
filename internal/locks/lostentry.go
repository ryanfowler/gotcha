package locks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A function that looks for the entry of a key, and makes the entry if there is none,
// must do both under one lock:
//
//	c.mu.RLock()
//	e, ok := c.entries[key]
//	c.mu.RUnlock()
//	if !ok {
//		e = &entry{}
//		c.mu.Lock()
//		c.entries[key] = e // replaces the entry of another goroutine
//		c.mu.Unlock()
//	}
//	e.add(n) // lost
//
// Two goroutines can find no entry, and each then makes one. The second store replaces
// the first entry, and the program loses the changes to it. If no code changes an entry
// after the store, as in a cache of computed values, the code is correct.

// mapUse is a lookup in a map or a store to a map, or a call of Load or Store of a
// sync.Map.
type mapUse struct {
	instr ssa.Instruction
	m     engine.Location
	key   ssa.Value
	value ssa.Value // the result of a lookup, or the new value of a store
	store bool
	sync  bool // a sync.Map
}

// checkLostEntries reports the stores that can replace the entry of another goroutine.
func (r *runner) checkLostEntries() {
	for _, fi := range r.locks.Funcs {
		if r.inTestFile(fi.Fn.Pos()) && !r.cfg.IncludeTests {
			continue
		}
		var lookups, stores []mapUse
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				if use, ok := mapUseOf(instr); ok && use.store {
					stores = append(stores, use)
				} else if ok {
					lookups = append(lookups, use)
				}
			}
		}
		for _, store := range stores {
			for _, lookup := range lookups {
				if r.reportLostEntry(fi, lookup, store, lookups) {
					break
				}
			}
		}
	}
}

func (r *runner) reportLostEntry(fi *lockset.FuncInfo, lookup, store mapUse, lookups []mapUse) bool {
	if store.sync != lookup.sync || !sameLocation(store.m, lookup.m) || !sameKey(lookup, store) || isRandomName(store.key) ||
		!storesIfMissing(lookup.value, store.instr) || !r.isNew(store.value) ||
		!r.canInterleave(fi, lookup, store, lookups) || !r.runsTwice(store.instr) {
		return false
	}
	value := store.value
	if mi, ok := value.(*ssa.MakeInterface); ok {
		value = mi.X
	}
	change, label := r.laterChange(value, store.instr, 0, nil), "the function changes the value here"
	if change == nil {
		if change = returned(value); change == nil || !hasMutableState(value.Type()) {
			return false
		}
		label = "the function returns the value, which has its own mutex or atomic state"
	}
	name := store.m.String()
	f := report.Emit(r.pass, report.RuleLostMapEntry, store.instr.Pos(),
		fmt.Sprintf("%s:%s", engine.Frame(fi.Fn).RelString(r.pass.Pkg), name),
		fmt.Sprintf("this store to %s can replace the entry that another goroutine made after the lookup at line %d; the changes to the first entry are then lost",
			name, r.pass.Fset.Position(lookup.instr.Pos()).Line),
		[]report.Evidence{
			{Pos: lookup.instr.Pos(), Label: "two goroutines find no entry for the key here"},
			{Pos: store.instr.Pos(), Label: "each stores a new entry; the second replaces the first", Kind: report.StepConflict},
			{Pos: change.Pos(), Label: label},
		})
	f.Title = fmt.Sprintf("a new entry of %s can replace the entry of another goroutine", name)
	r.findings = append(r.findings, f)
	return true
}

// mapUseOf returns the lookup or the store that instr does.
func mapUseOf(instr ssa.Instruction) (mapUse, bool) {
	use := mapUse{instr: instr}
	var m ssa.Value
	switch x := instr.(type) {
	case *ssa.Lookup:
		if !isMap(x.X.Type()) {
			return use, false
		}
		m, use.key, use.value = x.X, x.Index, x
	case *ssa.MapUpdate:
		m, use.key, use.value, use.store = x.Map, x.Key, x.Value, true
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if callee == nil {
			return use, false
		}
		use.sync = true
		switch callee.String() {
		case "(*sync.Map).Load":
			m, use.key, use.value = x.Call.Args[0], x.Call.Args[1], x
		case "(*sync.Map).Store":
			m, use.key, use.value, use.store = x.Call.Args[0], x.Call.Args[1], x.Call.Args[2], true
		default:
			return use, false
		}
	default:
		return use, false
	}
	var ok bool
	use.m, ok = variableOf(m)
	return use, ok
}

// variableOf returns the variable that v is loaded from or, for a sync.Map, that v
// points to.
func variableOf(v ssa.Value) (engine.Location, bool) {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	return (engine.Locator{}).Locate(v)
}

// sameKey reports whether two uses of a map have the same key. A key that a variable
// holds is the same if the function does not store to the variable between the uses.
func sameKey(first, second mapUse) bool {
	a, b := first.key, second.key
	for {
		// An int and an int64 are different keys of a map[any]T.
		if !types.Identical(a.Type(), b.Type()) {
			return false
		}
		x, okX := a.(*ssa.MakeInterface)
		y, okY := b.(*ssa.MakeInterface)
		if !okX || !okY {
			break
		}
		a, b = x.X, y.X
	}
	if a == b {
		return true
	}
	if x, ok := a.(*ssa.Const); ok {
		y, ok := b.(*ssa.Const)
		return ok && x.Value != nil && y.Value != nil && x.Value.ExactString() == y.Value.ExactString()
	}
	x, okX := variableOf(a)
	y, okY := variableOf(b)
	return okX && okY && sameLocation(x, y) && !storesBetween(first.instr, second.instr, x)
}

// isRandomName reports whether v is a new random name, such as a UUID. Two goroutines
// do not get the same one. A random number can be from a small range.
func isRandomName(v ssa.Value) bool {
	for {
		mi, ok := v.(*ssa.MakeInterface)
		if !ok {
			break
		}
		v = mi.X
	}
	if b, ok := v.Type().Underlying().(*types.Basic); ok && b.Info()&types.IsString == 0 {
		return false
	}
	return isRandom(v)
}

// isRandom reports whether v comes from a source of random values: a call of a package
// that gives them, a method of a random value, or a function without arguments that
// makes such a call.
func isRandom(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Extract:
		return isRandom(x.Tuple)
	case *ssa.Convert:
		return isRandom(x.X)
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		return callee != nil && (fromRandomPackage(callee) || slices.ContainsFunc(x.Call.Args, isRandom) ||
			callee.Signature.Params().Len() == 0 && callsRandom(callee, 2))
	}
	return false
}

// callsRandom reports whether fn, or a function that it calls, to the depth, gets a
// random value.
func callsRandom(fn *ssa.Function, depth int) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if callee := call.Call.StaticCallee(); callee != nil &&
				(fromRandomPackage(callee) || depth > 0 && callsRandom(callee, depth-1)) {
				return true
			}
		}
	}
	return false
}

func fromRandomPackage(fn *ssa.Function) bool {
	if fn.Object() == nil || fn.Object().Pkg() == nil {
		return false
	}
	switch fn.Object().Pkg().Path() {
	case "crypto/rand", "math/rand", "math/rand/v2", "github.com/google/uuid", "github.com/gofrs/uuid", "github.com/satori/go.uuid", "github.com/rs/xid", "github.com/segmentio/ksuid", "github.com/oklog/ulid/v2", "github.com/matoous/go-nanoid/v2":
		return true
	}
	return false
}

func sameLocation(a, b engine.Location) bool { return a.Root == b.Root && a.Path == b.Path }

// storesBetween reports whether the function can store to l after a and before b.
func storesBetween(a, b ssa.Instruction, l engine.Location) bool {
	for _, block := range a.Parent().Blocks {
		for _, instr := range block.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			if to, ok := (engine.Locator{}).Locate(store.Addr); ok && sameLocation(to, l) && runsAfter(a, store, nil) && runsAfter(store, b, nil) {
				return true
			}
		}
	}
	return false
}

// storesIfMissing reports whether a condition on the result of a lookup decides
// whether the store at runs.
func storesIfMissing(result ssa.Value, at ssa.Instruction) bool {
	decides := false
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		cond := branch.Cond
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond, holds = not.X, !holds
		}
		if cmp, ok := cond.(*ssa.BinOp); ok && isNilConst(cmp.Y) && (cmp.Op == token.EQL && holds || cmp.Op == token.NEQ && !holds) {
			decides = decides || partOf(cmp.X, result)
		} else if found, ok := cond.(*ssa.Extract); ok && !holds && found.Index == 1 {
			decides = decides || partOf(found, result)
		} else if cond == result && !holds {
			decides = true // the value of a map[K]bool
		}
	})
	return decides
}

// partOf reports whether v is result, or one of the values in the tuple result.
func partOf(v, result ssa.Value) bool {
	if x, ok := v.(*ssa.Extract); ok {
		v = x.Tuple
	}
	return v == result
}

// isNew reports whether v is an object that the function makes, or that a function
// without other references to it returns.
func (r *runner) isNew(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.MakeInterface:
		return r.isNew(x.X)
	case *ssa.Alloc:
		return x.Heap
	case *ssa.MakeMap:
		return true
	case *ssa.Extract:
		return x.Index == 0 && r.isNew(x.Tuple)
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if callee == nil {
			return false
		}
		if fi := r.funcInfo[callee]; fi != nil {
			return fi.Summary.ReturnsFresh
		}
		obj, _ := callee.Object().(*types.Func)
		sum, ok := r.locks.ForeignSummary(obj)
		return ok && sum.ReturnsFresh
	}
	return false
}

// reserves reports whether the function, before it releases the lock of lookup, records
// that it makes the entry, and stores the entry only if no other goroutine had recorded
// this:
//
//	if s.making[key] { ... } // another goroutine makes the entry
//	s.making[key] = true
//	s.mu.Unlock()
//
// The other goroutines then wait, or leave the entry alone.
func reserves(fi *lockset.FuncInfo, lookup, store mapUse, lookups []mapUse) bool {
	released := func(instr ssa.Instruction) bool {
		return slices.ContainsFunc(fi.Releases, func(l *lockset.LockRelease) bool { return !l.IsDefer && l.Instr == instr })
	}
	// records reports whether the function sets the variable or the map at l.
	records := func(l engine.Location) bool {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				var to engine.Location
				var ok bool
				switch x := instr.(type) {
				case *ssa.MapUpdate:
					to, ok = variableOf(x.Map)
				case *ssa.Store:
					to, ok = (engine.Locator{}).Locate(x.Addr)
				}
				if ok && sameLocation(to, l) && instr != store.instr && runsAfter(lookup.instr, instr, nil) &&
					engine.Reaches(lookup.instr, instr, released, nil) {
					return true
				}
			}
		}
		return false
	}
	for _, l := range lookups {
		if !sameLocation(l.m, store.m) && storesIfMissing(l.value, store.instr) && records(l.m) {
			return true
		}
	}
	found := false
	engine.Conditions(store.instr, func(branch *ssa.If, _ bool) {
		cond := branch.Cond
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond = not.X
		}
		if flag, ok := cond.(*ssa.UnOp); ok && flag.Op == token.MUL && !found {
			l, ok := variableOf(flag)
			found = ok && records(l)
		}
	})
	return found
}

// canInterleave reports whether another goroutine can store an entry between lookup
// and store: no lock prevents it, the function does not reserve the entry, and it does
// not look for the entry again under the lock of the store.
func (r *runner) canInterleave(fi *lockset.FuncInfo, lookup, store mapUse, lookups []mapUse) bool {
	from, ok := lockPoint(fi, lookup.instr)
	to, ok2 := lockPoint(fi, store.instr)
	if !ok || !ok2 || from.LocalUnknown || to.LocalUnknown {
		return false
	}
	// releases reports whether each path between the two uses releases the lock k.
	releases := func(k engine.LockKey) bool {
		return !engine.Reaches(lookup.instr, store.instr, func(instr ssa.Instruction) bool {
			return slices.ContainsFunc(fi.Releases, func(l *lockset.LockRelease) bool {
				return !l.IsDefer && l.Instr == instr && l.Key == k
			})
		}, nil)
	}
	for k := range from.Maybe {
		if to.Maybe[k] && (from.Locks[k] == facts.LockNone || to.Locks[k] == facts.LockNone) {
			return false
		}
	}
	guarded := store.sync
	for k, mode := range to.Locks {
		if from.Locks[k] == facts.LockNone {
			continue
		}
		if !releases(k) {
			if mode == facts.LockExclusive && from.Locks[k] == facts.LockExclusive {
				return false
			}
			continue
		}
		guarded = guarded || mode == facts.LockExclusive
	}
	if !guarded || reserves(fi, lookup, store, lookups) {
		return false
	}
	if store.sync {
		// The function can look for the entry again under the lock of the store.
		return !slices.ContainsFunc(lookups, func(l mapUse) bool {
			if !l.sync || !sameLocation(l.m, store.m) || !sameKey(l, store) || !storesIfMissing(l.value, store.instr) {
				return false
			}
			at, ok := lockPoint(fi, l.instr)
			for k, mode := range at.Locks {
				if ok && mode == facts.LockExclusive && to.Locks[k] == facts.LockExclusive && !slices.ContainsFunc(fi.Releases, func(u *lockset.LockRelease) bool {
					return !u.IsDefer && u.Key == k && engine.MayPrecede(l.instr, u.Instr, nil) && engine.MayPrecede(u.Instr, store.instr, l.instr)
				}) {
					return true
				}
			}
			return false
		})
	}
	// again reports whether instr looks for the entry under the lock of the store.
	again := func(instr ssa.Instruction) bool {
		looks := false
		if call, ok := instr.(*ssa.Call); ok {
			looks = usesMap(&call.Call, store.m)
		} else {
			looks = instr != lookup.instr && slices.ContainsFunc(lookups, func(l mapUse) bool {
				return l.instr == instr && sameLocation(l.m, store.m) && sameKey(l, store)
			})
		}
		if !looks {
			return false
		}
		at, ok := lockPoint(fi, instr)
		if !ok {
			return true
		}
		for k, mode := range at.Locks {
			if mode == facts.LockExclusive && to.Locks[k] == facts.LockExclusive {
				return true
			}
		}
		return false
	}
	return slices.ContainsFunc(fi.Releases, func(l *lockset.LockRelease) bool {
		return !l.IsDefer && to.Locks[l.Key] == facts.LockExclusive && l.Instr.Parent() == fi.Fn &&
			runsAfter(lookup.instr, l.Instr, nil) && engine.Reaches(l.Instr, store.instr, again, nil)
	})
}

// lockPoint returns the lock state at a use of a map.
func lockPoint(fi *lockset.FuncInfo, instr ssa.Instruction) (lockset.Point, bool) {
	if _, ok := instr.(*ssa.Call); !ok {
		return fi.PointAt(instr)
	}
	for _, site := range fi.Calls {
		if site.Instr == instr {
			return fi.AtCall(site), true
		}
	}
	return lockset.Point{}, false
}

// usesMap reports whether call is a helper, such as s.has(key), that gets the object of
// the map m and looks in a map with the same path.
func usesMap(call *ssa.CallCommon, m engine.Location) bool {
	fn := call.StaticCallee()
	if fn == nil || !slices.ContainsFunc(call.Args, func(arg ssa.Value) bool {
		l, ok := variableOf(arg)
		return ok && l.Root == m.Root
	}) {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if use, ok := mapUseOf(instr); ok && !use.store && use.m.Path == m.Path {
				return true
			}
		}
	}
	return false
}

// runsTwice reports whether two goroutines can execute at with the same map: other
// code calls the function, or more than one go statement leads to it.
func (r *runner) runsTwice(at ssa.Instruction) bool {
	started := 0
	for _, root := range r.schedule().roots(at, anyRoot) {
		if !root.started {
			if name := root.fn.Name(); name != "main" && name != "init" {
				return true
			}
			continue
		}
		for _, start := range r.schedule().starts[root.fn] {
			started++
			// Each iteration of a loop starts a goroutine, with its own object if the
			// loop also makes the object.
			if object := newObjectOf(start.Instr); inLoop(start.Instr.Block()) && (object == nil || !inLoop(object.Block())) {
				started++
			}
		}
	}
	return started > 1
}

// maxChangeDepth is the number of calls through which laterChange follows a value.
const maxChangeDepth = 3

// laterChange returns an instruction that changes the object v after the instruction
// after, or nil. after is nil if each instruction counts.
func (r *runner) laterChange(v ssa.Value, after ssa.Instruction, depth int, seen map[ssa.Value]bool) ssa.Instruction {
	if seen == nil {
		seen = make(map[ssa.Value]bool)
	}
	if seen[v] || v.Referrers() == nil {
		return nil
	}
	seen[v] = true
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.Phi, *ssa.FieldAddr, *ssa.IndexAddr, *ssa.MakeInterface, *ssa.TypeAssert, *ssa.Extract, *ssa.UnOp:
			// The map in a field belongs to the object. Another loaded value does not.
			if load, ok := x.(*ssa.UnOp); ok && (load.Op != token.MUL || !isMap(load.Type())) {
				continue
			}
			if change := r.laterChange(x.(ssa.Value), after, depth, seen); change != nil {
				return change
			}
			continue
		}
		if after != nil && !runsAfter(after, ref, nil) {
			continue
		}
		switch x := ref.(type) {
		case *ssa.Store:
			// Each goroutine stores the same constant.
			if _, same := x.Val.(*ssa.Const); x.Addr == v && !same {
				return x
			}
		case *ssa.MapUpdate:
			if x.Map == v {
				return x
			}
		case ssa.CallInstruction:
			if r.callChanges(x, v, depth, seen) {
				return x
			}
		}
	}
	return nil
}

// callChanges reports whether call changes the object v, which is one of its arguments.
func (r *runner) callChanges(call ssa.CallInstruction, v ssa.Value, depth int, seen map[ssa.Value]bool) bool {
	callee := call.Common().StaticCallee()
	if callee == nil {
		return false
	}
	for i, arg := range call.Common().Args {
		if arg != v {
			continue
		}
		if callee.Pkg != nil {
			switch callee.Pkg.Pkg.Path() {
			case "sync/atomic":
				return !strings.HasPrefix(callee.Name(), "Load")
			case "sync":
				// Two goroutines hold two different mutexes for one key.
				return depth == 0 && i == 0 && (callee.Name() == "Lock" || callee.Name() == "RLock")
			}
		}
		if depth < maxChangeDepth && i < len(callee.Params) && r.laterChange(callee.Params[i], nil, depth+1, seen) != nil {
			return true
		}
	}
	return false
}

// returned returns the instruction that returns v, or nil.
func returned(v ssa.Value) ssa.Instruction {
	seen := make(map[ssa.Value]bool)
	var find func(v ssa.Value) ssa.Instruction
	find = func(v ssa.Value) ssa.Instruction {
		if seen[v] || v.Referrers() == nil {
			return nil
		}
		seen[v] = true
		for _, ref := range *v.Referrers() {
			var next ssa.Value
			switch x := ref.(type) {
			case *ssa.Return:
				return x
			case *ssa.Phi:
				next = x
			case *ssa.UnOp:
				// A function with a defer statement keeps its result in a variable.
				if _, isVar := v.(*ssa.Alloc); isVar && x.Op == token.MUL && !x.X.(*ssa.Alloc).Heap {
					next = x
				}
			case *ssa.Store:
				if alloc, isVar := x.Addr.(*ssa.Alloc); isVar && x.Val == v && !alloc.Heap {
					next = alloc
				}
			}
			if next != nil {
				if ret := find(next); ret != nil {
					return ret
				}
			}
		}
		return nil
	}
	return find(v)
}

// hasMutableState reports whether t points to a mutex or an atomic variable, or to a
// struct that contains one.
func hasMutableState(t types.Type) bool {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	isState := func(t types.Type) bool {
		named, ok := types.Unalias(t).(*types.Named)
		if !ok || named.Obj().Pkg() == nil {
			return false
		}
		switch named.Obj().Pkg().Path() {
		case "sync":
			return named.Obj().Name() == "Mutex" || named.Obj().Name() == "RWMutex"
		case "sync/atomic":
			return true
		}
		return false
	}
	if isState(ptr.Elem()) {
		return true
	}
	st, ok := ptr.Elem().Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := range st.NumFields() {
		if isState(st.Field(i).Type()) {
			return true
		}
	}
	return false
}
