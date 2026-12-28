package claim

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// givesOnce reports whether only one call of a function gets the object v that ret
// returns. The function takes it out of a queue or a map, puts a different object in its
// place, or sets a flag in the object that a later call finds:
//
//	if u.claimed {
//		return nil
//	}
//	u.claimed = true
//	return u
func givesOnce(v ssa.Value, ret *ssa.Return, depth int) bool {
	from, key := containerOf(v)
	same := func(container ssa.Value) bool { return from != nil && sameObject(from, container, depth) }
	found := false
	for b := ret.Block(); b != nil; b = b.Idom() {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if puts(x.Val, v) {
					return false // the function only changes the position of the object
				}
				found = found || claims(x, v) || replaces(x, v, depth) || drops(x.Val, same) && same(x.Addr)
			case *ssa.MapUpdate:
				if puts(x.Value, v) || x.Value == v && same(x.Map) {
					return false
				}
				// The queue is an element of a map.
				queue, ok := from.(*ssa.Lookup)
				found = found || ok && drops(x.Value, same) && x.Key == queue.Index && sameObject(queue.X, x.Map, depth)
			case *ssa.Call:
				b, ok := x.Call.Value.(*ssa.Builtin)
				found = found || ok && b.Name() == "delete" && same(x.Call.Args[0]) && x.Call.Args[1] == key
			}
		}
	}
	return found
}

// claims reports whether the store sets a flag of the object v that was not set.
func claims(store *ssa.Store, v ssa.Value) bool {
	flag, ok := store.Addr.(*ssa.FieldAddr)
	return ok && flag.X == v && engine.IsTrue(store.Val) && engine.FreeCheck(store) != nil
}

// replaces reports whether the store puts a different object where the code got v. A list such as s.next = s.next.next can come back to
// v, so an object that comes from v does not count.
func replaces(store *ssa.Store, v ssa.Value, depth int) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL || !engine.MayPrecede(load, store, nil) || !sameObject(load.X, store.Addr, depth) {
		return false
	}
	switch x := store.Val.(type) {
	case *ssa.Alloc:
		return true
	case *ssa.Const:
		return x.IsNil()
	}
	return false
}

// drops reports whether rest is the queue without its first or its last element.
func drops(rest ssa.Value, isQueue func(ssa.Value) bool) bool {
	part, ok := rest.(*ssa.Slice)
	if !ok || (part.Low != nil) == (part.High != nil) {
		return false
	}
	low, isConst := part.Low.(*ssa.Const)
	return !(isConst && low.Int64() == 0) && isQueue(part.X)
}

// puts reports whether list is the result of a call of append that adds v.
func puts(list, v ssa.Value) bool {
	call, ok := list.(*ssa.Call)
	if !ok {
		return false
	}
	b, ok := call.Call.Value.(*ssa.Builtin)
	if !ok || b.Name() != "append" || len(call.Call.Args) != 2 {
		return false
	}
	added, ok := call.Call.Args[1].(*ssa.Slice)
	if !ok {
		return false
	}
	array, ok := added.X.(*ssa.Alloc)
	return ok && slices.ContainsFunc(*array.Referrers(), func(ref ssa.Instruction) bool {
		element, ok := ref.(*ssa.IndexAddr)
		return ok && slices.ContainsFunc(*element.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && store.Val == v
		})
	})
}

// containerOf returns the map or the slice from which the code got v, and the key or the
// index, or nil.
func containerOf(v ssa.Value) (container, key ssa.Value) {
	if part, ok := v.(*ssa.Extract); ok && part.Index == 0 {
		v = part.Tuple
	}
	switch x := v.(type) {
	case *ssa.Lookup:
		return x.X, x.Index
	case *ssa.UnOp:
		if element, ok := x.X.(*ssa.IndexAddr); ok {
			return element.X, element.Index
		}
	}
	return nil, nil
}

// sameObject reports whether a and b come from the same variable. Two elements of one map
// or slice have the same name, but can be different.
func sameObject(a, b ssa.Value, depth int) bool {
	if a == b {
		return true
	}
	x, ok := resolve(a, a.Parent(), depth+1)
	y, same := resolve(b, b.Parent(), depth+1)
	return ok && same && x == y && !HasElement(x.Path)
}
