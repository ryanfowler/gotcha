package reach

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// givesOnce reports whether only one call of a function gets the object v that ret
// returns. The function takes it out of a queue or a map, or sets a flag in the object
// that a later call finds:
//
//	if u.claimed {
//		return nil
//	}
//	u.claimed = true
//	return u
func givesOnce(v ssa.Value, ret *ssa.Return, depth int) bool {
	found := false
	for _, b := range ret.Parent().Blocks {
		for _, instr := range b.Instrs {
			if !engine.Dominates(instr, ret) {
				continue
			}
			switch x := instr.(type) {
			case *ssa.Store:
				if puts(x.Val, v) {
					return false
				}
				found = found || claims(x, v) || drops(x.Val, v, depth)
			case *ssa.MapUpdate:
				if from := containerOf(v); from != nil && x.Value == v && sameObject(from, x.Map, depth) {
					return false // the function changes the position of the object only
				}
				if puts(x.Value, v) {
					return false
				}
				found = found || drops(x.Value, v, depth)
			case *ssa.Call:
				b, ok := x.Call.Value.(*ssa.Builtin)
				from := containerOf(v)
				found = found || ok && b.Name() == "delete" && from != nil && sameObject(from, x.Call.Args[0], depth)
			}
		}
	}
	return found
}

// claims reports whether the store sets a flag of the object v that was not set.
func claims(store *ssa.Store, v ssa.Value) bool {
	flag, ok := store.Addr.(*ssa.FieldAddr)
	if !ok || flag.X != v || !isTrue(store.Val) {
		return false
	}
	found := false
	engine.Conditions(store, func(branch *ssa.If, holds bool) {
		load, ok := branch.Cond.(*ssa.UnOp)
		if !ok || holds || load.Op != token.MUL {
			return
		}
		tested, ok := load.X.(*ssa.FieldAddr)
		found = found || ok && tested.X == v && tested.Field == flag.Field
	})
	return found
}

// drops reports whether rest is the queue of v without its first or its last element.
func drops(rest, v ssa.Value, depth int) bool {
	part, ok := rest.(*ssa.Slice)
	from := containerOf(v)
	return ok && from != nil && (part.Low != nil) != (part.High != nil) && sameObject(from, part.X, depth)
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

// containerOf returns the map or the slice from which the code got v, or nil.
func containerOf(v ssa.Value) ssa.Value {
	if part, ok := v.(*ssa.Extract); ok && part.Index == 0 {
		v = part.Tuple
	}
	switch x := v.(type) {
	case *ssa.Lookup:
		return x.X
	case *ssa.UnOp:
		if element, ok := x.X.(*ssa.IndexAddr); ok {
			return element.X
		}
	}
	return nil
}

// sameObject reports whether a and b come from the same variable.
func sameObject(a, b ssa.Value, depth int) bool {
	if a == b {
		return true
	}
	x, ok := resolve(a, a.Parent(), depth+1)
	y, same := resolve(b, b.Parent(), depth+1)
	return ok && same && x == y
}
