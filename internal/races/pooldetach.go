package races

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// isSameObject returns a predicate that matches obj or a sibling load of the
// same pointer (e.g. two separate loads of a captured FreeVar).
func isSameObject(obj ssa.Value) func(ssa.Value) bool {
	l1, ok1 := obj.(*ssa.UnOp)
	return func(addr ssa.Value) bool {
		if addr == obj {
			return true
		}
		l2, ok2 := addr.(*ssa.UnOp)
		return ok1 && ok2 && l1.Op == token.MUL && l2.Op == token.MUL && l1.X == l2.X
	}
}

// isFieldOf returns a predicate matching FieldAddr instructions for field on an
// object matching isObj.
func isFieldOf(field int, isObj func(ssa.Value) bool) func(ssa.Value) bool {
	return func(addr ssa.Value) bool {
		fa, ok := addr.(*ssa.FieldAddr)
		return ok && fa.Field == field && isObj(fa.X)
	}
}

// closureDetachesBeforePut reports whether the deferred closure unconditionally
// overwrites *arg with a fresh/detached value (e.g. *p = nil or
// *buf = bytes.Buffer{}) before calling Put(arg). Resets that reuse the same
// backing array (e.g. *bp = (*bp)[:0]) do not count as detaching.
func closureDetachesBeforePut(arg ssa.Value, put *ssa.Call) bool {
	isObj := isSameObject(arg)
	return engine.AnyInstr(put.Parent(), func(instr ssa.Instruction) bool {
		st, ok := instr.(*ssa.Store)
		return ok && isObj(st.Addr) && engine.Dominates(st, put) &&
			!reusesBacking(st.Val, isObj, make(map[ssa.Value]bool))
	})
}

// isSliceFieldAddr reports whether fa addresses a slice-typed struct field.
func isSliceFieldAddr(fa *ssa.FieldAddr) bool {
	ptr, ok := fa.Type().Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	_, isSlice := ptr.Elem().Underlying().(*types.Slice)
	return isSlice
}

// detachesSliceField reports whether the function containing put (or obj when
// put is nil) stores a non-reused value into obj or a slice field of obj, or
// calls a local helper that does so. When put is non-nil, only instructions
// dominating put are considered.
func detachesSliceField(obj ssa.Value, put *ssa.Call, depth int) bool {
	var fn *ssa.Function
	if put != nil {
		fn = put.Parent()
	} else if obj != nil {
		fn = obj.Parent()
	}
	if fn == nil || len(fn.Blocks) == 0 || depth > 4 {
		return false
	}
	isObj := isSameObject(obj)
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if put != nil && !engine.Dominates(instr, put) {
			return false
		}
		switch x := instr.(type) {
		case *ssa.Store:
			if isObj(x.Addr) && !reusesBacking(x.Val, isObj, make(map[ssa.Value]bool)) {
				return true
			}
			fa, ok := x.Addr.(*ssa.FieldAddr)
			return ok && isSliceFieldAddr(fa) && isObj(fa.X) &&
				!reusesBacking(x.Val, isFieldOf(fa.Field, isObj), make(map[ssa.Value]bool))
		case *ssa.Call:
			return !isSafePostPutBuiltin(&x.Call) && callDetachesSliceField(&x.Call, isObj, depth+1)
		}
		return false
	})
}

// callDetachesSliceField reports whether a static call passes an object
// matching isObj to a local helper that detaches its slice field.
func callDetachesSliceField(common *ssa.CallCommon, isObj func(ssa.Value) bool, depth int) bool {
	callee := common.StaticCallee()
	if callee == nil || common.IsInvoke() {
		return false
	}
	for i, a := range common.Args {
		if i < len(callee.Params) && isObj(a) && detachesSliceField(callee.Params[i], nil, depth) {
			return true
		}
	}
	return false
}

func reusesBacking(v ssa.Value, isArg func(ssa.Value) bool, seen map[ssa.Value]bool) bool {
	if v == nil || seen[v] {
		return false
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return false
		}
		if local, ok := x.X.(*ssa.Alloc); ok && !isArg(local) {
			return localReusesBacking(local, isArg, seen)
		}
		return isArg(x.X)
	case *ssa.Slice:
		return reusesBacking(x.X, isArg, seen)
	case *ssa.Phi:
		for _, e := range x.Edges {
			if reusesBacking(e, isArg, seen) {
				return true
			}
		}
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "append" && len(x.Call.Args) > 0 {
			return reusesBacking(x.Call.Args[0], isArg, seen)
		}
	}
	return false
}

// localReusesBacking is reusesBacking for the value of a local variable, such as a composite literal.
func localReusesBacking(local *ssa.Alloc, isArg func(ssa.Value) bool, seen map[ssa.Value]bool) bool {
	return slices.ContainsFunc(*local.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Store:
			return x.Addr == local && reusesBacking(x.Val, isArg, seen)
		case *ssa.FieldAddr:
			return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				store, ok := ref.(*ssa.Store)
				return ok && store.Addr == x && reusesBacking(store.Val, isArg, seen)
			})
		}
		return false
	})
}

// replacements finds the stores that replace a pooled object before one of ends runs.
type replacements struct {
	fn      *ssa.Function
	root    ssa.Value
	aliases map[ssa.Value]bool // all values that use the memory of root
	ends    []ssa.Instruction  // the calls of Put, or the returns that run a deferred Put
}

// giveMemoryTo reports whether each path from read, which reads the memory of the object at place, to an end replaces this
// object with one that has different memory.
func (r replacements) giveMemoryTo(read ssa.Instruction, place ssa.Value) bool {
	fresh := make(map[ssa.Instruction]bool)
	holds := []ssa.Instruction{read} // after these instructions, the object has the memory
	engine.AnyInstr(r.fn, func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		switch {
		case !ok:
		case r.canKeepMemory(store.Val):
			if (isPartOf(place, store.Addr) || isPartOf(store.Addr, place)) && engine.Reaches(read, store, neverStop, nil) {
				holds = append(holds, store)
			}
		case isPartOf(place, store.Addr):
			fresh[store] = true
		}
		return false
	})
	if len(fresh) == 0 {
		return false
	}
	for _, end := range r.ends {
		_, atReturn := end.(*ssa.Return)
		stop := func(instr ssa.Instruction) bool {
			// A direct Put after the next Get is for a different object. A deferred Put is for each object.
			return fresh[instr] || !atReturn && isValue(instr, r.root)
		}
		if slices.ContainsFunc(holds, func(from ssa.Instruction) bool { return engine.Reaches(from, end, stop, nil) }) {
			return false
		}
	}
	return true
}

// canKeepMemory reports whether v, a new value for the object, can have the old memory of the object.
func (r replacements) canKeepMemory(v ssa.Value) bool {
	if reusesBacking(v, func(addr ssa.Value) bool { return r.aliases[addr] }, make(map[ssa.Value]bool)) {
		return true
	}
	call, ok := v.(*ssa.Call)
	return ok && callUsesAlias(&call.Call, r.aliases) && !isClone(call)
}

// isValue reports whether instr gives the value v.
func isValue(instr ssa.Instruction, v ssa.Value) bool {
	value, ok := instr.(ssa.Value)
	return ok && value == v
}

// isPartOf reports whether the address part is that of the variable whole, or of a field in it.
func isPartOf(part, whole ssa.Value) bool {
	for {
		if engine.SameAddress(engine.Origin(part), engine.Origin(whole)) {
			return true
		}
		field, ok := part.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		part = field.X
	}
}

// isDetachedPoolUse reports whether every pooled alias operand of instr comes
// from a *bp dereference or local alias getter that was detached before
// putInstr ran.
func isDetachedPoolUse(instr ssa.Instruction, root ssa.Value, putInstr ssa.Instruction) bool {
	var rands []*ssa.Value
	rands = instr.Operands(rands)
	foundSrc := false
	for _, vp := range rands {
		if vp == nil || *vp == nil {
			continue
		}
		v := *vp
		if v == root {
			return false
		}
		if src, target := findPoolAliasSource(v, root); src != nil {
			foundSrc = true
			if !hasInterveningDetach(src, target, putInstr) {
				return false
			}
		}
	}
	return foundSrc
}

// hasInterveningDetach reports whether a store to target (or a field of target,
// or any sibling load of the same capture cell) or a call taking it can execute
// on a path from src to before without re-executing src (preventing loop
// back-edges from matching calls before src).
func hasInterveningDetach(src ssa.Instruction, target ssa.Value, before ssa.Instruction) bool {
	targets := []ssa.Value{target}
	// Collect any capture cells that store target so we can inspect deferred
	// closures capturing target (e.g. defer func() { o.data = nil }()).
	var captureAllocs []*ssa.Alloc
	if cellLoad, ok := target.(*ssa.UnOp); ok && cellLoad.Op == token.MUL {
		if alloc, ok := cellLoad.X.(*ssa.Alloc); ok {
			captureAllocs = append(captureAllocs, alloc)
			if alloc.Referrers() != nil {
				for _, ar := range *alloc.Referrers() {
					if l, ok := ar.(*ssa.UnOp); ok && l.Op == token.MUL && l != target && l.Parent() == src.Parent() {
						targets = append(targets, l)
					}
				}
			}
		}
	}
	stopAtSrcOrBefore := func(instr ssa.Instruction) bool {
		return instr == src || instr == before
	}
	stopAtSrc := func(instr ssa.Instruction) bool {
		return instr == src
	}
	_, isCallSrc := src.(*ssa.Call)
	reachesBetween := func(instr ssa.Instruction) bool {
		return engine.Reaches(src, instr, stopAtSrcOrBefore, nil) &&
			engine.Reaches(instr, before, stopAtSrc, nil)
	}
	for _, t := range targets {
		refs := t.Referrers()
		if refs == nil {
			continue
		}
		isTarget := func(addr ssa.Value) bool { return addr == t }
		for _, r := range *refs {
			if r == before || r == src {
				continue
			}
			switch x := r.(type) {
			case *ssa.Store:
				if x.Addr == t {
					if reachesBetween(x) {
						return true
					}
					// Whole-object store before getter (e.g. *o = B{data: in}).
					if isCallSrc && engine.MayPrecede(x, src, nil) &&
						!reusesBacking(x.Val, isTarget, make(map[ssa.Value]bool)) {
						return true
					}
				} else if x.Val == t {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok {
						if val, ok := soleLocalStoreValue(alloc); ok && val == t {
							captureAllocs = append(captureAllocs, alloc)
						}
					}
				}
			case *ssa.FieldAddr:
				if x.X == t && isSliceFieldAddr(x) && x.Referrers() != nil {
					for _, fr := range *x.Referrers() {
						st, ok := fr.(*ssa.Store)
						if !ok || st.Addr != x {
							continue
						}
						// A non-reused store to a slice field between src and before, or before a
						// backing-slice getter (e.g. o.data = callerSlice; return o.Bytes()),
						// means the field holds caller-owned data rather than pooled backing storage.
						if (reachesBetween(st) || (isCallSrc && engine.MayPrecede(st, src, nil))) &&
							!reusesBacking(st.Val, isFieldOf(x.Field, isTarget), make(map[ssa.Value]bool)) {
							return true
						}
					}
				}
			case *ssa.Call:
				if isSafePostPutBuiltin(&x.Call) {
					continue
				}
				if reachesBetween(x) {
					if !isCallSrc {
						return true
					}
					callee := x.Call.StaticCallee()
					if callee == nil || x.Call.IsInvoke() || len(callee.Blocks) == 0 ||
						callDetachesSliceField(&x.Call, isTarget, 1) {
						return true
					}
				} else if isCallSrc && engine.MayPrecede(x, src, nil) {
					// A local initializer before the getter (e.g. o.Init(in)) that stores
					// a non-reused slice into a slice field means caller-owned data.
					if callDetachesSliceField(&x.Call, isTarget, 1) {
						return true
					}
				}
			case *ssa.Defer:
				// A separate defer on the pooled object (e.g. defer P.Put(o); defer o.reset())
				// runs before an earlier defer Put at function exit. Ignore pool.Put itself.
				if _, isRet := before.(*ssa.Return); isRet && !isSafePostPutBuiltin(&x.Call) &&
					engine.MayPrecede(x, before, nil) && callDetachesSliceField(&x.Call, isTarget, 1) {
					return true
				}
			}
		}
	}
	// Check separate deferred closures capturing target's cell
	// (e.g. defer P.Put(o); defer func() { o.data = nil }()).
	if _, isRet := before.(*ssa.Return); isRet {
		for _, alloc := range captureAllocs {
			refs := alloc.Referrers()
			if refs == nil {
				continue
			}
			for _, r := range *refs {
				mc, ok := r.(*ssa.MakeClosure)
				if !ok {
					continue
				}
				clFn, ok := mc.Fn.(*ssa.Function)
				if !ok || mc.Referrers() == nil {
					continue
				}
				var fv *ssa.FreeVar
				for i, b := range mc.Bindings {
					if b == alloc && i < len(clFn.FreeVars) {
						fv = clFn.FreeVars[i]
						break
					}
				}
				if fv == nil {
					continue
				}
				hasDefer := false
				for _, cr := range *mc.Referrers() {
					if def, ok := cr.(*ssa.Defer); ok && def.Call.Value == mc && engine.MayPrecede(def, before, nil) {
						hasDefer = true
						break
					}
				}
				if !hasDefer || fv.Referrers() == nil {
					continue
				}
				for _, fr := range *fv.Referrers() {
					if load, ok := fr.(*ssa.UnOp); ok && load.Op == token.MUL && detachesSliceField(load, nil, 0) {
						return true
					}
				}
			}
		}
	}
	return false
}
