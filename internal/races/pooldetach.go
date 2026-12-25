package races

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// closureDetachesBeforePut reports whether the deferred closure unconditionally
// overwrites *arg with a fresh/detached value (e.g. *p = nil or
// *buf = bytes.Buffer{}) before calling Put(arg). Resets that reuse the same
// backing array (e.g. *bp = (*bp)[:0]) do not count as detaching.
func closureDetachesBeforePut(arg ssa.Value, put *ssa.Call) bool {
	checkAddr := func(addr ssa.Value) bool {
		if addr == arg {
			return true
		}
		// Two separate loads of the same FreeVar (e.g. *buf = ...; pool.Put(buf)).
		l1, ok1 := arg.(*ssa.UnOp)
		l2, ok2 := addr.(*ssa.UnOp)
		return ok1 && ok2 && l1.Op == token.MUL && l2.Op == token.MUL && l1.X == l2.X
	}
	fn := put.Parent()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			st, ok := instr.(*ssa.Store)
			if !ok || !checkAddr(st.Addr) {
				continue
			}
			if engine.Dominates(st, put) && !reusesBacking(st.Val, checkAddr, make(map[ssa.Value]bool)) {
				return true
			}
		}
	}
	return false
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

// closureDetachesSliceField reports whether the deferred closure stores a
// non-reused value into a slice field of arg (or calls a local helper that
// does so) before put (or anywhere in the closure when put is nil).
func closureDetachesSliceField(arg ssa.Value, put *ssa.Call) bool {
	checkAddr := func(addr ssa.Value) bool {
		if addr == arg {
			return true
		}
		l1, ok1 := arg.(*ssa.UnOp)
		l2, ok2 := addr.(*ssa.UnOp)
		return ok1 && ok2 && l1.Op == token.MUL && l2.Op == token.MUL && l1.X == l2.X
	}
	checkFieldAddr := func(field int) func(ssa.Value) bool {
		return func(addr ssa.Value) bool {
			fa, ok := addr.(*ssa.FieldAddr)
			return ok && fa.Field == field && checkAddr(fa.X)
		}
	}
	var fn *ssa.Function
	if put != nil {
		fn = put.Parent()
	} else if instr, ok := arg.(ssa.Instruction); ok {
		fn = instr.Parent()
	}
	if fn == nil {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if put != nil && !engine.Dominates(x, put) {
					continue
				}
				if checkAddr(x.Addr) && !reusesBacking(x.Val, checkAddr, make(map[ssa.Value]bool)) {
					return true
				}
				if fa, ok := x.Addr.(*ssa.FieldAddr); ok && isSliceFieldAddr(fa) && checkAddr(fa.X) &&
					!reusesBacking(x.Val, checkFieldAddr(fa.Field), make(map[ssa.Value]bool)) {
					return true
				}
			case *ssa.Call:
				if x == put || isSafePostPutBuiltin(&x.Call) {
					continue
				}
				if put != nil && !engine.Dominates(x, put) {
					continue
				}
				callee := x.Call.StaticCallee()
				if callee == nil || x.Call.IsInvoke() || len(callee.Blocks) == 0 {
					continue
				}
				for i, a := range x.Call.Args {
					if i < len(callee.Params) && checkAddr(a) && funcDetachesSliceField(callee, callee.Params[i], 0) {
						return true
					}
				}
			}
		}
	}
	return false
}

// funcDetachesSliceField reports whether a local helper stores a non-reused
// value into param or a slice-typed field of param (e.g. o.data = nil or
// o.data = in), ignoring scalar field resets like o.n = 0.
func funcDetachesSliceField(fn *ssa.Function, param *ssa.Parameter, depth int) bool {
	if fn == nil || len(fn.Blocks) == 0 || depth > 3 {
		return false
	}
	isParam := func(addr ssa.Value) bool { return addr == param }
	isParamField := func(field int) func(ssa.Value) bool {
		return func(addr ssa.Value) bool {
			fa, ok := addr.(*ssa.FieldAddr)
			return ok && fa.Field == field && fa.X == param
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if x.Addr == param && !reusesBacking(x.Val, isParam, make(map[ssa.Value]bool)) {
					return true
				}
				if fa, ok := x.Addr.(*ssa.FieldAddr); ok && isSliceFieldAddr(fa) && fa.X == param &&
					!reusesBacking(x.Val, isParamField(fa.Field), make(map[ssa.Value]bool)) {
					return true
				}
			case *ssa.Call:
				callee := x.Call.StaticCallee()
				if callee == nil || x.Call.IsInvoke() {
					continue
				}
				for i, a := range x.Call.Args {
					if a == param && i < len(callee.Params) && funcDetachesSliceField(callee, callee.Params[i], depth+1) {
						return true
					}
				}
			}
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
		return x.Op == token.MUL && isArg(x.X)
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

// wholeStructDetachedBeforePut reports whether root (e.g. *bytes.Buffer) is
// overwritten as a whole struct (*buf = bytes.Buffer{}) dominating putInstr.
func wholeStructDetachedBeforePut(root ssa.Value, putInstr ssa.Instruction) bool {
	if root == nil || root.Referrers() == nil {
		return false
	}
	for _, ref := range *root.Referrers() {
		if st, ok := ref.(*ssa.Store); ok && st.Addr == root && engine.Dominates(st, putInstr) {
			return true
		}
	}
	return false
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
	if cellLoad, ok := target.(*ssa.UnOp); ok && cellLoad.Op == token.MUL {
		if alloc, ok := cellLoad.X.(*ssa.Alloc); ok && alloc.Referrers() != nil {
			for _, ar := range *alloc.Referrers() {
				if l, ok := ar.(*ssa.UnOp); ok && l.Op == token.MUL && l != target && l.Parent() == src.Parent() {
					targets = append(targets, l)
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
	// Collect any capture cells that store target so we can inspect deferred
	// closures capturing target (e.g. defer func() { o.data = nil }()).
	var captureAllocs []*ssa.Alloc
	if cellLoad, ok := target.(*ssa.UnOp); ok && cellLoad.Op == token.MUL {
		if alloc, ok := cellLoad.X.(*ssa.Alloc); ok {
			captureAllocs = append(captureAllocs, alloc)
		}
	}
	for _, t := range targets {
		refs := t.Referrers()
		if refs == nil {
			continue
		}
		isTarget := func(addr ssa.Value) bool { return addr == t }
		isTargetField := func(field int) func(ssa.Value) bool {
			return func(addr ssa.Value) bool {
				fa, ok := addr.(*ssa.FieldAddr)
				return ok && fa.Field == field && fa.X == t
			}
		}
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
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && soleStoreInFunc(src.Parent(), alloc) == t {
						captureAllocs = append(captureAllocs, alloc)
					}
				}
			case *ssa.FieldAddr:
				if x.X == t && isSliceFieldAddr(x) && x.Referrers() != nil {
					for _, fr := range *x.Referrers() {
						st, ok := fr.(*ssa.Store)
						if !ok || st.Addr != x {
							continue
						}
						if reachesBetween(st) &&
							!reusesBacking(st.Val, isTargetField(x.Field), make(map[ssa.Value]bool)) {
							return true
						}
						// A non-reused store to a slice field before a backing-slice getter
						// (e.g. o.data = callerSlice; return o.Bytes()) means the field
						// holds caller-owned data rather than pooled backing storage.
						if isCallSrc && engine.MayPrecede(st, src, nil) &&
							!reusesBacking(st.Val, isTargetField(x.Field), make(map[ssa.Value]bool)) {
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
					if callee == nil || x.Call.IsInvoke() || len(callee.Blocks) == 0 {
						return true
					}
					for i, a := range x.Call.Args {
						if a == t && i < len(callee.Params) && funcDetachesSliceField(callee, callee.Params[i], 0) {
							return true
						}
					}
				} else if isCallSrc && engine.MayPrecede(x, src, nil) {
					// A local initializer before the getter (e.g. o.Init(in)) that stores
					// a non-reused slice into a slice field means caller-owned data.
					if callee := x.Call.StaticCallee(); callee != nil && !x.Call.IsInvoke() {
						for i, a := range x.Call.Args {
							if a == t && i < len(callee.Params) && funcDetachesSliceField(callee, callee.Params[i], 0) {
								return true
							}
						}
					}
				}
			case *ssa.Defer:
				// A separate defer on the pooled object (e.g. defer P.Put(o); defer o.reset())
				// runs before an earlier defer Put at function exit. Ignore pool.Put itself.
				if _, isRet := before.(*ssa.Return); isRet && !isSafePostPutBuiltin(&x.Call) && engine.MayPrecede(x, before, nil) {
					if callee := x.Call.StaticCallee(); callee != nil && !x.Call.IsInvoke() {
						for i, a := range x.Call.Args {
							if a == t && i < len(callee.Params) && funcDetachesSliceField(callee, callee.Params[i], 0) {
								return true
							}
						}
					}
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
					if load, ok := fr.(*ssa.UnOp); ok && load.Op == token.MUL && closureDetachesSliceField(load, nil) {
						return true
					}
				}
			}
		}
	}
	return false
}
