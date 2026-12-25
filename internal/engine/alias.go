package engine

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"
)

const maxAliasDepth = 4

// ResultAliasesParamBacking reports whether every non-nil return value at index
// resIdx of fn is a slice (or pointer to inline storage) directly backed by a
// single parameter of fn, without allocating a copy and without mutating or
// detaching that parameter.
//
// Unlike general reference aliasing, it permits at most one load of a slice
// field (such as b.data or *bp) and rejects loads of pointer, interface, map,
// or slice-element fields, which may hold caller-owned objects rather than
// pooled backing storage.
func ResultAliasesParamBacking(fn *ssa.Function, resIdx int) (int, bool) {
	return resultAliasesParamBacking(fn, resIdx, 0)
}

func resultAliasesParamBacking(fn *ssa.Function, resIdx int, depth int) (int, bool) {
	if fn == nil || len(fn.Blocks) == 0 || depth > maxAliasDepth || fn.Signature == nil {
		return -1, false
	}
	results := fn.Signature.Results()
	if resIdx < 0 || resIdx >= results.Len() || !isBackingResultType(results.At(resIdx).Type()) {
		return -1, false
	}
	found := -1
	for _, v := range NonNilResults(fn, resIdx) {
		idx, ok := valueAliasBacking(fn, v, false, depth, nil)
		if !ok || (found >= 0 && found != idx) {
			return -1, false
		}
		found = idx
	}
	if found < 0 || found >= len(fn.Params) {
		return -1, false
	}
	if mutatesParam(fn, fn.Params[found], depth) {
		return -1, false
	}
	return found, true
}

func isBackingResultType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch t.Underlying().(type) {
	case *types.Slice, *types.Pointer:
		return true
	}
	return false
}

func valueAliasBacking(fn *ssa.Function, v ssa.Value, loadedSlice bool, depth int, seen map[ssa.Value]bool) (int, bool) {
	if v == nil || seen[v] || len(seen) > 32 {
		return -1, false
	}
	if seen == nil {
		seen = make(map[ssa.Value]bool)
	}
	seen[v] = true
	defer delete(seen, v)

	switch x := v.(type) {
	case *ssa.Parameter:
		idx := slices.Index(fn.Params, x)
		return idx, idx >= 0
	case *ssa.FieldAddr:
		return valueAliasBacking(fn, x.X, loadedSlice, depth, seen)
	case *ssa.Slice:
		return valueAliasBacking(fn, x.X, loadedSlice, depth, seen)
	case *ssa.ChangeType:
		return valueAliasBacking(fn, x.X, loadedSlice, depth, seen)
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return -1, false
		}
		if alloc, ok := x.X.(*ssa.Alloc); ok {
			if val, ok := SoleValue(alloc); ok {
				return valueAliasBacking(fn, val, loadedSlice, depth, seen)
			}
			return -1, false
		}
		if loadedSlice {
			return -1, false
		}
		if _, isSlice := x.Type().Underlying().(*types.Slice); !isSlice {
			return -1, false
		}
		switch x.X.(type) {
		case *ssa.Parameter, *ssa.FieldAddr:
			return valueAliasBacking(fn, x.X, true, depth, seen)
		default:
			return -1, false
		}
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			callee := call.Call.StaticCallee()
			if callee != nil && !call.Call.IsInvoke() {
				if pIdx, ok := resultAliasesParamBacking(callee, x.Index, depth+1); ok && pIdx < len(call.Call.Args) {
					return valueAliasBacking(fn, call.Call.Args[pIdx], loadedSlice, depth, seen)
				}
			}
		}
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if callee != nil && !x.Call.IsInvoke() {
			if pIdx, ok := resultAliasesParamBacking(callee, 0, depth+1); ok && pIdx < len(x.Call.Args) {
				return valueAliasBacking(fn, x.Call.Args[pIdx], loadedSlice, depth, seen)
			}
		}
	case *ssa.Phi:
		found := -1
		for _, e := range x.Edges {
			if seen[e] {
				continue
			}
			if c, ok := e.(*ssa.Const); ok && c.IsNil() {
				continue
			}
			idx, ok := valueAliasBacking(fn, e, loadedSlice, depth, seen)
			if !ok || (found >= 0 && found != idx) {
				return -1, false
			}
			found = idx
		}
		return found, found >= 0
	}
	return -1, false
}

// mutatesParam reports whether fn may store to param or any field reachable
// through param, capture param in a closure, or pass param to a call that
// might mutate or detach it.
func mutatesParam(fn *ssa.Function, param *ssa.Parameter, depth int) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if addrRootsAtParam(x.Addr, param, 0, nil) {
					return true
				}
			case *ssa.MapUpdate:
				if addrRootsAtParam(x.Map, param, 0, nil) {
					return true
				}
			case *ssa.MakeClosure:
				for _, binding := range x.Bindings {
					if addrRootsAtParam(binding, param, 0, nil) {
						return true
					}
				}
			case *ssa.Go:
				if callUsesParam(&x.Call, param) {
					return true
				}
			case *ssa.Call:
				if callMayMutateParam(&x.Call, param, depth) {
					return true
				}
			case *ssa.Defer:
				if callMayMutateParam(&x.Call, param, depth) {
					return true
				}
			}
		}
	}
	return false
}

func callUsesParam(common *ssa.CallCommon, param *ssa.Parameter) bool {
	if common.IsInvoke() && addrRootsAtParam(common.Value, param, 0, nil) {
		return true
	}
	for _, arg := range common.Args {
		if addrRootsAtParam(arg, param, 0, nil) {
			return true
		}
	}
	return false
}

func callMayMutateParam(common *ssa.CallCommon, param *ssa.Parameter, depth int) bool {
	if b, ok := common.Value.(*ssa.Builtin); ok {
		switch b.Name() {
		case "len", "cap":
			return false
		}
	}
	if !callUsesParam(common, param) {
		return false
	}
	callee := common.StaticCallee()
	if callee == nil || common.IsInvoke() || len(callee.Blocks) == 0 || depth >= maxAliasDepth {
		return true
	}
	for i, arg := range common.Args {
		if i < len(callee.Params) && addrRootsAtParam(arg, param, 0, nil) {
			if mutatesParam(callee, callee.Params[i], depth+1) {
				return true
			}
		}
	}
	return false
}

func addrRootsAtParam(v ssa.Value, param *ssa.Parameter, depth int, seen map[ssa.Value]bool) bool {
	if v == nil || depth > 12 || seen[v] {
		return false
	}
	if v == param {
		return true
	}
	if seen == nil {
		seen = make(map[ssa.Value]bool)
	}
	seen[v] = true
	defer delete(seen, v)

	switch x := v.(type) {
	case *ssa.Alloc:
		if val, ok := SoleValue(x); ok {
			return addrRootsAtParam(val, param, depth+1, seen)
		}
	case *ssa.FieldAddr:
		return addrRootsAtParam(x.X, param, depth+1, seen)
	case *ssa.IndexAddr:
		return addrRootsAtParam(x.X, param, depth+1, seen)
	case *ssa.Slice:
		return addrRootsAtParam(x.X, param, depth+1, seen)
	case *ssa.ChangeType:
		return addrRootsAtParam(x.X, param, depth+1, seen)
	case *ssa.MakeInterface:
		return addrRootsAtParam(x.X, param, depth+1, seen)
	case *ssa.ChangeInterface:
		return addrRootsAtParam(x.X, param, depth+1, seen)
	case *ssa.TypeAssert:
		return addrRootsAtParam(x.X, param, depth+1, seen)
	case *ssa.UnOp:
		if x.Op == token.MUL {
			if alloc, ok := x.X.(*ssa.Alloc); ok {
				if val, ok := SoleValue(alloc); ok {
					return addrRootsAtParam(val, param, depth+1, seen)
				}
				return false
			}
			return addrRootsAtParam(x.X, param, depth+1, seen)
		}
	case *ssa.Call:
		if x.Call.IsInvoke() && addrRootsAtParam(x.Call.Value, param, depth+1, seen) {
			return true
		}
		for _, arg := range x.Call.Args {
			if addrRootsAtParam(arg, param, depth+1, seen) {
				return true
			}
		}
	case *ssa.Extract:
		return addrRootsAtParam(x.Tuple, param, depth+1, seen)
	case *ssa.Phi:
		for _, e := range x.Edges {
			if addrRootsAtParam(e, param, depth+1, seen) {
				return true
			}
		}
	}
	return false
}

// SameAddress reports whether a and b address the same variable by fields and loads.
// It does not check for a change between separate loads.
func SameAddress(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	switch x := a.(type) {
	case *ssa.FieldAddr:
		y, ok := b.(*ssa.FieldAddr)
		return ok && x.Field == y.Field && SameAddress(x.X, y.X)
	case *ssa.UnOp:
		y, ok := b.(*ssa.UnOp)
		return ok && isLoad(x) && isLoad(y) && SameAddress(x.X, y.X)
	}
	return false
}
