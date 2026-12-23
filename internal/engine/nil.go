package engine

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// maxNilDepth is the number of calls through which neverNil follows a value.
const maxNilDepth = 2

// NeverNil reports whether v is not nil when at runs: v is a new object, or the result
// of a call that did not return an error.
func NeverNil(v ssa.Value, at ssa.Instruction) bool { return neverNil(v, at, 0) }

func neverNil(v ssa.Value, at ssa.Instruction, depth int) bool {
	switch x := v.(type) {
	case *ssa.Alloc, *ssa.MakeMap, *ssa.MakeChan, *ssa.MakeSlice, *ssa.MakeClosure, *ssa.Function:
		return true
	case *ssa.MakeInterface:
		return neverNil(x.X, at, depth)
	case *ssa.ChangeInterface:
		return neverNil(x.X, at, depth)
	case *ssa.Phi:
		if depth == maxNilDepth {
			return false
		}
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return !neverNil(edge, at, depth+1) })
	case *ssa.UnOp:
		if g, ok := x.X.(*ssa.Global); ok {
			return x.Op == token.MUL && g.Pkg != nil && g.Pkg.Pkg.Path() == "os" // such as os.Stderr
		}
		// A variable that a function literal reads.
		variable, ok := x.X.(*ssa.Alloc)
		if !ok || x.Op != token.MUL || depth == maxNilDepth {
			return false
		}
		assigned := false
		return !slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
			switch r := ref.(type) {
			case *ssa.UnOp, *ssa.DebugRef:
				return false
			case *ssa.Store:
				assigned = true
				return r.Addr != variable || !neverNil(r.Val, at, depth+1)
			case *ssa.MakeClosure:
				i := slices.Index(r.Bindings, ssa.Value(variable))
				return !ReadOnlyFreeVar(r.Fn.(*ssa.Function).FreeVars[i])
			}
			return true
		}) && assigned
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if callee == nil || len(callee.Blocks) == 0 || depth == maxNilDepth {
			return false
		}
		for _, b := range callee.Blocks {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if ok && (len(ret.Results) != 1 || !neverNil(ReturnedValue(ret, 0), ret, depth+1)) {
				return false
			}
		}
		return true
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && call.Call.StaticCallee() != nil && call.Call.StaticCallee().RelString(nil) == "net.Pipe" {
			return true
		}
		succeeded := false
		Conditions(at, func(branch *ssa.If, holds bool) {
			cmp, ok := branch.Cond.(*ssa.BinOp)
			if !ok || !(cmp.Op == token.EQL && holds || cmp.Op == token.NEQ && !holds) {
				return
			}
			err, ok := cmp.X.(*ssa.Extract)
			null, isConst := cmp.Y.(*ssa.Const)
			succeeded = succeeded || ok && isConst && null.IsNil() && err.Tuple == x.Tuple && err != x
		})
		return succeeded
	}
	return false
}

// ReadOnlyFreeVar reports whether a function literal only reads the variable fv.
func ReadOnlyFreeVar(fv *ssa.FreeVar) bool {
	if fv.Referrers() == nil {
		return true
	}
	for _, ref := range *fv.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if !isLoad(r) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
