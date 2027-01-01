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
		for i := range x.Edges {
			if !neverNilOnEdge(x, i, depth+1) {
				return false
			}
		}
		return true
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
				return !isOnlyRead(r.Fn.(*ssa.Function).FreeVars[i])
			}
			return true
		}) && assigned && storedBefore(variable, x)
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if SSAFuncIs(callee, "errors.New", "fmt.Errorf") {
			return true
		}
		if callee == nil || len(callee.Blocks) == 0 || depth == maxNilDepth {
			return false
		}
		for _, b := range callee.Blocks {
			ret, ok := lastInstr(b).(*ssa.Return)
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
		Conditions(at, func(branch *ssa.If, holds bool) { succeeded = succeeded || showsSuccess(branch, holds, x) })
		return succeeded
	}
	return false
}

// storedBefore reports whether each run stores a value in variable before load reads it. Only the function of load stores values there.
func storedBefore(variable *ssa.Alloc, load *ssa.UnOp) bool {
	if fn := load.Parent(); load.Block() == fn.Recover {
		return !Recovers(fn) // a panic can come before each store
	}
	return !Reaches(variable, load, func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && store.Addr == variable
	}, nil)
}

// NeverNilOnEdge reports whether the value i of phi is not nil when the function takes the path that
// gives phi this value.
func NeverNilOnEdge(phi *ssa.Phi, i int) bool { return neverNilOnEdge(phi, i, 0) }

func neverNilOnEdge(phi *ssa.Phi, i, depth int) bool {
	from := phi.Block().Preds[i]
	last := lastInstr(from)
	if last == nil {
		return false
	}
	if branch, ok := last.(*ssa.If); ok && from.Succs[0] != from.Succs[1] {
		if result, ok := phi.Edges[i].(*ssa.Extract); ok && showsSuccess(branch, from.Succs[0] == phi.Block(), result) {
			return true
		}
	}
	return neverNil(phi.Edges[i], last, depth)
}

// showsSuccess reports whether branch shows that the call that gave result did not return an error.
func showsSuccess(branch *ssa.If, holds bool, result *ssa.Extract) bool {
	cmp, ok := branch.Cond.(*ssa.BinOp)
	if !ok || !(cmp.Op == token.EQL && holds || cmp.Op == token.NEQ && !holds) {
		return false
	}
	err, ok := cmp.X.(*ssa.Extract)
	null, isConst := cmp.Y.(*ssa.Const)
	return ok && isConst && null.IsNil() && err.Tuple == result.Tuple && err != result
}

// isOnlyRead reports whether the code only reads the variable at addr through this address. addr can be the variable of a function
// literal. The literals that capture it count too.
func isOnlyRead(addr ssa.Value) bool {
	if addr.Referrers() == nil {
		return true
	}
	for _, ref := range *addr.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if !isLoad(r) {
				return false
			}
		case *ssa.MakeClosure:
			cl, ok := r.Fn.(*ssa.Function)
			if !ok {
				return false
			}
			for i, b := range r.Bindings {
				if b == addr && (i >= len(cl.FreeVars) || !isOnlyRead(cl.FreeVars[i])) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// LocalStore returns the sole store to a local Alloc when that store is in
// the declaring function of the Alloc and no closure or other referrer can
// write to or escape it.
func LocalStore(addr ssa.Value) (*ssa.Store, bool) {
	alloc, ok := addr.(*ssa.Alloc)
	if !ok || alloc.Referrers() == nil {
		return nil, false
	}
	var sole *ssa.Store
	for _, ref := range *alloc.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if !isLoad(r) {
				return nil, false
			}
		case *ssa.Store:
			if r.Addr != alloc || r.Parent() != alloc.Parent() || sole != nil {
				return nil, false
			}
			sole = r
		case *ssa.MakeClosure:
			cl, ok := r.Fn.(*ssa.Function)
			if !ok {
				return nil, false
			}
			for i, b := range r.Bindings {
				if b != alloc {
					continue
				}
				if i >= len(cl.FreeVars) || !isOnlyRead(cl.FreeVars[i]) {
					return nil, false
				}
			}
		default:
			return nil, false
		}
	}
	return sole, sole != nil
}
