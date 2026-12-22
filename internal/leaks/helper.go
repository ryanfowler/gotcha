package leaks

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// helper is a function of the package that gets something and gives it to its caller,
// who must then release it:
//
//	func openConfig(dir string) (*os.File, error) {
//		return os.Open(filepath.Join(dir, "config"))
//	}
type helper struct {
	resource *resource // nil for an HTTP response
	source   *ssa.Call // the call that gets it
}

// helperOf returns what fn is a helper for, or nil. Each return of fn must give nil or
// something that fn got, and fn must not keep it or release it before.
func (c *checker) helperOf(fn *ssa.Function) *helper {
	if h, ok := c.helpers[fn]; ok {
		return h
	}
	c.helpers[fn] = nil // for a function that calls itself
	h := c.findHelper(fn)
	c.helpers[fn] = h
	return h
}

func (c *checker) findHelper(fn *ssa.Function) *helper {
	// A function literal has no name for the message.
	if fn.Object() == nil || fn.Pkg != c.prog.SSA.Pkg || len(fn.Blocks) == 0 {
		return nil
	}
	results := fn.Signature.Results()
	if results.Len() < 2 || !isError(results.At(results.Len()-1).Type()) {
		return nil
	}
	sources, ok := returnedCalls(fn)
	if !ok {
		return nil
	}
	var found *helper
	for _, call := range sources {
		h := &helper{source: call}
		if !c.givesResponse(call) {
			if h.resource = c.resourceFrom(&call.Call); h.resource == nil {
				return nil
			}
		}
		if found != nil && found.resource != h.resource || !c.passesOn(fn, call, h.resource) {
			return nil
		}
		if found == nil {
			found = h
		}
	}
	if found == nil {
		return nil
	}
	if r := found.resource; r != nil && (r == statement || !slices.ContainsFunc(r.releases, func(name string) bool {
		m, _, _ := types.LookupFieldOrMethod(results.At(0).Type(), false, nil, name)
		_, ok := m.(*types.Func)
		return ok
	})) {
		return nil // the close of the database closes the statement, or the caller cannot release the value
	}
	return found
}

// returnedCalls returns the calls whose first result is the first result of fn. It
// returns false if fn can return another value that is not nil.
func returnedCalls(fn *ssa.Function) (calls []*ssa.Call, ok bool) {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Const:
			return x.IsNil()
		case *ssa.MakeInterface:
			return visit(x.X)
		case *ssa.ChangeInterface:
			return visit(x.X)
		case *ssa.Phi:
			for _, e := range x.Edges {
				if !visit(e) {
					return false
				}
			}
			return true
		case *ssa.Extract:
			call, ok := x.Tuple.(*ssa.Call)
			if !ok || x.Index != 0 {
				return false
			}
			calls = append(calls, call)
			return true
		}
		return false
	}
	for _, b := range fn.Blocks {
		if b == fn.Recover {
			continue
		}
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && !visit(engine.ReturnedValue(ret, 0)) {
			return nil, false
		}
	}
	return calls, true
}

// passesOn reports whether fn only gives the value of call to its caller: fn does not
// keep it, and does not release it on a path to a return of the value.
func (c *checker) passesOn(fn *ssa.Function, call *ssa.Call, r *resource) bool {
	a := acquired(call)
	if a.value == nil {
		return false
	}
	if r == nil {
		if cancelsAtReturn(fn) {
			return false // the end of the context closes the connection
		}
		inspectHTTPResp(fn, a.value, &a)
	} else {
		c.inspectResource(fn, &a, r)
	}
	if a.hasUnknowns() || !a.hasTransfers() {
		return false
	}
	return !slices.ContainsFunc(a.releases, func(release ownedAction) bool {
		if _, ok := release.instr.(*ssa.Defer); ok {
			return true
		}
		return slices.ContainsFunc(a.transfers, func(ret ownedAction) bool {
			return engine.Reaches(release.instr, ret.instr, never, nil)
		})
	})
}

// acquired returns the acquisition that call makes, with its value and its error.
func acquired(call *ssa.Call) acquisition {
	a := acquisition{call: call}
	for _, ref := range *call.Referrers() {
		ext, ok := ref.(*ssa.Extract)
		switch {
		case !ok:
		case ext.Index == 0:
			a.value = ext
		case ext.Index == call.Type().(*types.Tuple).Len()-1:
			a.err = ext
		}
	}
	return a
}

// cancelsAtReturn reports whether fn defers a call of a context.CancelFunc.
func cancelsAtReturn(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if d, ok := instr.(*ssa.Defer); ok && types.TypeString(types.Unalias(d.Call.Value.Type()), nil) == "context.CancelFunc" {
				return true
			}
		}
	}
	return false
}

// helperPos returns the position where the helper that call calls gets its value, or
// token.NoPos if call does not call a helper.
func (c *checker) helperPos(call *ssa.Call) token.Pos {
	if fn := call.Call.StaticCallee(); fn != nil {
		if h := c.helperOf(fn); h != nil {
			return h.source.Pos()
		}
	}
	return token.NoPos
}

func isError(t types.Type) bool {
	return types.Identical(t, types.Universe.Lookup("error").Type())
}
