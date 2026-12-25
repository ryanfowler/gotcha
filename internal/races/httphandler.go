package races

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// httpHandlerFunc returns the handler function and mux receiver (nil for
// package-level DefaultServeMux) registered via http.HandleFunc,
// (*http.ServeMux).HandleFunc, http.Handle(..., http.HandlerFunc(fn)), or
// (*http.ServeMux).Handle(..., http.HandlerFunc(fn)) in non-test code.
// Test files are excluded because httptest servers often handle a single
// sequential request per test.
func (c *checker) httpHandlerFunc(call *ssa.Call) (ssa.Value, ssa.Value, bool) {
	if call.Call.IsInvoke() || strings.HasSuffix(c.pass.Fset.Position(call.Pos()).Filename, "_test.go") {
		return nil, nil, false
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil, nil, false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Pkg() == nil || m.Pkg().Path() != "net/http" {
		return nil, nil, false
	}
	recv := engine.RecvName(m)
	switch {
	case recv == "" && m.Name() == "HandleFunc" && len(call.Call.Args) == 2:
		return call.Call.Args[1], nil, true
	case recv == "ServeMux" && m.Name() == "HandleFunc" && len(call.Call.Args) == 3:
		mux := call.Call.Args[0]
		if localMux, ok := resolveLocalServeMux(mux); ok && !localMuxRunsConcurrently(localMux) {
			return nil, nil, false
		}
		if isDefaultServeMux(mux) {
			mux = nil
		}
		return call.Call.Args[2], mux, true
	case recv == "" && m.Name() == "Handle" && len(call.Call.Args) == 2:
		if fn := unwrapHTTPHandlerFunc(call.Call.Args[1]); fn != nil {
			return fn, nil, true
		}
	case recv == "ServeMux" && m.Name() == "Handle" && len(call.Call.Args) == 3:
		mux := call.Call.Args[0]
		if localMux, ok := resolveLocalServeMux(mux); ok && !localMuxRunsConcurrently(localMux) {
			return nil, nil, false
		}
		if fn := unwrapHTTPHandlerFunc(call.Call.Args[2]); fn != nil {
			if isDefaultServeMux(mux) {
				mux = nil
			}
			return fn, mux, true
		}
	}
	return nil, nil, false
}

// isDefaultServeMux reports whether v is a load of net/http.DefaultServeMux.
func isDefaultServeMux(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	g, ok := load.X.(*ssa.Global)
	return ok && g.Pkg != nil && g.Pkg.Pkg != nil &&
		g.Pkg.Pkg.Path() == "net/http" && g.Name() == "DefaultServeMux"
}

// resolveLocalServeMux returns the root SSA value representing a locally
// allocated ServeMux (either http.NewServeMux(), a local *http.ServeMux Alloc,
// or a local pointer-cell Alloc whose sole stored value is one of those, as
// created when a closure captures m — including loads via a *ssa.FreeVar).
func resolveLocalServeMux(v ssa.Value) (ssa.Value, bool) {
	if isDirectLocalServeMux(v) {
		return v, true
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		var alloc *ssa.Alloc
		switch x := load.X.(type) {
		case *ssa.Alloc:
			alloc = x
		case *ssa.FreeVar:
			alloc = resolveFreeVarAlloc(x)
		}
		if alloc != nil {
			if sole, ok := engine.SoleValue(alloc); ok && isDirectLocalServeMux(sole) {
				return alloc, true
			}
		}
	}
	return nil, false
}

// resolveFreeVarAlloc traces a captured *ssa.FreeVar back through enclosing
// *ssa.MakeClosure bindings to a single outer *ssa.Alloc cell, or returns nil.
func resolveFreeVarAlloc(fv *ssa.FreeVar) *ssa.Alloc {
	for fv != nil {
		clFn := fv.Parent()
		if clFn == nil || clFn.Parent() == nil {
			return nil
		}
		fvIdx := slices.Index(clFn.FreeVars, fv)
		if fvIdx < 0 {
			return nil
		}
		outer := clFn.Parent()
		var binding ssa.Value
		for _, b := range outer.Blocks {
			for _, instr := range b.Instrs {
				mc, ok := instr.(*ssa.MakeClosure)
				if !ok || mc.Fn != clFn || fvIdx >= len(mc.Bindings) {
					continue
				}
				if binding != nil && binding != mc.Bindings[fvIdx] {
					return nil
				}
				binding = mc.Bindings[fvIdx]
			}
		}
		switch b := binding.(type) {
		case *ssa.Alloc:
			return b
		case *ssa.FreeVar:
			fv = b
		default:
			return nil
		}
	}
	return nil
}

func isDirectLocalServeMux(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Call:
		if x.Call.IsInvoke() {
			return false
		}
		callee := x.Call.StaticCallee()
		if callee == nil {
			return false
		}
		m, ok := callee.Object().(*types.Func)
		return ok && m.Pkg() != nil && m.Pkg().Path() == "net/http" && m.Name() == "NewServeMux"
	case *ssa.Alloc:
		ptr, ok := x.Type().(*types.Pointer)
		return ok && isNamed(ptr.Elem(), "net/http", "ServeMux")
	}
	return false
}

// localMuxRunsConcurrently reports whether a locally allocated ServeMux is
// published directly to concurrent HTTP serving (via Return, http.ListenAndServe*,
// http.Serve*, or storing into http.Server.Handler — including from a capturing
// closure or go statement) and has no unknown uses such as middleware wrappers
// (e.g. serialize(mux)) or local ServeHTTP calls/helpers.
func localMuxRunsConcurrently(root ssa.Value) bool {
	declFn := root.Parent()
	published := false
	seen := make(map[ssa.Value]bool)
	var checkRefs func(val ssa.Value) bool
	checkRefs = func(val ssa.Value) bool {
		if seen[val] {
			return true
		}
		seen[val] = true
		refs := val.Referrers()
		if refs == nil {
			return true
		}
		for _, r := range *refs {
			switch x := r.(type) {
			case *ssa.DebugRef:
				continue
			case *ssa.MakeInterface:
				if x.X != val {
					return false
				}
				if !checkRefs(x) {
					return false
				}
			case *ssa.UnOp:
				// Dereferencing a captured mux pointer cell (*ssa.Alloc or *ssa.FreeVar).
				if x.Op == token.MUL && x.X == val {
					if !checkRefs(x) {
						return false
					}
					continue
				}
				return false
			case *ssa.MakeClosure:
				// Follow the captured mux cell into the closure's FreeVar.
				fn, ok := x.Fn.(*ssa.Function)
				if !ok {
					return false
				}
				matched := false
				for i, b := range x.Bindings {
					if b == val && i < len(fn.FreeVars) {
						matched = true
						if !checkRefs(fn.FreeVars[i]) {
							return false
						}
					}
				}
				if !matched {
					return false
				}
			case *ssa.Return:
				// Only a return from the function declaring the mux publishes it;
				// a closure returning the mux to its enclosing function may still
				// serve a single request (e.g. get().ServeHTTP(w, r)).
				if x.Parent() != declFn {
					continue
				}
				published = true
			case *ssa.Store:
				// Allow the sole initialization store into the local cell root.
				if x.Addr == root {
					continue
				}
				if x.Val != val {
					return false
				}
				fa, ok := x.Addr.(*ssa.FieldAddr)
				if !ok {
					return false
				}
				ptr, ok := fa.X.Type().Underlying().(*types.Pointer)
				if !ok || !isNamed(ptr.Elem(), "net/http", "Server") {
					return false
				}
				st, ok := ptr.Elem().Underlying().(*types.Struct)
				if !ok || fa.Field >= st.NumFields() || st.Field(fa.Field).Name() != "Handler" {
					return false
				}
				published = true
			case ssa.CallInstruction:
				common := x.Common()
				if common.IsInvoke() {
					return false
				}
				sc := common.StaticCallee()
				if sc == nil {
					return false
				}
				sm, ok := sc.Object().(*types.Func)
				if !ok || sm.Pkg() == nil || sm.Pkg().Path() != "net/http" {
					return false
				}
				recv := engine.RecvName(sm)
				if recv == "ServeMux" && len(common.Args) > 0 && common.Args[0] == val {
					if _, isCall := x.(*ssa.Call); isCall {
						switch sm.Name() {
						case "Handle", "HandleFunc", "Handler":
							continue
						}
					}
					// ServeHTTP or non-direct ServeMux method: do not treat as concurrent.
					return false
				}
				if recv == "" {
					switch sm.Name() {
					case "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS":
						published = true
						continue
					}
				}
				return false
			default:
				return false
			}
		}
		return true
	}
	if !checkRefs(root) {
		return false
	}
	return published
}

// unwrapHTTPHandlerFunc extracts fn from an http.Handler interface value
// constructed via http.HandlerFunc(fn).
func unwrapHTTPHandlerFunc(v ssa.Value) ssa.Value {
	if mi, ok := v.(*ssa.MakeInterface); ok {
		v = mi.X
	}
	if ct, ok := v.(*ssa.ChangeType); ok {
		if named, ok := ct.Type().(*types.Named); ok &&
			named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "net/http" &&
			named.Obj().Name() == "HandlerFunc" {
			return ct.X
		}
	}
	return nil
}
