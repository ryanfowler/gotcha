package reach

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/lockset"
)

// wrappers finds the request handlers that a function of the package calls with a
// lock held:
//
//	func (s *server) handle(path string, h http.HandlerFunc) {
//		s.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
//			s.mu.Lock()
//			defer s.mu.Unlock()
//			h(w, r)
//		})
//	}
type wrappers map[*ssa.Function]*lockset.FuncInfo

func newWrappers(res *lockset.Result) wrappers {
	w := make(wrappers)
	for _, fi := range res.Funcs {
		w[fi.Fn] = fi
	}
	return w
}

// lock reports whether the use of the function value v in instr leads only to calls
// of v with a lock held.
func (w wrappers) lock(v ssa.Value, instr ssa.Instruction) bool {
	return w.follow(v, instr, make(map[ssa.Value]bool))
}

// uses reports whether v has uses, and each of them leads only to calls with a lock
// held. v can also be the address of the variable that holds the function.
func (w wrappers) uses(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] || v.Referrers() == nil {
		return false
	}
	seen[v] = true
	used := false
	for _, ref := range *v.Referrers() {
		if _, ok := ref.(*ssa.DebugRef); ok {
			continue
		}
		if store, ok := ref.(*ssa.Store); ok && store.Addr == v {
			continue // the variable gets its value
		}
		if !w.follow(v, ref, seen) {
			return false
		}
		used = true
	}
	return used
}

func (w wrappers) follow(v ssa.Value, instr ssa.Instruction, seen map[ssa.Value]bool) bool {
	switch x := instr.(type) {
	case *ssa.ChangeType:
		return w.uses(x, seen)
	case *ssa.UnOp:
		return x.Op == token.MUL && w.uses(x, seen)
	case *ssa.Store:
		cell, ok := x.Addr.(*ssa.Alloc)
		return ok && w.uses(cell, seen)
	case *ssa.MakeClosure:
		if x.Fn == v {
			return w.uses(x, seen)
		}
		return w.uses(x.Fn.(*ssa.Function).FreeVars[slices.Index(x.Bindings, v)], seen)
	case ssa.CallInstruction:
		common := x.Common()
		if common.Value == v {
			fi := w[x.Parent()]
			if fi == nil {
				return false
			}
			i := slices.IndexFunc(fi.Calls, func(site *lockset.CallSite) bool { return site.Instr == x })
			return i >= 0 && !fi.Calls[i].Async && fi.Calls[i].Held.MayHold()
		}
		callee, i := common.StaticCallee(), slices.Index(common.Args, v)
		return callee != nil && w[callee] != nil && i >= 0 && i < len(callee.Params) && w.uses(callee.Params[i], seen)
	}
	return false
}
