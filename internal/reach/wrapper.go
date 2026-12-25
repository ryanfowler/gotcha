package reach

import (
	"go/token"
	"slices"
	"strconv"
	"strings"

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
	f := &follower{wrappers: w, seen: make(map[place]bool)}
	return f.use(place{v: v}, instr) && f.called
}

// follower follows one function value to its calls.
type follower struct {
	wrappers
	seen   map[place]bool
	called bool // a call was found
}

// place is where the function is: v, or a part of v. v can also be the address of
// the variable that holds the function.
type place struct {
	v ssa.Value
	// path has the step of each struct field that leads from v to the function; see
	// fieldStep. The elements of a list are one place.
	path string
}

// fieldStep returns the step of a path through field i of a struct.
func fieldStep(i int) string { return strconv.Itoa(i) + "." }

func (p place) in(v ssa.Value) place { return place{v, p.path} }

// field returns the place of the function in field i of v. It is false if the
// function is in another field.
func (p place) field(v ssa.Value, i int) (place, bool) {
	rest, ok := strings.CutPrefix(p.path, fieldStep(i))
	return place{v, rest}, ok
}

// uses reports whether each use of p leads only to calls with a lock held.
func (f *follower) uses(p place) bool {
	if f.seen[p] {
		return true
	}
	f.seen[p] = true
	if p.v.Referrers() == nil {
		return false
	}
	return !slices.ContainsFunc(*p.v.Referrers(), func(ref ssa.Instruction) bool { return !f.use(p, ref) })
}

// use is uses for one instruction.
func (f *follower) use(p place, instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.DebugRef, *ssa.BinOp: // a comparison with nil
		return true
	case *ssa.ChangeType:
		return f.uses(p.in(x))
	case *ssa.Phi:
		return f.uses(p.in(x)) // possibly another value, but each use of it counts
	case *ssa.UnOp:
		return x.Op == token.MUL && f.uses(p.in(x))
	case *ssa.FieldAddr:
		part, ok := p.field(x, x.Field)
		return !ok || f.uses(part)
	case *ssa.Field:
		part, ok := p.field(x, x.Field)
		return !ok || f.uses(part)
	case *ssa.IndexAddr:
		return f.uses(p.in(x))
	case *ssa.Index:
		return f.uses(p.in(x))
	case *ssa.Slice:
		return f.uses(p.in(x))
	case *ssa.Store:
		// Another value that the place gets is not the function.
		return x.Addr == p.v || f.stored(p, x.Addr)
	case *ssa.MakeClosure:
		if x.Fn == p.v {
			return f.uses(p.in(x))
		}
		return f.uses(p.in(x.Fn.(*ssa.Function).FreeVars[slices.Index(x.Bindings, p.v)]))
	case ssa.CallInstruction:
		return f.call(p, x)
	}
	return false
}

// stored follows the function from p, which the code stores at addr, to the uses of
// the local variable that addr is a part of.
func (f *follower) stored(p place, addr ssa.Value) bool {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			p.path = fieldStep(x.Field) + p.path
			addr = x.X
		case *ssa.IndexAddr:
			addr = x.X
		case *ssa.Alloc:
			return f.uses(p.in(x))
		default:
			return false
		}
	}
}

func (f *follower) call(p place, x ssa.CallInstruction) bool {
	common := x.Common()
	if common.Value == p.v {
		fi := f.wrappers[x.Parent()]
		if fi == nil {
			return false
		}
		i := slices.IndexFunc(fi.Calls, func(site *lockset.CallSite) bool { return site.Instr == x })
		f.called = true
		return i >= 0 && !fi.Calls[i].Async && fi.Calls[i].Held.MustHold()
	}
	if b, ok := common.Value.(*ssa.Builtin); ok {
		return b.Name() == "len"
	}
	callee := common.StaticCallee()
	if callee == nil || f.wrappers[callee] == nil || len(callee.Params) != len(common.Args) {
		return false
	}
	// The code can pass the function more than one time.
	for i, arg := range common.Args {
		if arg == p.v && !f.uses(p.in(callee.Params[i])) {
			return false
		}
	}
	return true
}
