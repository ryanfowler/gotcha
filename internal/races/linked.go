package races

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the calls that possibly wait for a goroutine although the search cannot follow them. An object links the call and the
// goroutine:
//
//	r, w := io.Pipe()
//	go func() {
//		defer w.Close()
//		n = 1
//	}()
//	io.ReadAll(r) // returns after the close
//	use(n)
//
// An object links them in one of these cases. The goroutine must use it in a call after its access, if the search cannot follow this call.
//   - The call gets one result of a function, and the goroutine uses an other result of the same call of this function.
//   - The call that starts the goroutine returns a function or a channel, and its caller calls the function or waits on the channel.
//   - The call gets a channel from an object that the goroutine also uses, or the caller waits on this channel itself.
//   - The call is a method of the object without parameters, and it returns nothing or only an error, as the method Wait of a group in a
//     library.
//
// Two goroutines that only use the same object, such as a connection or a logger, have no link: this seldom gives an order.

// object names an object: the value from which it comes, and the fields and pointers from there.
type object struct {
	root   ssa.Value
	result int // the number of the result, plus 1, if root is a call with several ones
	path   string
}

// maxLinkCalls is the number of calls through which a value can come from an object that links two goroutines. It is also the number of
// functions of the package that can be around the call that waits.
const maxLinkCalls = 4

// frames has the values of the parameters of the functions on a way.
type frames map[*ssa.Parameter]ssa.Value

// framesOf returns the frames of a way, in which each call or go statement leads to the function of the next instruction.
func framesOf(way []ssa.Instruction) frames {
	f := make(frames)
	for i, at := range way[:max(0, len(way)-1)] {
		if call, ok := at.(ssa.CallInstruction); ok {
			f.enter(call, way[i+1].Parent())
		}
	}
	return f
}

// enter adds the parameters of fn, which call runs.
func (f frames) enter(call ssa.CallInstruction, fn *ssa.Function) {
	if len(call.Common().Args) == len(fn.Params) {
		for i, param := range fn.Params {
			f[param] = call.Common().Args[i]
		}
	}
}

// objectOf returns the object that v names.
func (f frames) objectOf(v ssa.Value) (o object) {
	for range engine.MaxSteps {
		v = engine.Origin(v)
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.TypeAssert:
			v = x.X
		case *ssa.UnOp:
			v, o.path = x.X, "*"+o.path
		case *ssa.FieldAddr:
			v, o.path = x.X, "."+engine.Deref(x.X.Type()).Underlying().(*types.Struct).Field(x.Field).Name()+o.path
		case *ssa.Parameter:
			arg, ok := f[x]
			if !ok {
				o.root = v
				return o
			}
			v = arg
		case *ssa.Extract:
			o.root, o.result = x.Tuple, x.Index+1
			return o
		default:
			o.root = v
			return o
		}
	}
	o.root = v
	return o
}

// objectsOf returns the objects that v can name. With calls, it also returns the ones that the calls got which made v.
func (c *checker) objectsOf(f frames, v ssa.Value, calls int) (out []object) {
	seen := make(map[object]bool)
	var visit func(v ssa.Value, path string, calls int)
	visit = func(v ssa.Value, path string, calls int) {
		o := f.objectOf(v)
		o.path += path
		if seen[o] || len(seen) == engine.MaxSteps {
			return
		}
		seen[o] = true
		out = append(out, o)
		switch root := o.root.(type) {
		case *ssa.Call:
			if calls > 0 {
				for _, arg := range c.linkValues(root) {
					visit(arg, "", calls-1)
				}
			}
		case *ssa.Phi:
			for _, edge := range root.Edges {
				visit(edge, o.path, calls)
			}
		case *ssa.MakeClosure:
			if isMethodValue(root) {
				visit(root.Bindings[0], "", calls)
			}
		case *ssa.Alloc: // a variable with several values, or a new struct
			assigned := func(addr ssa.Value, name string) {
				path, ok := strings.CutPrefix(o.path, name+"*")
				for _, ref := range *addr.Referrers() {
					if store, isStore := ref.(*ssa.Store); ok && isStore && store.Addr == addr {
						visit(store.Val, path, calls)
					}
				}
			}
			assigned(root, "")
			for _, ref := range *root.Referrers() {
				if field, ok := ref.(*ssa.FieldAddr); ok {
					assigned(field, f.objectOf(field).path)
				}
			}
		}
	}
	visit(v, "", calls)
	return out
}

// isMethodValue reports whether v is a method value such as w.Close.
func isMethodValue(v ssa.Value) bool {
	fn := engine.FunctionOf(engine.Origin(v))
	return fn != nil && strings.HasPrefix(fn.Synthetic, "bound method")
}

// unknownCalls returns the calls that the search cannot follow: the ones of instrs, and the ones in the functions of the package that they
// call or give to a call. It adds the parameters of these functions to f.
func (c *checker) unknownCalls(f frames, instrs []ssa.Instruction) (out []ssa.CallInstruction) {
	seen := make(map[*ssa.Function]bool)
	var visit func(instr ssa.Instruction, calls int)
	visit = func(instr ssa.Instruction, calls int) {
		call, ok := instr.(ssa.CallInstruction)
		if !ok || !slices.ContainsFunc(c.operations().At(call), func(op engine.Signal) bool { return !op.Known() }) {
			return
		}
		enter := func(v ssa.Value) bool {
			fn := engine.FunctionOf(engine.Origin(v))
			if fn == nil || !c.isLocal(fn) || len(fn.Blocks) == 0 {
				return false
			}
			if !seen[fn] && calls > 0 {
				seen[fn] = true
				if v == call.Common().Value {
					f.enter(call, fn)
				}
				for _, b := range fn.Blocks {
					for _, inner := range b.Instrs {
						visit(inner, calls-1)
					}
				}
			}
			return true
		}
		if !enter(call.Common().Value) {
			out = append(out, call)
		}
		for _, arg := range call.Common().Args {
			enter(arg)
		}
	}
	for _, instr := range instrs {
		visit(instr, maxLinkCalls)
	}
	return out
}

// linkValues returns the values that call gets and that can lead to a signal. No function can end a context that it gets.
func (c *checker) linkValues(call ssa.CallInstruction) []ssa.Value {
	return slices.DeleteFunc(append(slices.Clone(call.Common().Args), call.Common().Value), func(v ssa.Value) bool {
		_, static := v.(*ssa.Function)
		return static || engine.IsNamed(v.Type(), "context", "Context") || !c.operations().CanLink(v)
	})
}

// findLinks finds the calls of n that an object links to the speaker. start is the instruction that starts the speaker, hears is the way of
// the goroutine to its access, and tells the one of the speaker. The object with the memory that both use is not a link.
func (n *namedWaits) findLinks(start ssa.Instruction, hears, tells []ssa.Instruction, memory engine.Location) {
	starter, _ := start.(*ssa.Call) // nil for a go statement
	var used []object
	theirs := framesOf(tells)
	for _, call := range n.c.unknownCalls(theirs, n.silent) {
		for _, v := range n.c.linkValues(call) {
			used = append(used, n.c.objectsOf(theirs, v, 0)...)
		}
	}
	own := framesOf(hears)
	links := func(v ssa.Value, onlyWaits bool) bool {
		_, isChannel := v.Type().Underlying().(*types.Chan)
		_, isFunction := v.Type().Underlying().(*types.Signature)
		return slices.ContainsFunc(n.c.objectsOf(own, v, maxLinkCalls), func(o object) bool {
			return starter != nil && o.root == starter && (isChannel || isFunction) || slices.ContainsFunc(used, func(u object) bool {
				if o == u {
					return isChannel || onlyWaits && o != (object{root: memory.Root})
				}
				return o.root == u.root && o.result != u.result
			})
		})
	}
	n.calls = slices.DeleteFunc(n.calls, func(instr ssa.Instruction) bool {
		linked := slices.ContainsFunc(n.c.unknownCalls(own, []ssa.Instruction{instr}), func(call ssa.CallInstruction) bool {
			of := call.Common()
			method := of.Signature().Recv() != nil || of.IsInvoke() || isMethodValue(of.Value)
			results := of.Signature().Results()
			noValue := results.Len() == 0 || results.Len() == 1 && types.Identical(results.At(0).Type(), errorType)
			onlyWaits := method && of.Signature().Params().Len() == 0 && noValue
			return slices.ContainsFunc(n.c.linkValues(call), func(v ssa.Value) bool { return links(v, onlyWaits) })
		})
		if linked {
			n.linked = append(n.linked, instr)
		}
		return linked
	})
	for _, giver := range n.givers {
		if links(giver, false) {
			n.answers = append(n.answers, giver)
		}
	}
}
