package races

import (
	"cmp"
	"fmt"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/goguard/internal/engine"
)

// callback is a function value whose body is certain.
type callback struct {
	fn *ssa.Function
	// closure creates the value. It is nil for a plain function. If fn is
	// a method, closure binds the receiver: the first parameter of fn.
	closure *ssa.MakeClosure
	method  bool
}

// context gives the functions that the parameters of a function hold in
// one call. A function that runs its argument does different work in each
// context, so it has one summary for each context:
//
//	func (p *pool) Go(f func()) { go f() }
//
// The context of a closure also holds the parameters of the functions
// around it.
type context map[*ssa.Parameter]callback

// key returns a text that is equal for equal contexts.
func (x context) key() string {
	parts := make([]string, 0, len(x))
	for p, cb := range x {
		parts = append(parts, fmt.Sprintf("%p %p %p", p, cb.fn, cb.closure))
	}
	slices.SortFunc(parts, cmp.Compare)
	return strings.Join(parts, ";")
}

// madeBy reports whether fn creates a closure of the context.
func (x context) madeBy(fn *ssa.Function) bool {
	for _, cb := range x {
		if cb.closure != nil && cb.closure.Parent() == fn {
			return true
		}
	}
	return false
}

// resolve returns the function that the value v holds in a context.
func (c *checker) resolve(v ssa.Value, ctx context) (callback, bool) {
	// The limit ends a cycle of variables, as after "a = b; b = a".
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Function:
			return callback{fn: x}, c.isLocal(x)
		case *ssa.MakeClosure:
			if m := c.boundMethod(x); m != nil {
				return callback{fn: m, closure: x, method: true}, c.isLocal(m)
			}
			fn := x.Fn.(*ssa.Function)
			return callback{fn: fn, closure: x}, c.isLocal(fn)
		case *ssa.Parameter:
			cb, ok := ctx[x]
			return cb, ok
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.UnOp:
			if value, ok := engine.SoleValue(x.X); ok && isLoad(x) {
				v = value
				continue
			}
		}
		break
	}
	return callback{}, false
}

func (c *checker) isLocal(fn *ssa.Function) bool {
	_, ok := c.orders.funcs[fn]
	return ok
}

// boundMethod returns the method of a method value such as s.run, or nil.
func (c *checker) boundMethod(mc *ssa.MakeClosure) *ssa.Function {
	fn, ok := mc.Fn.(*ssa.Function)
	if !ok || len(mc.Bindings) != 1 || !strings.HasPrefix(fn.Synthetic, "bound method") {
		return nil
	}
	m, ok := fn.Object().(*types.Func)
	if !ok {
		return nil
	}
	return c.prog.SSA.Pkg.Prog.FuncValue(m.Origin())
}

// target is the function that a call or a go statement runs.
type target struct {
	callback
	// args holds the value of each parameter. The receiver of a bound
	// method is a value of the function that made the closure.
	args []ssa.Value
	ctx  context
}

// target finds the function that a call runs in a context. value is the
// called value, and args are the arguments without the receiver of an
// interface.
func (c *checker) target(call ssa.CallInstruction, value ssa.Value, args []ssa.Value, ctx context) (target, bool) {
	var t target
	if common := call.Common(); common.IsInvoke() && value == common.Value {
		t.fn = c.callee(call)
		args = append([]ssa.Value{value}, args...)
	} else if cb, ok := c.resolve(value, ctx); ok {
		t.callback = cb
		if cb.method {
			args = append([]ssa.Value{cb.closure.Bindings[0]}, args...)
		}
	} else if value == common.Value {
		t.fn = c.callee(call)
	}
	if t.fn == nil {
		return t, false
	}
	t.args, t.ctx = args, make(context)
	for p, cb := range ctx {
		for outer := t.fn.Parent(); outer != nil; outer = outer.Parent() {
			if p.Parent() == outer {
				t.ctx[p] = cb
			}
		}
	}
	if len(args) == len(t.fn.Params) {
		for i, p := range t.fn.Params {
			if _, ok := p.Type().Underlying().(*types.Signature); !ok {
				continue
			}
			if cb, ok := c.resolve(args[i], ctx); ok {
				t.ctx[p] = cb
			}
		}
	}
	return t, true
}
