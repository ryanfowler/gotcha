package outcome

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file is about the objects of the standard library that keep an error for a later call, as bufio.Scanner does for its method Err:
//
//	func (b *Reader) fill() {
//		n, err := b.rd.Read(b.buf[b.w:])
//		if err != nil {
//			b.err = err
//		}
//	}
//
// A method that returns the field err can fail if the call of Read can fail. The search does not examine if an earlier call failed. It
// is thus only for the standard library, whose methods document this.

// keptErrors has the code of a package that assigns errors to fields, and that loads them.
type keptErrors struct {
	stores map[*types.Var][]*ssa.Store
	loads  map[*types.Var][]*ssa.Function
	calls  map[*ssa.Function][]*ssa.CallCommon // the calls of each function in the package
}

func makeKeptErrors(funcs []*ssa.Function) keptErrors {
	k := keptErrors{make(map[*types.Var][]*ssa.Store), make(map[*types.Var][]*ssa.Function), make(map[*ssa.Function][]*ssa.CallCommon)}
	for _, fn := range funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.Store:
					if field := errorField(x.Addr); field != nil {
						k.stores[field] = append(k.stores[field], x)
					}
				case *ssa.UnOp:
					if field := errorField(x.X); field != nil && x.Op == token.MUL {
						k.loads[field] = append(k.loads[field], fn)
					}
				case *ssa.Call:
					if callee := x.Call.StaticCallee(); callee != nil {
						k.calls[callee] = append(k.calls[callee], &x.Call)
					}
				}
			}
		}
	}
	return k
}

// errorField returns the field with an error that addr is the address of, or nil.
func errorField(addr ssa.Value) *types.Var {
	if field, ok := addr.(*ssa.FieldAddr); ok {
		if variable, ok := engine.FieldVar(field); ok && isError(variable.Type()) {
			return variable
		}
	}
	return nil
}

// values returns the errors that the package assigns to the field.
func (k *keptErrors) values(field *types.Var) []ssa.Value {
	var values []ssa.Value
	for _, store := range k.stores[field] {
		values = append(values, store.Val)
	}
	return values
}

// addCallers adds the functions that load the error of a call from a field to the callers of its function.
func (k *keptErrors) addCallers(callers map[*ssa.Function][]*ssa.Function) {
	for field, stores := range k.stores {
		add := func(v ssa.Value) {
			for _, call := range failedCalls(v) {
				if callee := call.Call.StaticCallee(); callee != nil {
					callers[callee] = append(callers[callee], k.loads[field]...)
				}
			}
		}
		for _, store := range stores {
			add(store.Val)
			if p, ok := store.Val.(*ssa.Parameter); ok {
				for _, call := range k.calls[p.Parent()] {
					add(call.Args[slices.Index(p.Parent().Params, p)])
				}
			}
		}
	}
}

// failedCalls returns the calls that can give the error v.
func failedCalls(v ssa.Value) []*ssa.Call {
	var calls []*ssa.Call
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if v = engine.LastValue(v); seen[v] {
			return
		}
		seen[v] = true
		if call := callOf(v); call != nil {
			calls = append(calls, call)
		} else if phi, ok := v.(*ssa.Phi); ok {
			for _, edge := range phi.Edges {
				visit(edge)
			}
		}
	}
	visit(v)
	return calls
}

// loadsFailure reports whether instr loads an error from a field of an object, and a function of the package assigned the error of a call
// that can fail to it.
func (w *view) loadsFailure(instr ssa.Instruction) bool {
	load, ok := instr.(*ssa.UnOp)
	if !ok || load.Op != token.MUL || !w.f.r.standard() || w.depth >= maxObjectDepth {
		return false
	}
	field := errorField(load.X)
	if field == nil {
		return false
	}
	w.depth++
	defer func() { w.depth-- }()
	object := load.X.(*ssa.FieldAddr).X
	return slices.ContainsFunc(w.f.kept.stores[field], func(store *ssa.Store) bool {
		return w.keepsFailure(store.Val, store.Addr.(*ssa.FieldAddr).X, object)
	})
}

// keepsFailure reports whether the error v is that of a call that can fail. The function that has the call knows the object as inner, and
// the function of the view knows it as outer.
func (w *view) keepsFailure(v, inner, outer ssa.Value) bool {
	at := placeOf(inner)
	fn := inner.Parent()
	if p, ok := v.(*ssa.Parameter); ok {
		// Such as the function setErr of an object.
		i, object := slices.Index(fn.Params, p), slices.Index(fn.Params, parameterAt(at))
		return object >= 0 && slices.ContainsFunc(w.f.kept.calls[fn], func(call *ssa.CallCommon) bool {
			_, again := call.Args[i].(*ssa.Parameter)
			return !again && w.keepsFailure(call.Args[i], call.Args[object], outer)
		})
	}
	caller := &view{f: w.f, fn: fn, depth: w.depth, allows: func(need facts.FailureNeed) bool {
		if need.Param < 0 {
			return false
		}
		p := fn.Params[need.Param]
		if p == parameterAt(at) {
			return w.fulfils(outer, need)
		}
		// The function that makes the object knows the other arguments. A pointer to an object of the library, such as sql.DB, works with
		// something outside of the program, but a reader possibly does not.
		_, isPointer := p.Type().Underlying().(*types.Pointer)
		return isPointer && (need.Kind == facts.NeedsFailure || need.Kind == facts.NeedsUnknown)
	}}
	return slices.ContainsFunc(failedCalls(v), func(call *ssa.Call) bool { return caller.canFail(&call.Call) })
}

// parameterAt returns the parameter that at is, or nil.
func parameterAt(at place) *ssa.Parameter {
	p, _ := at.base.(*ssa.Parameter)
	if at.field != "" {
		return nil
	}
	return p
}
