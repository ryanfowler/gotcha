package locks

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the methods that configure an object before its use:
//
//	func (s *server) SetLogger(l *Logger) { s.logger = l }
//
// Such a method seldom takes a lock. If no other code assigns the field, a lock that is
// held during the reads is there for different data.

// isSetter reports whether fn is a method that only stores its parameters in fields of the
// receiver.
func isSetter(fn *ssa.Function) bool {
	if fn.Parent() != nil || fn.Signature.Recv() == nil || len(fn.Params) < 2 || len(fn.Blocks) != 1 {
		return false
	}
	stores := false
	for _, instr := range fn.Blocks[0].Instrs {
		switch x := instr.(type) {
		case *ssa.DebugRef, *ssa.FieldAddr, *ssa.Return, *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType, *ssa.Convert:
		case *ssa.Store:
			if engine.ObjectRoot(x.Addr) != ssa.Value(fn.Params[0]) || !slices.Contains(fn.Params[1:], parameterOf(x.Val)) {
				return false
			}
			stores = true
		default:
			return false
		}
	}
	return stores
}

// parameterOf returns the parameter that v is a conversion of, or nil.
func parameterOf(v ssa.Value) *ssa.Parameter {
	for {
		switch x := v.(type) {
		case *ssa.Parameter:
			return x
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.Convert:
			v = x.X
		default:
			return nil
		}
	}
}

// returnsReceiver reports whether a setter returns its receiver. The code then calls it in
// the expression that makes the object: New().WithName("a").
func returnsReceiver(setter *ssa.Function) bool {
	ret, ok := setter.Blocks[0].Instrs[len(setter.Blocks[0].Instrs)-1].(*ssa.Return)
	return ok && len(ret.Results) == 1 && engine.ObjectRoot(ret.Results[0]) == ssa.Value(setter.Params[0])
}

// isConfigured reports whether only setters without lock g assign field f of s, and no
// function takes g only for f. The lock is then no evidence that other goroutines run
// during a setter.
func (r *runner) isConfigured(s *structStats, f *fieldStats, g guardID) bool {
	set := false
	for _, a := range f.accesses {
		t := a.touch
		if t.Kind != accessWrite || t.Private || t.InTest && !r.cfg.IncludeTests {
			continue
		}
		if _, holds := a.guards[g]; holds || len(a.maybe) > 0 || !isSetter(t.Fn) {
			return false
		}
		set = true
	}
	return set && !slices.ContainsFunc(f.accesses, func(a *access) bool {
		_, holds := a.guards[g]
		return holds && a.counted() && !r.readsOtherField(s, f, a.touch.Fn, g)
	})
}

// readsOtherField reports whether fn also uses a field other than f with lock g held.
func (r *runner) readsOtherField(s *structStats, f *fieldStats, fn *ssa.Function, g guardID) bool {
	for _, other := range s.fields {
		if other != f && slices.ContainsFunc(other.accesses, func(a *access) bool {
			_, holds := a.guards[g]
			return holds && a.touch.Fn == fn
		}) {
			return true
		}
	}
	return false
}
