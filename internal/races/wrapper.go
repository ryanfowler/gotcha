package races

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file lets a wrapper keep the conditional accesses of its callee.
//
// An access in a callee that depends on the state is no evidence for a
// caller: the caller can know that the state excludes it. A wrapper
// cannot know that. It does nothing to the state before the call:
//
//	func (w *pod) Reject(msg string) bool { return w.stop(msg) }
//
//	func (w *pod) stop(msg string) bool {
//		if w.done {
//			return false
//		}
//		w.done = true
//		return true
//	}
//
// The write in stop is as conditional in Reject as it is in stop. The
// summary of Reject keeps it as a conditional access of its own. Thus a
// goroutine that runs Reject makes the access, as one that runs stop
// does. See access.nested.

// maxWrapperBlocks limits the size of a function that can be a wrapper.
const maxWrapperBlocks = 16

// importNested adds the conditional accesses of the callee inner to the
// wrapper s. The conditions of an access must read only memory that the
// analysis can name: then a starter that sets the memory decides the
// access. See decided.go.
func (c *checker) importNested(s *summary, call *ssa.Call, inner *summary, thread func([]access) []access) {
	if !c.transparent(call) {
		return
	}
	c.markCertainAccesses(inner)
	var nested []access
	for _, a := range c.guarded(inner, inner.accesses, true, nil) {
		if a.uncertain && !a.blind && len(a.guards) > 0 && a.once == nil {
			nested = append(nested, a)
		}
	}
	for _, a := range thread(nested) {
		a.uncertain, a.nested = true, true
		s.add(c, a)
	}
}

// transparent reports whether the function of call is a wrapper for the
// call: no instruction that can run before the call changes the state of
// the program, or runs code that can.
func (c *checker) transparent(call *ssa.Call) bool {
	fn := call.Parent()
	if len(fn.Blocks) > maxWrapperBlocks || fn.Recover != nil {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if instr == call {
				continue
			}
			if !stateless(instr) && engine.MayPrecede(instr, call, nil) {
				return false
			}
		}
	}
	return true
}

// stateless reports whether an instruction leaves the state of the
// program as it is and runs no code that the analysis does not see.
func stateless(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Go, *ssa.Defer, *ssa.RunDefers, *ssa.Send, *ssa.Select, *ssa.MapUpdate, *ssa.Panic:
		return false
	case *ssa.UnOp:
		return x.Op != token.ARROW
	case *ssa.Store:
		return isOwnArray(x.Addr)
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok {
			switch b.Name() {
			case "len", "cap", "min", "max", "real", "imag", "complex", "make", "new":
				return true
			}
			return false
		}
		callee := x.Call.StaticCallee()
		if callee == nil || callee.Pkg == nil || !isPurePackage(callee.Pkg.Pkg.Path()) {
			return false
		}
		for _, arg := range x.Call.Args {
			if !isFlatValue(arg) {
				return false
			}
		}
		return true
	}
	return true
}

// isOwnArray reports whether addr is an element of an array that the
// function made, as for the arguments of a variadic call.
func isOwnArray(addr ssa.Value) bool {
	elem, ok := addr.(*ssa.IndexAddr)
	if !ok {
		return false
	}
	return ownArray(elem.X) != nil
}

// ownArray returns the new array behind v if the function uses it only
// to store elements and to make one slice.
func ownArray(v ssa.Value) *ssa.Alloc {
	alloc, ok := v.(*ssa.Alloc)
	if !ok {
		return nil
	}
	if _, ok := alloc.Type().Underlying().(*types.Pointer).Elem().Underlying().(*types.Array); !ok {
		return nil
	}
	for _, ref := range *alloc.Referrers() {
		switch ref := ref.(type) {
		case *ssa.IndexAddr, *ssa.Slice, *ssa.DebugRef:
		default:
			_ = ref
			return nil
		}
	}
	return alloc
}

// isFlatValue reports whether an argument can hold no pointer, function,
// or interface with code of the program: a pure function that gets only
// such values runs no code of the program.
func isFlatValue(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return true
	case *ssa.MakeInterface:
		return isFlatType(x.X.Type(), 0)
	case *ssa.Slice:
		// The arguments of a variadic call.
		alloc := ownArray(x.X)
		if alloc == nil {
			return false
		}
		for _, ref := range *alloc.Referrers() {
			elem, ok := ref.(*ssa.IndexAddr)
			if !ok {
				continue
			}
			for _, use := range *elem.Referrers() {
				store, ok := use.(*ssa.Store)
				if !ok || store.Addr != elem || !isFlatValue(store.Val) {
					return false
				}
			}
		}
		return true
	}
	return isFlatType(v.Type(), 0)
}

func isFlatType(t types.Type, depth int) bool {
	if depth > 4 {
		return false
	}
	// A pure function can call a method of the value, as fmt calls
	// String. The method must be pure too.
	if named, ok := types.Unalias(t).(*types.Named); ok && named.NumMethods() > 0 {
		if pkg := named.Obj().Pkg(); pkg == nil || !isPurePackage(pkg.Path()) {
			return false
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Kind() != types.UnsafePointer
	case *types.Array:
		return isFlatType(u.Elem(), depth+1)
	case *types.Struct:
		for i := range u.NumFields() {
			if !isFlatType(u.Field(i).Type(), depth+1) {
				return false
			}
		}
		return true
	}
	return false
}
