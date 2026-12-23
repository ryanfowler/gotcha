package reach

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// element is the step of a path from a map or a slice to one of its elements.
// Two objects with equal paths that contain it can be different elements.
const element = "[*]"

// hasElement reports whether a path goes through an element.
func hasElement(path string) bool { return strings.Contains(path, element) }

// objectOf names the object that v points to. It fails if v does not come from
// a parameter or a package variable, through fields and elements only.
func objectOf(v ssa.Value, fn *ssa.Function) (report.Object, bool) {
	return resolve(v, fn, 0)
}

func resolve(v ssa.Value, fn *ssa.Function, depth int) (report.Object, bool) {
	if key, ok := engine.ResolveLockKey(v, fn); ok {
		return objectAt(key), true
	}
	if depth > maxDepth {
		return report.Object{}, false
	}
	step := func(v ssa.Value, name string) (report.Object, bool) {
		o, ok := resolve(v, fn, depth+1)
		o.Path = join(o.Path, name)
		return o, ok
	}
	switch x := v.(type) {
	case *ssa.FieldAddr:
		name, ok := fieldName(deref(x.X.Type()), x.Field)
		if !ok {
			return report.Object{}, false
		}
		if cell, ok := x.X.(*ssa.Alloc); ok {
			if val := copied(cell, x); val != nil {
				return step(val, name)
			}
			break
		}
		return step(x.X, name)
	case *ssa.Field:
		name, ok := fieldName(x.X.Type(), x.Field)
		if !ok {
			return report.Object{}, false
		}
		return step(x.X, name)
	case *ssa.IndexAddr:
		return step(x.X, element)
	case *ssa.Lookup:
		return step(x.X, element)
	case *ssa.UnOp:
		if x.Op != token.MUL {
			break
		}
		switch cell := x.X.(type) {
		case *ssa.FieldAddr, *ssa.IndexAddr:
			return step(cell, "")
		case *ssa.Alloc:
			if val, ok := engine.SoleValue(cell); ok {
				return step(val, "")
			}
			if val := copied(cell, x); val != nil {
				return step(val, "")
			}
		}
	case *ssa.Extract:
		switch t := x.Tuple.(type) {
		case *ssa.Lookup:
			if x.Index == 0 {
				return step(t, "")
			}
		case *ssa.TypeAssert:
			if x.Index == 0 {
				return step(t, "")
			}
		case *ssa.Call:
			return resolveResult(t, x.Index, fn, depth+1)
		case *ssa.Next:
			if rng, ok := t.Iter.(*ssa.Range); ok && x.Index == 2 && isMap(rng.X.Type()) {
				return step(rng.X, element)
			}
		}
	case *ssa.Call:
		return resolveResult(x, 0, fn, depth+1)
	case *ssa.TypeAssert:
		return step(x.X, "")
	case *ssa.ChangeInterface:
		return step(x.X, "")
	case *ssa.ChangeType:
		return step(x.X, "")
	case *ssa.MakeInterface:
		return step(x.X, "")
	case *ssa.Slice:
		return step(x.X, "")
	}
	return report.Object{}, false
}

// resolveResult names the object that a function of the package returns, such as
// the one that s.find(id) gets from a map of s. Each return must give this
// object, or nil. An object that only one call gets has no name, because the
// caller does not share it; see givesOnce.
func resolveResult(call *ssa.Call, i int, fn *ssa.Function, depth int) (report.Object, bool) {
	callee := call.Call.StaticCallee()
	if callee == nil || callee.Pkg != fn.Pkg || callee.Parent() != nil || len(callee.Blocks) == 0 {
		return report.Object{}, false
	}
	var found report.Object
	any := false
	for _, b := range callee.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == callee.Recover {
			continue
		}
		v := engine.ReturnedValue(ret, i)
		if c, ok := v.(*ssa.Const); ok && c.IsNil() {
			continue
		}
		o, ok := resolve(v, callee, depth)
		if !ok || any && o != found || givesOnce(v, ret, depth) {
			return report.Object{}, false
		}
		found, any = o, true
	}
	if !any || found.Global != "" {
		return found, any
	}
	arg, ok := resolve(call.Call.Args[found.Param], fn, depth)
	arg.Path = join(arg.Path, found.Path)
	return arg, ok
}

// copied returns the struct that the code copies to a local variable, or nil. at
// uses the copy, and some path must lead to it without a change of a reference in the copy.
func copied(cell *ssa.Alloc, at ssa.Instruction) ssa.Value {
	var from *ssa.Store
	var changes []ssa.Instruction
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != cell || from != nil {
				return nil
			}
			from = x
		case *ssa.FieldAddr:
			if !refers(deref(x.Type())) {
				continue // the field does not lead to other objects
			}
			for _, use := range *x.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == x {
					changes = append(changes, store)
				}
			}
		}
	}
	if from == nil || len(changes) > 0 && !engine.Reaches(from, at, func(i ssa.Instruction) bool { return slices.Contains(changes, i) }, nil) {
		return nil
	}
	return from.Val
}

// fieldName returns the name of field i of the struct type t, or ("", false)
// if t is not a concrete struct (e.g. a struct-constrained type parameter).
func fieldName(t types.Type, i int) (string, bool) {
	st, ok := t.Underlying().(*types.Struct)
	if !ok || i < 0 || i >= st.NumFields() {
		return "", false
	}
	return st.Field(i).Name(), true
}

// isCopy reports whether addr is a part of a local copy of a struct. Other
// goroutines do not see a change of the copy.
func isCopy(addr ssa.Value) bool {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
		case *ssa.Alloc:
			return true
		default:
			return false
		}
	}
}
