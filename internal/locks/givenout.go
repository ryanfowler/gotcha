package locks

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// onlyPackageReleases reports whether no other package can release the lock key of fn, although its name is exported. This is
// so in package main, and for a lock directly in an unexported type that the package does not give out:
//
//	type client struct {
//		sync.Mutex
//	}
//
//	func New() io.Reader { return &client{} }
func (ds *deadlockState) onlyPackageReleases(fn *ssa.Function, key engine.LockKey) bool {
	if ds.r.pass.Pkg.Name() == "main" {
		return true
	}
	if key.Origin != engine.LockOriginParamField || key.ParamIdx >= len(fn.Params) || strings.Contains(key.FieldPath, ".") {
		return false
	}
	owner := namedOf(fn.Params[key.ParamIdx].Type())
	if owner == nil || owner.Obj().Exported() || owner.Obj().Pkg() != ds.r.pass.Pkg {
		return false
	}
	out, known := ds.givenOut[owner.Obj()]
	if !known {
		out = ds.givesOut(owner.Obj())
		ds.givenOut[owner.Obj()] = out
	}
	return !out
}

// givesOut reports whether code of a different package can call the methods of the locks in owner: the package has it in an exported
// variable, field, or signature, embeds it in a different type, or converts one of its types to an interface that can release a lock.
func (ds *deadlockState) givesOut(owner *types.TypeName) bool {
	scope := ds.r.pass.Pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		named, ok := types.Unalias(obj.Type()).(*types.Named)
		if _, isType := obj.(*types.TypeName); !isType || !ok {
			if obj.Exported() && mentions(obj.Type(), owner) {
				return true
			}
			continue
		}
		for m := range named.Methods() {
			if m.Exported() && mentions(m.Type(), owner) {
				return true
			}
		}
		under := named.Underlying()
		if fields, ok := under.(*types.Struct); ok {
			for field := range fields.Fields() {
				if (field.Exported() || field.Embedded()) && mentions(field.Type(), owner) {
					return true
				}
			}
		} else if mentions(under, owner) {
			return true
		}
	}
	for _, fi := range ds.r.locks.Funcs {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				mi, ok := instr.(*ssa.MakeInterface)
				if !ok {
					continue
				}
				if from := namedOf(mi.X.Type()); from == nil || from.Obj().Pkg() != ds.r.pass.Pkg {
					continue
				}
				for m := range mi.Type().Underlying().(*types.Interface).Methods() {
					if m.Name() == "Unlock" || m.Name() == "RUnlock" {
						return true
					}
				}
			}
		}
	}
	return false
}

// namedOf returns the declared type of t, or of the value that t points to. It returns nil if t has no name.
func namedOf(t types.Type) *types.Named {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, _ := types.Unalias(t).(*types.Named)
	return named
}

// mentions reports whether t is owner, or has it in an unnamed part, such as the elements of a slice or the results of a function.
func mentions(t types.Type, owner *types.TypeName) bool {
	switch t := types.Unalias(t).(type) {
	case *types.Named:
		if t.Obj() == owner {
			return true
		}
		for arg := range t.TypeArgs().Types() {
			if mentions(arg, owner) {
				return true
			}
		}
	case *types.Map:
		return mentions(t.Key(), owner) || mentions(t.Elem(), owner)
	case interface{ Elem() types.Type }: // a pointer, a slice, an array, or a channel
		return mentions(t.Elem(), owner)
	case *types.Signature:
		return mentions(t.Params(), owner) || mentions(t.Results(), owner)
	case *types.Tuple:
		for v := range t.Variables() {
			if mentions(v.Type(), owner) {
				return true
			}
		}
	case *types.Interface:
		for m := range t.Methods() {
			if mentions(m.Type(), owner) {
				return true
			}
		}
	case *types.Struct:
		for v := range t.Fields() {
			if mentions(v.Type(), owner) {
				return true
			}
		}
	}
	return false
}
