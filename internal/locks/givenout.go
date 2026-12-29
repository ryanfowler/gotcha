package locks

import (
	"go/types"
	"slices"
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

// givesBackOwner reports whether ret gives the object that has the lock key to the caller, which can then release the lock.
func givesBackOwner(ret *ssa.Return, key engine.LockKey) bool {
	params := ret.Parent().Params
	return key.Origin == engine.LockOriginParamField && key.ParamIdx < len(params) && engine.GivesBack(ret, params[key.ParamIdx])
}

// givesOut reports whether code of a different package can call the methods of the locks in owner: the package has it in an exported
// name, variable, field, or signature, embeds it in a different type, converts it to one, or converts one of its types to an interface
// that can release a lock. It ignores reflection, and a value in an interface without Unlock that other code then asserts to one with Unlock.
func (ds *deadlockState) givesOut(owner *types.TypeName) bool {
	scope := ds.r.pass.Pkg.Scope()
	names := namesOf(owner)
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		typ, isType := obj.(*types.TypeName)
		if obj.Exported() && (isType && slices.Contains(names, fullName(typ)) || !isType && mentions(obj.Type(), names)) {
			return true
		}
		if !isType || typ.IsAlias() {
			continue
		}
		if named, ok := obj.Type().(*types.Named); ok {
			for m := range named.Methods() {
				if m.Exported() && mentions(m.Type(), names) {
					return true
				}
			}
		}
		under, isStruct := obj.Type().Underlying().(*types.Struct)
		if !isStruct {
			if mentions(obj.Type().Underlying(), names) {
				return true
			}
			continue
		}
		for field := range under.Fields() {
			if (field.Exported() || field.Embedded()) && mentions(field.Type(), names) {
				return true
			}
		}
	}
	for _, fi := range ds.r.locks.Funcs {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.ChangeType:
					from, to := namedOf(x.X.Type()), namedOf(x.Type())
					if from != nil && to != nil && from.Obj() != to.Obj() && (from.Obj() == owner || to.Obj() == owner) {
						return true
					}
				case *ssa.MakeInterface:
					if from := namedOf(x.X.Type()); from == nil || from.Obj().Pkg() != ds.r.pass.Pkg {
						continue
					}
					for m := range x.Type().Underlying().(*types.Interface).Methods() {
						if m.Name() == "Unlock" || m.Name() == "RUnlock" {
							return true
						}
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

// namesOf returns the names in the package of owner that stand for owner: its own, and each alias that has one of these names in its type.
func namesOf(owner *types.TypeName) []string {
	scope := owner.Pkg().Scope()
	names := []string{fullName(owner)}
	for known := 0; known < len(names); {
		known = len(names)
		for _, name := range scope.Names() {
			typ, ok := scope.Lookup(name).(*types.TypeName)
			if !ok || slices.Contains(names, fullName(typ)) {
				continue
			}
			if alias, ok := typ.Type().(*types.Alias); ok && mentions(alias.Rhs(), names) {
				names = append(names, fullName(typ))
			}
		}
	}
	return names
}

func fullName(typ *types.TypeName) string { return typ.Pkg().Path() + "." + typ.Name() }

// mentions reports whether t is one of the types names, or has one in a part, such as the elements of a slice or the results of a function.
func mentions(t types.Type, names []string) bool {
	text := types.TypeString(t, nil)
	return slices.ContainsFunc(names, func(name string) bool { return strings.Contains(text, name) })
}
