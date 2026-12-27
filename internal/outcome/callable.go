package outcome

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells which functions code of other modules can call, with each value as an argument. An exported name is not sufficient:
//
//	type client struct{}
//
//	func (c *client) Read(n int) error // other code has no client
//
//	func Load(name string) error { c := &client{}; return c.Read(1) }

// isCallable reports whether code of other modules can call the exported function fn.
func (r *Results) isCallable(fn *ssa.Function) bool {
	pkg := r.pass.Pkg
	if !isExported(fn) || pkg.Name() == "main" || slices.Contains(strings.Split(pkg.Path(), "/"), "internal") {
		return false
	}
	recv := fn.Signature.Recv()
	if recv == nil {
		return true
	}
	named, ok := types.Unalias(engine.Deref(recv.Type())).(*types.Named)
	return !ok || named.Obj().Exported() || r.uses().isGiven(named)
}

// isGiven reports whether other packages can get an object of the type: with an exported name of the package, or as an interface.
func (u *packageUses) isGiven(named *types.Named) bool {
	u.givenOnce.Do(func() {
		u.givenTypes = make(map[types.Type]bool)
		scope := u.pkg.Pkg.Scope()
		for _, name := range scope.Names() {
			if obj := scope.Lookup(name); obj.Exported() {
				u.give(obj.Type())
			}
		}
		for _, t := range u.boxed {
			u.give(t)
		}
	})
	return u.givenTypes[named.Origin()]
}

// give notes t, and the types that code with an object of the type t can get from it.
func (u *packageUses) give(t types.Type) {
	if t = types.Unalias(t); u.givenTypes[t] {
		return
	}
	u.givenTypes[t] = true
	switch t := t.(type) {
	case *types.Named:
		u.give(t.Origin())
		for arg := range t.TypeArgs().Types() {
			u.give(arg)
		}
		if t.Obj().Pkg() != u.pkg.Pkg {
			return
		}
		u.give(t.Underlying())
		for method := range t.Methods() {
			if method.Exported() {
				u.give(method.Type())
			}
		}
	case *types.Struct:
		for field := range t.Fields() {
			if field.Exported() || field.Embedded() {
				u.give(field.Type())
			}
		}
	case *types.Interface:
		for method := range t.Methods() {
			u.give(method.Type())
		}
	case *types.Signature:
		u.give(t.Params())
		u.give(t.Results())
	case *types.Tuple:
		for v := range t.Variables() {
			u.give(v.Type())
		}
	case *types.Map:
		u.give(t.Key())
		u.give(t.Elem())
	case interface{ Elem() types.Type }: // a pointer, a list, or a channel
		u.give(t.Elem())
	}
}
