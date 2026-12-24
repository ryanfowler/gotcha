package engine

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

// createImports creates the SSA packages of the direct imports of a package, with only the
// members that the code of the package can reach. An import often has thousands of other
// members.
//
// The members are the functions and variables that the code names, and all methods of the
// types of its expressions. For a constant, SSA uses the value from the type checker.
func createImports(prog *ssa.Program, pass *analysis.Pass) {
	r := reached{members: make(map[*types.Package][]types.Object), seen: make(map[types.Type]bool)}
	for _, p := range pass.Pkg.Imports() {
		r.members[p] = nil
	}
	named := make(map[types.Object]bool)
	for _, obj := range pass.TypesInfo.Uses {
		if obj.Pkg() != pass.Pkg && isPackageLevel(obj) && !named[obj] {
			named[obj] = true
			r.add(obj)
		}
	}
	for _, tv := range pass.TypesInfo.Types {
		r.visit(tv.Type)
	}
	for p, members := range r.members {
		createPackage(prog, p, members)
	}
}

// isPackageLevel reports whether obj is a function or a variable of a package.
func isPackageLevel(obj types.Object) bool {
	switch obj.(type) {
	case *types.Func, *types.Var:
		return obj.Pkg() != nil && obj.Parent() == obj.Pkg().Scope()
	}
	return false
}

// createPackage creates the SSA package of the import p with the given members.
//
// CreatePackage makes a member for each object of p, but if it gets files, it makes the members
// that their declarations define. It does not examine the syntax of a constant declaration.
// Thus such a declaration can define the members, although they are functions and variables.
func createPackage(prog *ssa.Program, p *types.Package, members []types.Object) {
	names := make([]*ast.Ident, len(members))
	defs := make(map[*ast.Ident]types.Object, len(members))
	for i, obj := range members {
		names[i] = ast.NewIdent(obj.Name())
		defs[names[i]] = obj
	}
	file := &ast.File{Decls: []ast.Decl{&ast.GenDecl{Tok: token.CONST, Specs: []ast.Spec{&ast.ValueSpec{Names: names}}}}}
	prog.CreatePackage(p, []*ast.File{file}, &types.Info{Defs: defs}, true)
}

// reached collects the members of some packages that code can reach.
type reached struct {
	members map[*types.Package][]types.Object
	seen    map[types.Type]bool
}

// add records a member, unless its package is not one of the packages.
func (r *reached) add(obj types.Object) {
	if members, ok := r.members[obj.Pkg()]; ok {
		r.members[obj.Pkg()] = append(members, obj)
	}
}

// visit records the methods of t, and of the types that are a part of t. A field that is not
// embedded gives no methods to its struct. An expression that selects it has its own type.
func (r *reached) visit(t types.Type) {
	if _, ok := t.(*types.Basic); ok || t == nil || r.seen[t] {
		return
	}
	r.seen[t] = true
	switch t := t.(type) {
	case *types.Alias:
		r.visit(types.Unalias(t))
	case *types.Named:
		for arg := range t.TypeArgs().Types() {
			r.visit(arg)
		}
		if t != t.Origin() {
			r.visit(t.Origin())
			return
		}
		for m := range t.Methods() {
			r.add(m)
		}
		r.visit(t.Underlying())
	case *types.Struct:
		for field := range t.Fields() {
			if field.Embedded() {
				r.visit(field.Type())
			}
		}
	case *types.Tuple:
		for v := range t.Variables() {
			r.visit(v.Type())
		}
	case *types.Map:
		r.visit(t.Key())
		r.visit(t.Elem())
	case interface{ Elem() types.Type }: // a pointer, slice, array, or channel
		r.visit(t.Elem())
	}
}
