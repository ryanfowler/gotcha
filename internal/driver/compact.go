package driver

import (
	"bytes"
	"cmp"
	"fmt"
	"go/token"
	"go/types"
	"io"
	"slices"

	"golang.org/x/tools/go/gcexportdata"
)

// compactPackage returns a copy of pkg for the packages that import it. The copy has the
// exported declarations and all that they refer to. It does not refer to pkg, so the
// garbage collector can free the scopes and the bodies of the functions.
//
// The result is like that of a package that is written and read again with gcexportdata,
// but the copy shares the declarations of other packages, and it has the positions of
// pkg. Its imports are only the packages to which its declarations refer.
//
// pkg must be complete, and must have no type errors.
func compactPackage(pkg *types.Package) *types.Package {
	return newCompactor(pkg).run()
}

// encodeTypes writes the declarations of a result of compactPackage. It writes only the names of the types of other packages, because
// decodeTypes finds these types in the packages that it gets. Without that, each package would contain a copy of all types that it can reach.
func encodeTypes(w io.Writer, fset *token.FileSet, pkg *types.Package) error {
	c := newCompactor(pkg)
	c.stubs = make(map[*types.Package]*types.Package)
	stubbed := c.run()
	if c.unnamed != nil {
		return fmt.Errorf("the type %v has no name in its package", c.unnamed)
	}
	return gcexportdata.Write(w, fset, stubbed)
}

// decodeTypes reads what encodeTypes wrote. loaded must have all packages that the package imports, also indirectly: an importer, and not
// this package, has the types of another package. decodeTypes adds the package to loaded. It returns an error if a necessary package is not there, and then
// loaded can have incomplete packages: do not use it again.
func decodeTypes(data []byte, fset *token.FileSet, loaded map[string]*types.Package, path string) (*types.Package, error) {
	pkg, err := gcexportdata.Read(bytes.NewReader(data), fset, loaded, path)
	if err != nil {
		return nil, err
	}
	for _, imported := range pkg.Imports() {
		if !imported.Complete() {
			return nil, fmt.Errorf("the types of %s need the package %s", path, imported.Path())
		}
	}
	return pkg, nil
}

func newCompactor(pkg *types.Package) *compactor {
	return &compactor{
		from:    pkg,
		to:      types.NewPackage(pkg.Path(), pkg.Name()),
		types:   make(map[types.Type]types.Type),
		imports: make(map[*types.Package]bool),
	}
}

func (c *compactor) run() *types.Package {
	scope := c.from.Scope()
	for _, name := range scope.Names() {
		if token.IsExported(name) {
			c.declare(scope.Lookup(name))
		}
	}

	// Constraints can refer to the generic type being declared (or mutually recursive
	// generic types), so translate them after all declarations and their type parameters
	// are attached. Translating a constraint may discover additional unexported types,
	// appending to c.constraints, c.interfaces, and c.instances.
	for i := 0; i < len(c.constraints); i++ {
		c.constraints[i].constraint = c.typ(c.constraints[i].constraint)
	}
	for _, p := range c.constraints {
		p.copy.SetConstraint(p.constraint)
	}
	for _, t := range c.interfaces {
		t.Complete()
	}
	// See golang.org/issue/61561: the interface of an instance can be incomplete.
	for _, t := range c.instances {
		if t, ok := t.Underlying().(*types.Interface); ok {
			t.Complete()
		}
	}

	imports := make([]*types.Package, 0, len(c.imports))
	for p := range c.imports {
		imports = append(imports, p)
	}
	slices.SortFunc(imports, func(a, b *types.Package) int { return cmp.Compare(a.Path(), b.Path()) })
	c.to.SetImports(imports)
	c.to.MarkComplete()
	return c.to
}

// A compactor copies the declarations of the package from to the package to.
type compactor struct {
	from, to *types.Package
	types    map[types.Type]types.Type // the copy of each type
	imports  map[*types.Package]bool   // the other packages to which the copies refer

	constraints []copiedConstraint
	interfaces  []*types.Interface
	instances   []types.Type

	// stubs has the packages that replace the other packages, or it is nil. See encodeTypes.
	stubs   map[*types.Package]*types.Package
	unnamed types.Type // a type of another package that the scope of its package does not have
}

// A copiedConstraint is the constraint for the copy of a type parameter.
// Before resolution in compactPackage, constraint holds the original type.
type copiedConstraint struct {
	copy       *types.TypeParam
	constraint types.Type
}

// declare copies a declaration at the level of the package.
func (c *compactor) declare(obj types.Object) {
	switch obj := obj.(type) {
	case *types.TypeName:
		c.typ(obj.Type())
		// With GODEBUG=gotypesalias=0, an alias has no type of its own.
		if c.to.Scope().Lookup(obj.Name()) == nil {
			c.to.Scope().Insert(types.NewTypeName(obj.Pos(), c.to, obj.Name(), c.typ(obj.Type())))
		}
	case *types.Const:
		c.to.Scope().Insert(types.NewConst(obj.Pos(), c.to, obj.Name(), c.typ(obj.Type()), obj.Val()))
	case *types.Var:
		c.to.Scope().Insert(c.variable(obj))
	case *types.Func:
		c.to.Scope().Insert(types.NewFunc(obj.Pos(), c.to, obj.Name(), c.signature(obj.Signature(), nil)))
	}
}

// pkg returns the package of the copy of an object of p.
func (c *compactor) pkg(p *types.Package) *types.Package {
	if p == c.from {
		return c.to
	}
	if p == nil {
		return nil
	}
	if c.stubs != nil {
		stub := c.stubs[p]
		if stub == nil {
			stub = types.NewPackage(p.Path(), p.Name())
			c.stubs[p] = stub
		}
		p = stub
	}
	c.imports[p] = true
	return p
}

// stub returns a type that has only the name of t, a type of another package, and as much of t as its users need: the type parameters,
// the basic type for the value of a constant, and an interface for a constraint.
func (c *compactor) stub(t interface {
	types.Type
	Obj() *types.TypeName
	TypeParams() *types.TypeParamList
}) types.Type {
	obj := t.Obj()
	if c.stubs == nil || obj.Pkg() == nil {
		return t
	}
	if obj.Pkg().Scope().Lookup(obj.Name()) != obj {
		c.unnamed = t
	}
	params := make([]*types.TypeParam, t.TypeParams().Len())
	for i := range params {
		param := types.NewTypeName(token.NoPos, c.pkg(obj.Pkg()), t.TypeParams().At(i).Obj().Name(), nil)
		params[i] = types.NewTypeParam(param, types.Universe.Lookup("any").Type())
	}
	var underlying types.Type = types.NewStruct(nil, nil)
	switch u := t.Underlying().(type) {
	case *types.Basic:
		underlying = u
	case *types.Interface:
		underlying = types.NewInterfaceType(nil, nil)
	}
	name := types.NewTypeName(token.NoPos, c.pkg(obj.Pkg()), obj.Name(), nil)
	if _, ok := t.(*types.Alias); ok {
		alias := types.NewAlias(name, underlying)
		alias.SetTypeParams(params)
		return alias
	}
	named := types.NewNamed(name, underlying, nil)
	named.SetTypeParams(params)
	return named
}

// typ returns the copy of t, or t itself if it cannot refer to the package from.
func (c *compactor) typ(t types.Type) types.Type {
	if copied, ok := c.types[t]; ok {
		return copied
	}
	copied := c.copyType(t)
	c.types[t] = copied
	return copied
}

func (c *compactor) copyType(t types.Type) types.Type {
	switch t := t.(type) {
	case *types.Basic:
		return t
	case *types.Named:
		if t.TypeArgs().Len() > 0 {
			return c.instance(t.Origin(), t.TypeArgs())
		}
		return c.named(t)
	case *types.Alias:
		if t.TypeArgs().Len() > 0 {
			return c.instance(t.Origin(), t.TypeArgs())
		}
		return c.alias(t)
	case *types.TypeParam:
		return c.typeParam(t)
	case *types.Pointer:
		if elem := c.typ(t.Elem()); elem != t.Elem() {
			return types.NewPointer(elem)
		}
		return t
	case *types.Slice:
		if elem := c.typ(t.Elem()); elem != t.Elem() {
			return types.NewSlice(elem)
		}
		return t
	case *types.Array:
		if elem := c.typ(t.Elem()); elem != t.Elem() {
			return types.NewArray(elem, t.Len())
		}
		return t
	case *types.Chan:
		if elem := c.typ(t.Elem()); elem != t.Elem() {
			return types.NewChan(t.Dir(), elem)
		}
		return t
	case *types.Map:
		key, elem := c.typ(t.Key()), c.typ(t.Elem())
		if key != t.Key() || elem != t.Elem() {
			return types.NewMap(key, elem)
		}
		return t
	case *types.Signature:
		return c.signature(t, nil)
	case *types.Struct:
		fields := make([]*types.Var, t.NumFields())
		tags := make([]string, len(fields))
		for i := range fields {
			fields[i], tags[i] = c.variable(t.Field(i)), t.Tag(i)
		}
		return types.NewStruct(fields, tags)
	case *types.Interface:
		return c.interfaceOf(t, nil)
	case *types.Union:
		terms := make([]*types.Term, t.Len())
		for i := range terms {
			terms[i] = types.NewTerm(t.Term(i).Tilde(), c.typ(t.Term(i).Type()))
		}
		return types.NewUnion(terms)
	}
	panic("compactPackage: unexpected type " + t.String())
}

// instance makes a new instance of origin. An instance of the type checker can refer to
// all other instances in its package.
func (c *compactor) instance(origin types.Type, args *types.TypeList) types.Type {
	targs := make([]types.Type, args.Len())
	for i := range targs {
		targs[i] = c.typ(args.At(i))
	}
	t, err := types.Instantiate(nil, c.typ(origin), targs, false)
	if err != nil {
		panic(err) // not possible: the number of arguments is correct
	}
	c.instances = append(c.instances, t)
	return t
}

func (c *compactor) named(t *types.Named) types.Type {
	obj := t.Obj()
	pkg := c.pkg(obj.Pkg())
	if pkg != c.to {
		return c.stub(t)
	}
	name := types.NewTypeName(obj.Pos(), pkg, obj.Name(), nil)
	named := types.NewNamed(name, nil, nil)
	c.types[t] = named // before the parts of the type, which can refer to it
	if obj.Parent() == c.from.Scope() {
		pkg.Scope().Insert(name)
	}
	if params := c.typeParams(t.TypeParams()); len(params) > 0 {
		named.SetTypeParams(params)
	}

	if u, ok := t.Underlying().(*types.Interface); ok {
		named.SetUnderlying(c.interfaceOf(u, named))
		return named
	}
	named.SetUnderlying(c.typ(t.Underlying()))
	for m := range t.Methods() {
		sig := m.Signature()
		named.AddMethod(types.NewFunc(m.Pos(), pkg, m.Name(), c.signature(sig, c.variable(sig.Recv()))))
	}
	return named
}

func (c *compactor) alias(t *types.Alias) types.Type {
	obj := t.Obj()
	pkg := c.pkg(obj.Pkg())
	if pkg != c.to {
		return c.stub(t)
	}
	params := c.typeParams(t.TypeParams())
	rhs := c.typ(t.Rhs())
	// An alias needs its right side at the start, so c.types cannot have the copy before
	// that. If the right side refers to the alias, the call above already made the copy.
	if copied, ok := c.types[t]; ok {
		return copied
	}
	name := types.NewTypeName(obj.Pos(), pkg, obj.Name(), nil)
	alias := types.NewAlias(name, rhs)
	alias.SetTypeParams(params)
	if obj.Parent() == c.from.Scope() {
		pkg.Scope().Insert(name)
	}
	return alias
}

func (c *compactor) typeParams(list *types.TypeParamList) []*types.TypeParam {
	if list.Len() == 0 {
		return nil
	}
	params := make([]*types.TypeParam, list.Len())
	for i := range params {
		params[i] = c.typ(list.At(i)).(*types.TypeParam)
	}
	return params
}

func (c *compactor) typeParam(t *types.TypeParam) types.Type {
	obj := t.Obj()
	param := types.NewTypeParam(types.NewTypeName(obj.Pos(), c.pkg(obj.Pkg()), obj.Name(), nil), nil)
	c.types[t] = param // before the constraint, which can refer to it
	c.constraints = append(c.constraints, copiedConstraint{param, t.Constraint()})
	return param
}

// interfaceOf copies t. base is the copy of the declared type with the underlying type t,
// or nil. It is the type of the receiver of the methods.
func (c *compactor) interfaceOf(t *types.Interface, base *types.Named) *types.Interface {
	methods := make([]*types.Func, t.NumExplicitMethods())
	for i := range methods {
		m := t.ExplicitMethod(i)
		var recv *types.Var
		if base != nil {
			recv = types.NewVar(token.NoPos, c.pkg(m.Pkg()), "", base)
			recv.SetKind(types.RecvVar)
		}
		methods[i] = types.NewFunc(m.Pos(), c.pkg(m.Pkg()), m.Name(), c.signature(m.Signature(), recv))
	}
	embedded := make([]types.Type, t.NumEmbeddeds())
	for i := range embedded {
		embedded[i] = c.typ(t.EmbeddedType(i))
	}
	copied := types.NewInterfaceType(methods, embedded)
	if t.IsImplicit() {
		copied.MarkImplicit()
	}
	c.interfaces = append(c.interfaces, copied)
	return copied
}

// signature copies sig, with the receiver recv. A nil recv makes a function without a receiver.
func (c *compactor) signature(sig *types.Signature, recv *types.Var) *types.Signature {
	var recvParams []*types.TypeParam
	if recv != nil {
		recvParams = c.typeParams(sig.RecvTypeParams())
	}
	params := c.typeParams(sig.TypeParams())
	return types.NewSignatureType(recv, recvParams, params, c.tuple(sig.Params()), c.tuple(sig.Results()), sig.Variadic())
}

func (c *compactor) tuple(t *types.Tuple) *types.Tuple {
	if t.Len() == 0 {
		return nil
	}
	vars := make([]*types.Var, t.Len())
	for i := range vars {
		vars[i] = c.variable(t.At(i))
	}
	return types.NewTuple(vars...)
}

func (c *compactor) variable(v *types.Var) *types.Var {
	if v.IsField() {
		return types.NewField(v.Pos(), c.pkg(v.Pkg()), v.Name(), c.typ(v.Type()), v.Embedded())
	}
	copied := types.NewVar(v.Pos(), c.pkg(v.Pkg()), v.Name(), c.typ(v.Type()))
	copied.SetKind(v.Kind())
	return copied
}
