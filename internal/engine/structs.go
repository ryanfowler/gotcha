package engine

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"
)

// This file finds the struct types of the package whose fields can get values that indexOrigins does not see. A type is closed if the
// package makes each of its values with a composite literal or as a zero value, and uses each pointer to it only in a known way: to access
// a field, to call a method, or as an argument of a function of the package. Each different use opens the type:
//
//	*c = src                  // src can have a value from other code
//	reflect.ValueOf(c)
//	mutate((*otherConfig)(c))

// isOpen reports whether the struct type with the name is open, or has no name.
func (p *Program) isOpen(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || p.SSA == nil || p.SSA.Pkg == nil {
		return true
	}
	return p.openStructs().open[named.Origin().Obj()]
}

// IsCopied reports whether code of the package possibly gives a struct of the type t all its fields at once, with values that other code
// made or that had a different type. No store of a field then shows a value.
func (p *Program) IsCopied(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return !ok || p.openStructs().copied[named.Origin().Obj()]
}

func (p *Program) openStructs() *openStructs {
	p.openOnce.Do(func() {
		o := &openStructs{pkg: p.SSA.Pkg, open: make(map[*types.TypeName]bool), copied: make(map[*types.TypeName]bool), held: make(map[heldKey][]*types.TypeName)}
		for _, fn := range p.withInit() {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					o.examine(instr)
				}
			}
		}
		p.structs = o
	})
	return p.structs
}

type openStructs struct {
	pkg  *ssa.Package
	open map[*types.TypeName]bool
	// copied has the open types that got a complete value; see IsCopied.
	copied map[*types.TypeName]bool
	held   map[heldKey][]*types.TypeName
}

type heldKey struct {
	t       types.Type
	pointed bool
}

// examine opens the types of the values that instr uses in a way that is not known.
func (o *openStructs) examine(instr ssa.Instruction) {
	switch x := instr.(type) {
	case *ssa.FieldAddr, *ssa.Field, *ssa.IndexAddr, *ssa.Index, *ssa.Lookup, *ssa.Range, *ssa.Next, *ssa.Extract, *ssa.DebugRef, *ssa.If,
		*ssa.Return, *ssa.Phi, *ssa.Alloc, *ssa.MakeSlice, *ssa.MakeMap, *ssa.MakeChan, *ssa.MakeClosure, *ssa.UnOp, *ssa.BinOp, *ssa.Slice,
		*ssa.TypeAssert, *ssa.ChangeInterface:
	case *ssa.Store:
		o.copies(x.Val)
	case *ssa.MapUpdate:
		o.copies(x.Value)
	case *ssa.Send:
		o.copies(x.X)
	case *ssa.Select:
		for _, state := range x.States {
			if state.Send != nil {
				o.copies(state.Send)
			}
		}
	case *ssa.MakeInterface:
		// Code that knows only the methods of a value calls them. Code that gets an empty interface can use package reflect.
		if iface, ok := x.Type().Underlying().(*types.Interface); !ok || iface.NumMethods() == 0 {
			o.expose(x.X.Type())
		} else {
			o.copies(x.X)
		}
	case ssa.CallInstruction:
		o.call(x.Common())
	default: // such as a conversion to a different type
		if v, ok := instr.(ssa.Value); ok {
			o.expose(v.Type())
			for _, name := range o.structsIn(v.Type(), false) {
				o.copied[name] = true
			}
		}
		var buf [4]*ssa.Value
		for _, op := range instr.Operands(buf[:0]) {
			if *op != nil {
				o.expose((*op).Type())
			}
		}
	}
}

func (o *openStructs) call(call *ssa.CallCommon) {
	if builtin, ok := call.Value.(*ssa.Builtin); ok {
		switch builtin.Name() {
		case "len", "cap", "delete", "clear", "close", "min", "max", "print", "println", "panic", "recover", "ssa:wrapnilchk", "ssa:deferstack":
		case "append", "copy": // the code stores the new elements before that
		default:
			for _, arg := range call.Args {
				o.expose(arg.Type())
			}
		}
		return
	}
	callee := call.StaticCallee()
	if callee != nil && len(callee.Blocks) > 0 && callee.Package() == o.pkg {
		return
	}
	if callee == nil && !call.IsInvoke() {
		// Other code can supply the function value. But most of them are of this package, and get their arguments in the same way.
		for _, arg := range call.Args {
			o.copies(arg)
		}
		return
	}
	for _, arg := range call.Args {
		o.expose(arg.Type())
	}
}

// expose opens each struct type of which code with a value of the type t can change a value.
func (o *openStructs) expose(t types.Type) {
	for _, name := range o.structsIn(t, true) {
		o.open[name] = true
	}
}

// copies opens the struct types that v contains, if v is not a composite literal or a zero value.
func (o *openStructs) copies(v ssa.Value) {
	if in := o.structsIn(v.Type(), false); len(in) > 0 && !isLiteral(v, make(map[ssa.Value]bool)) {
		for _, name := range in {
			o.open[name], o.copied[name] = true, true
		}
	}
}

// isLiteral reports whether the function makes the struct v with its fields, or without a value. seen has the values that the caller
// already examines.
func isLiteral(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Const:
		return true
	case *ssa.UnOp:
		variable, ok := x.X.(*ssa.Alloc)
		if !ok || x.Op != token.MUL {
			return false
		}
		for _, ref := range *variable.Referrers() {
			switch ref := ref.(type) {
			case *ssa.FieldAddr, *ssa.IndexAddr, *ssa.UnOp, *ssa.DebugRef:
			case *ssa.Store:
				if ref.Addr != variable || !isLiteral(ref.Val, seen) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return false
}

// structsIn returns the names of the struct types of the package that a value of the type t contains. If pointed is true, it also
// returns those to which the value leads.
func (o *openStructs) structsIn(t types.Type, pointed bool) []*types.TypeName {
	key := heldKey{t, pointed}
	if known, ok := o.held[key]; ok {
		return known
	}
	var names []*types.TypeName
	seen := make(map[types.Type]bool)
	var visit func(t types.Type)
	visit = func(t types.Type) {
		if t = types.Unalias(t); seen[t] {
			return
		}
		seen[t] = true
		switch x := t.(type) {
		case *types.Named:
			if _, ok := x.Underlying().(*types.Struct); ok && x.Obj().Pkg() == o.pkg.Pkg {
				names = append(names, x.Origin().Obj())
			}
			for arg := range x.TypeArgs().Types() {
				visit(arg)
			}
			visit(x.Underlying())
		case *types.Struct:
			for field := range x.Fields() {
				visit(field.Type())
			}
		case *types.Array:
			visit(x.Elem())
		case *types.Tuple:
			for v := range x.Variables() {
				visit(v.Type())
			}
		}
		if !pointed {
			return
		}
		switch x := t.(type) {
		case *types.Pointer:
			visit(x.Elem())
		case *types.Slice:
			visit(x.Elem())
		case *types.Chan:
			visit(x.Elem())
		case *types.Map:
			visit(x.Key())
			visit(x.Elem())
		}
	}
	visit(t)
	o.held[key] = names
	return names
}
