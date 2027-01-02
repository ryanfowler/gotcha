package reach

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// births tells which pointer fields have a value from the start: the code that makes an
// object of the type sets the field, and no code sets it to nil. A check for nil is then
// always false:
//
//	func newApp() *app { return &app{env: &overlay{}} }
//
//	if a.env == nil {
//		a.env = &overlay{} // does not run
//	}
type births struct {
	pkg *types.Package
	// made holds the types of which the package makes objects with a value in some fields.
	made map[string]bool
	// bare holds the types that can have a zero value in the package, and the fields that can
	// be nil.
	bare map[string]bool
}

func newBirths(pkg *ssa.Package) *births {
	b := &births{pkg: pkg.Pkg, made: make(map[string]bool), bare: make(map[string]bool)}
	for _, m := range pkg.Members {
		if g, ok := m.(*ssa.Global); ok {
			b.zero(engine.Deref(g.Type()))
		}
	}
	return b
}

// canFill reports whether the package makes no object without a value in the field. The name is
// that of variableName.
func (b *births) canFill(field string) bool { return !b.bare[ownerOf(field)] && !b.bare[field] }

// foreign returns the names that are not from this package.
func (b *births) foreign(names map[string]bool) []string {
	own := b.pkg.Path() + "."
	return slices.DeleteFunc(sorted(names), func(name string) bool { return strings.HasPrefix(name, own) })
}

// function adds the objects that fn makes, and the fields that it sets.
func (b *births) function(fn *ssa.Function) {
	if fn == nil {
		return
	}
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			switch x := instr.(type) {
			case *ssa.Alloc:
				b.object(x)
			case *ssa.MakeSlice:
				if slice, ok := x.Type().Underlying().(*types.Slice); ok {
					b.zero(slice.Elem())
				}
			case *ssa.MakeMap: // a lookup can find no element
				if m, ok := x.Type().Underlying().(*types.Map); ok {
					b.zero(m.Elem())
				}
			case *ssa.Store:
				if _, ok := x.Val.(*ssa.Const); ok {
					b.zero(x.Val.Type())
				}
			case *ssa.FieldAddr:
				b.field(x)
			}
		}
	}
}

// object adds an object that the package makes.
func (b *births) object(object *ssa.Alloc) {
	t := engine.Deref(object.Type())
	st, ok := t.Underlying().(*types.Struct)
	named, isNamed := types.Unalias(t).(*types.Named)
	if !ok || !isNamed || named.Obj().Pkg() == nil {
		b.zero(t)
		return
	}
	stores := make([][]*ssa.BasicBlock, st.NumFields()) // the blocks that set each field
	for _, ref := range *object.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr == object && x.Block() == object.Block() {
				return // a copy of another object
			}
		case *ssa.FieldAddr:
			for _, use := range *x.Referrers() {
				if store, ok := use.(*ssa.Store); ok && store.Addr == x {
					stores[x.Field] = append(stores[x.Field], store.Block())
				}
			}
		}
	}
	set := make([]bool, st.NumFields())
	for i := range set {
		set[i] = beforeUse(object, stores[i])
	}
	if named.Obj().Pkg() != b.pkg && !slices.Contains(set, true) {
		b.zero(t)
		return
	}
	name := types.TypeString(t, nil)
	b.made[name] = true
	for i := range set {
		if !set[i] {
			b.bare[name+"."+st.Field(i).Name()] = true
		}
		b.zero(st.Field(i).Type())
	}
}

// beforeUse reports whether one of the blocks stores runs before other code can keep the object or get it from the function. A call during
// the construction, such as one of a method that reads a file, does not count. The construction ends when no store can follow:
//
//	s := &server{}
//	if preload {
//		s.cache = load()
//	}
//	s.start() // possibly without a cache
//
// A call on a way that never has a store does not count either, because it is often s.Close() after an error.
func beforeUse(object *ssa.Alloc, stores []*ssa.BasicBlock) bool {
	made := object.Block()
	if len(stores) == 0 || slices.Contains(stores, made) {
		return len(stores) > 0
	}
	var without, after map[*ssa.BasicBlock]bool // the blocks that can run without a store, and after one
	return !slices.ContainsFunc(*object.Referrers(), func(ref ssa.Instruction) bool {
		_, isCall := ref.(*ssa.Call)
		switch ref.(type) {
		case *ssa.FieldAddr, *ssa.DebugRef:
			return false
		}
		if without == nil {
			without = walk([]*ssa.BasicBlock{made}, nil, func(b *ssa.BasicBlock) []*ssa.BasicBlock {
				return slices.DeleteFunc(slices.Clone(b.Succs), func(next *ssa.BasicBlock) bool { return slices.Contains(stores, next) })
			})
			after = reachable(stores, made)
		}
		if !isCall || !without[ref.Block()] {
			return without[ref.Block()]
		}
		next := reachable(ref.Block().Succs, made)
		return after[ref.Block()] && !slices.ContainsFunc(stores, func(store *ssa.BasicBlock) bool { return next[store] })
	})
}

// field adds the values that the code gives to a field.
func (b *births) field(addr *ssa.FieldAddr) {
	for _, ref := range *addr.Referrers() {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
			continue
		case *ssa.Store:
			if x.Addr == addr && (hasValue(x.Val, x) || onlyIfUnset(x)) {
				continue
			}
		}
		if name := variableName(addr); name != "" {
			b.bare[name] = true
		}
		return
	}
}

// hasValue reports whether v is not nil when at runs. A result without an error, from a function
// whose code is not known here, is normally not nil.
func hasValue(v ssa.Value, at ssa.Instruction) bool {
	if phi, ok := v.(*ssa.Phi); ok {
		for i, edge := range phi.Edges {
			if !engine.NeverNilOnEdge(phi, i) && !fromUnknown(edge) {
				return false
			}
		}
		return true
	}
	return fromUnknown(v) || engine.NeverNil(v, at)
}

// fromUnknown reports whether v is the only result of a function whose code is not known here.
func fromUnknown(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	callee := call.Call.StaticCallee()
	return callee == nil || len(callee.Blocks) == 0
}

// onlyIfUnset reports whether the store runs only if its field has no value. Such a store does
// not remove a value.
func onlyIfUnset(store *ssa.Store) bool {
	name := variableName(store.Addr)
	return slices.ContainsFunc(unsetVariables(store), func(v ssa.Value) bool { return variableName(v) == name })
}

// zero adds the struct types that are a part of a zero value of type t.
func (b *births) zero(t types.Type) {
	if named, ok := types.Unalias(t).(*types.Named); ok {
		if _, isStruct := t.Underlying().(*types.Struct); isStruct {
			name := types.TypeString(t, nil)
			if b.bare[name] {
				return
			}
			b.bare[name] = named.Obj().Pkg() != nil
		}
	}
	switch x := t.Underlying().(type) {
	case *types.Struct:
		for field := range x.Fields() {
			b.zero(field.Type())
		}
	case *types.Array:
		b.zero(x.Elem())
	}
}
