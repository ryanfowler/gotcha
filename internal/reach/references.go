package reach

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file records which functions the code of a function names. A run can execute only the functions that its code names, and the
// methods of the types that its code converts to an interface. It is not important who calls such a function: a go statement, a
// library, or reflection. Thus the search has more functions than a run executes, but it does not miss one.

// ofType comes before the name of a type in Summary.Refs.
const ofType = "type "

// references collects the content of Summary.Refs.
type references struct {
	refs map[string][]string
	name func(*types.Func) string // the name of a method; see summarizer.methodID
}

// add records that from names to.
func (r *references) add(from, to string) {
	if !slices.Contains(r.refs[from], to) {
		r.refs[from] = append(r.refs[from], to)
	}
}

// function records the functions and the types that fn names.
func (r *references) function(fn *ssa.Function) {
	id := claim.FuncID(fn)
	var ops []*ssa.Value
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if box, ok := instr.(*ssa.MakeInterface); ok {
				r.typeOf(id, box.X.Type())
			}
			ops = instr.Operands(ops[:0])
			for _, op := range ops {
				if used, ok := (*op).(*ssa.Function); ok {
					r.use(id, used)
				}
			}
		}
	}
}

func (r *references) use(from string, fn *ssa.Function) {
	for _, t := range fn.TypeArgs() {
		r.typeOf(from, t)
	}
	if method, ok := fn.Object().(*types.Func); ok && isWrapper(fn) {
		if recv := method.Signature().Recv(); recv != nil && types.IsInterface(recv.Type()) {
			return // the code that makes the value of the interface names its type
		}
		r.add(from, r.name(method))
		return
	}
	if !engine.IsStdlibPkg(packagePath(fn)) {
		r.add(from, claim.FuncID(fn))
	}
}

// typeOf records that from names the type t, with its methods and its parts. Code can find the methods of the parts with
// reflection, as package fmt does. Reflection cannot call the methods of a field that is not exported.
func (r *references) typeOf(from string, t types.Type) {
	switch x := types.Unalias(t).(type) {
	case *types.Pointer:
		r.typeOf(from, x.Elem())
	case *types.Slice:
		r.typeOf(from, x.Elem())
	case *types.Array:
		r.typeOf(from, x.Elem())
	case *types.Chan:
		r.typeOf(from, x.Elem())
	case *types.Map:
		r.typeOf(from, x.Key())
		r.typeOf(from, x.Elem())
	case *types.Struct:
		for field := range x.Fields() {
			if field.Exported() || field.Embedded() {
				r.typeOf(from, field.Type())
			}
		}
	case *types.Named:
		for arg := range x.TypeArgs().Types() {
			r.typeOf(from, arg) // the type of a library can have a part of this type
		}
		if types.IsInterface(x) || x.Obj().Pkg() == nil || engine.IsStdlibPkg(x.Obj().Pkg().Path()) {
			return
		}
		name := ofType + types.TypeString(x, nil)
		r.add(from, name)
		if _, known := r.refs[name]; known {
			return
		}
		r.refs[name] = nil
		methods := types.NewMethodSet(types.NewPointer(x))
		for method := range methods.Methods() {
			r.add(name, r.name(method.Obj().(*types.Func)))
		}
		r.typeOf(name, x.Underlying())
	}
}

// named returns the functions that the functions in roots name, also through other functions, and the roots.
func (p *Program) named(roots []string) map[string]bool {
	seen := make(map[string]bool)
	work := slices.Clone(roots)
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		if !seen[fn] {
			seen[fn] = true
			work = append(work, p.refs[fn]...)
		}
	}
	return seen
}
