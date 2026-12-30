package reach

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file records which functions the code of a function names, and finds the functions that no code calls. A run can execute only the
// functions that its code names, and the methods of the types that its code converts to an interface. It is not important who calls such
// a function: a go statement, a library, or reflection. Thus the search has more functions than a run executes, but it does not miss one.

// ofType comes before the name of a type in Summary.Refs. outside comes before the name of a function that code calls which the summaries do
// not show: this code also gets the results, and can call their methods. Before the name of a package, it stands for all that other modules
// can use of the package.
const ofType, outside = "type ", "outside "

// needsObject is in the references of a method whose first work is to use its receiver, so that a run with a nil pointer stops there.
const needsObject = "object"

// references collects the content of Summary.Refs.
type references struct {
	refs map[string][]string
	name func(*types.Func) string // the name of a method; see summarizer.methodID
	prog *engine.Program
}

// add records that from names to. It does nothing if from is "".
func (r *references) add(from, to string) {
	if from != "" && !slices.Contains(r.refs[from], to) {
		r.refs[from] = append(r.refs[from], to)
	}
}

// function records the functions and the types that fn names.
func (r *references) function(fn *ssa.Function) {
	id := claim.FuncID(fn)
	if fn.Parent() == nil {
		r.add(outside+id, id)
		r.typeOf(outside+id, fn.Signature)
	}
	if startsWithReceiver(fn) {
		r.add(id, needsObject)
	}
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

// startsWithReceiver reports whether fn is a method for a pointer that uses the object behind the pointer before it does something else.
func startsWithReceiver(fn *ssa.Function) bool {
	if fn.Signature.Recv() == nil || len(fn.Blocks) == 0 {
		return false
	}
	for _, instr := range fn.Blocks[0].Instrs {
		switch x := instr.(type) {
		case *ssa.Alloc, *ssa.DebugRef:
		case *ssa.FieldAddr:
			return x.X == fn.Params[0]
		case *ssa.UnOp:
			return x.Op == token.MUL && x.X == fn.Params[0]
		default:
			return false
		}
	}
	return false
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

// exports records what other modules can use of the package. It also records all types of the package, because only this package knows
// which of their methods that are not exported an interface can call.
func (r *references) exports(pkg *types.Package) {
	for _, name := range pkg.Scope().Names() {
		obj, from := pkg.Scope().Lookup(name), ""
		if obj.Exported() {
			from = outside + pkg.Path()
		}
		if fn, ok := obj.(*types.Func); ok {
			r.add(from, outside+r.name(fn))
		} else {
			r.typeOf(from, obj.Type())
		}
	}
}

// typeOf records that from names the type t, with its methods and its parts. Code can find the methods of the parts and of the results with
// reflection, as package text/template does. Reflection cannot call a method, or the methods of a field, that is not exported.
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
	case *types.Signature:
		r.typeOf(from, x.Params())
		r.typeOf(from, x.Results())
	case *types.Tuple:
		for v := range x.Variables() {
			r.typeOf(from, v.Type())
		}
	case *types.Named:
		for arg := range x.TypeArgs().Types() {
			r.typeOf(from, arg) // the type of a library can have a part of this type
		}
		if types.IsInterface(x) || x.Obj().Pkg() == nil || engine.IsStdlibPkg(x.Obj().Pkg().Path()) {
			return
		}
		x = x.Origin()
		name := ofType + types.TypeString(x, nil)
		r.add(from, name)
		if _, known := r.refs[name]; known || x.Obj().Pkg() != r.prog.SSA.Pkg.Pkg {
			return // the package of the type records its methods and its parts; see exports
		}
		r.refs[name] = nil
		methods := types.NewMethodSet(types.NewPointer(x))
		for method := range methods.Methods() {
			if fn := method.Obj().(*types.Func); fn.Exported() {
				r.add(name, outside+r.name(fn))
			} else if r.prog.CalledByInterface(fn.Name()) {
				r.add(name, r.name(fn))
			}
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

// uncalled reports whether no code can call the function fn: neither a command, nor an init function, nor code that the summaries do not show.
func (p *Program) uncalled(fn string) bool {
	if !p.complete || p.refs[outside+declared(fn)] == nil || isInit(fn) || p.commands[fn] {
		return false
	}
	if p.called == nil {
		p.called = p.named(slices.DeleteFunc(sorted(p.refs), func(name string) bool {
			if name, ok := strings.CutPrefix(name, ofType); ok {
				return !p.Unread.names(name)
			}
			if name, ok := strings.CutPrefix(name, outside); ok {
				// If gotcha examines the standard library, the code does not show who names its functions; see use.
				return !p.Unread.names(name) && !p.importable(name) && !engine.IsStdlibPkg(packageOfFunc(name))
			}
			return !isInit(name) && !p.commands[name]
		}))
	}
	return !p.called[fn] || p.withoutObject(fn)
}

// withoutObject reports whether fn is a method that needs an object of a type of which no called code makes one: neither the program nor
// other modules. A method that can start with a nil pointer needs none. Package reflect can make objects of each type that the program converts to an interface.
func (p *Program) withoutObject(fn string) bool {
	receiver, _ := strings.CutPrefix(fn, "(*")
	typ, _, _ := strings.Cut(receiver, ")")
	pkg := packageOf(typ)
	if !slices.Contains(p.refs[declared(fn)], needsObject) || strings.Contains(typ, "[") || !p.whole || !p.pkgs[pkg] || p.importable(pkg) || p.Unread.names(typ) || len(p.exposed[typ]) > 0 {
		return false
	}
	return !slices.ContainsFunc(p.makes[typ], func(m making) bool { return m.Func == "" || isInit(m.Func) || p.commands[m.Func] || p.called[m.Func] })
}

// importable reports whether other modules can import the package pkg, or a program can load it as a plugin: a package main without the
// function main.
func (p *Program) importable(pkg string) bool {
	if main := pkg + ".main"; p.commands[main] {
		return p.refs[outside+main] == nil
	}
	inModule := strings.TrimPrefix(pkg, p.Modules[pkg]) // other modules can import from a module whose own path has the element "internal"
	return p.pkgs[pkg] && !slices.Contains(strings.Split(inModule, "/"), "internal")
}
