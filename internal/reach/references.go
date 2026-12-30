package reach

import (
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
			if name, ok := strings.CutPrefix(name, outside); ok {
				// If gotcha examines the standard library, the code does not show who names its functions; see use.
				return !p.importable(name) && !engine.IsStdlibPkg(packageOfFunc(name))
			}
			return !isInit(name) && !p.commands[name]
		}))
	}
	if p.called[fn] {
		return false
	}
	if p.Unread == nil {
		return true
	}
	return !p.Unread.hasAny(p.unreadTargets(fn))
}

// unreadTargets returns the function and type names from which p.refs leads to fn.
func (p *Program) unreadTargets(fn string) []unreadTarget {
	if p.refBy == nil {
		p.refBy = make(map[string][]string, len(p.refs))
		for from, tos := range p.refs {
			for _, to := range tos {
				p.refBy[to] = append(p.refBy[to], from)
			}
		}
	}
	var targets []unreadTarget
	seenTarget := make(map[unreadTarget]bool)
	seen := map[string]bool{fn: true}
	work := []string{fn}
	for len(work) > 0 {
		cur := work[len(work)-1]
		work = work[:len(work)-1]
		var id string
		if rest, ok := strings.CutPrefix(cur, ofType); ok {
			id = rest
		} else if rest, ok := strings.CutPrefix(cur, outside); ok && !p.pkgs[rest] {
			id = rest
		}
		if id != "" {
			if t := makeUnreadTarget(id); t.name != "" && !seenTarget[t] {
				seenTarget[t] = true
				targets = append(targets, t)
			}
		}
		for _, prev := range p.refBy[cur] {
			if !seen[prev] {
				seen[prev] = true
				work = append(work, prev)
			}
		}
	}
	return targets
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
