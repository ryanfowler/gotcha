package reach

import (
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/types/typeutil"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file records which functions the code of a function names, and finds the functions that no code calls. A run can execute only the
// functions that its code names, and the methods of the types that its code converts to an interface. It is not important who calls such
// a function: a go statement, a library, or reflection. Thus the search has more functions than a run executes, but it does not miss one.

// ofType comes before the name of a type in Summary.Refs. outside comes before the name of a function that code calls which the summaries do
// not show: this code also gets the results, and can call their methods. Before the name of a package, it stands for all that other modules
// can use of the package. anyMethod comes before the name of a method, without its type, that code uses.
const ofType, outside, anyMethod = "type ", "outside ", "method "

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
			} else if call, ok := instr.(ssa.CallInstruction); ok && call.Common().IsInvoke() {
				r.add(id, anyMethod+call.Common().Method.Name())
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
	method, ok := fn.Object().(*types.Func)
	if ok && method.Signature().Recv() != nil {
		r.add(from, anyMethod+method.Name())
	}
	if ok && isWrapper(fn) {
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
		name := ofType + engine.TypeText(x)
		if x.TypeParams().Len() > 0 {
			name += "[]" // see reflectionFinds
		}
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

// naming returns the names in refs for which keep is true, in no fixed order: to sort all names of a large program is expensive, and a search
// that only collects a set does not need an order.
func (p *Program) naming(keep func(name string) bool) []string {
	var out []string
	for name := range p.refs {
		if keep(name) {
			out = append(out, name)
		}
	}
	return out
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
	if p.unused[declared(fn)] {
		return true
	}
	if !p.complete && p.Unread == nil || p.refs[outside+declared(fn)] == nil || isInit(fn) || p.commands[fn] {
		return false
	}
	if p.public == nil {
		p.public = p.findPublic()
	}
	return !p.public[fn] && !p.executes(fn)
}

func (p *Program) findPublic() map[string]bool {
	// If gotcha examines the standard library, the code does not show who names its functions; see use.
	return p.named(p.naming(func(name string) bool {
		name, ok := strings.CutPrefix(name, outside)
		pkg := name // the name of a package, or of a function
		if !p.pkgs[name] {
			pkg = packageOfFunc(name)
		}
		return ok && (p.importable(name) || engine.IsStdlibPkg(pkg))
	}))
}

func (p *Program) findCalledUnread() map[string]bool {
	// The code that converts a value to an interface names the methods of its type. Thus the calls through an interface need no root here.
	return p.named(p.naming(func(name string) bool {
		id := strings.TrimPrefix(strings.TrimPrefix(name, ofType), outside)
		return id != name && p.Unread.uses(p, id)
	}))
}

// executes reports whether a command, an init function, or code that the summaries do not show leads to the function fn.
func (p *Program) executes(fn string) bool {
	if p.runsHere(fn) {
		return true
	}
	if p.calledUnread == nil {
		p.calledUnread = p.findCalledUnread()
	}
	return p.calledUnread[fn]
}

// WithoutTests returns the findings that are not in code for tests. A file for tests can also have a function that a command uses, or the
// initial value of a variable, which has no function. Without a command, nothing shows that only tests use a function.
func (p *Program) WithoutTests(findings []claim.Finding) []claim.Finding {
	if len(p.commands) == 0 {
		return findings
	}
	return slices.DeleteFunc(slices.Clone(findings), func(f claim.Finding) bool {
		return f.Func != "" && slices.Contains(p.tests, f.File) && !p.executes(f.Func)
	})
}

// exposedUnread reports whether a file that has no summary names the type, or the function with outside before it, and reflection can get a value
// from the file.
func (p *Program) exposedUnread(name string) bool {
	id := strings.TrimPrefix(strings.TrimPrefix(name, ofType), outside)
	return id != name && p.Unread.exposes(id)
}

// needsUnread reports whether a file that has no summary is in the package pkg, or imports it, also through other packages.
func (p *Program) needsUnread(pkg string) bool {
	if p.unreadNeeds == nil {
		p.unreadNeeds = make(map[string]bool)
		work := sorted(p.Unread.imports)
		if first := sorted(p.pkgs)[0]; slices.ContainsFunc(sorted(p.pkgs), func(other string) bool { return p.Modules[other] != p.Modules[first] }) {
			work = sorted(p.pkgs) // Summary.Needs does not have the imports from other modules
		}
		for len(work) > 0 {
			next := work[len(work)-1]
			work = work[:len(work)-1]
			if !p.unreadNeeds[next] {
				p.unreadNeeds[next] = true
				work = append(work, p.needs[next]...)
			}
		}
	}
	return p.unreadNeeds[pkg]
}

// methodsWithoutCall returns the declared functions of the findings that count as called only because their type becomes an interface value:
// the function is a method, no code uses a method with its name, and no library declares an interface for it. A call then needs reflection.
// A large program has very many names in refs, so one pass over them answers the question for all findings.
func (p *Program) methodsWithoutCall(findings []claim.Finding) map[string]bool {
	methods := make(map[string]bool)
	used := make(map[string]bool) // for each method, and for its name without the type: whether code names it
	method := func(fn string) string { return anyMethod + fn[strings.LastIndex(fn, ".")+1:] }
	for _, f := range findings {
		fn := declared(f.Func) // the code of a function literal needs a call of the method
		if f.OwnMethod && (p.complete || p.Unread != nil) && p.refs[outside+fn] != nil && !p.uncalled(fn) && !p.public[fn] {
			methods[fn], used[fn], used[method(fn)] = true, false, false
		}
	}
	if len(methods) == 0 {
		return nil
	}
	for from, refs := range p.refs {
		for _, name := range refs {
			if known, ok := used[name]; ok && !known && from != outside+name {
				used[name] = true
			}
		}
	}
	maps.DeleteFunc(methods, func(fn string, _ bool) bool { return used[fn] || used[method(fn)] || p.Unread.names(fn) })
	return methods
}

// reflectionFinds reports whether code can find the method fn with reflection. Such code needs a value in an interface without methods, or in
// one of a library, whose functions can convert it again. It then finds the methods of the value, of its parts, and of the results of its methods.
// A file without a summary does not show if it converts a value, so its names count only if a value can come from it to reflection.
func (p *Program) reflectionFinds(fn string) bool {
	if p.reflected == nil {
		ofLibrary := func(iface string) bool { return !p.pkgs[packageOf(iface)] }
		p.reflected = make(map[string]bool)
		work := p.naming(func(name string) bool {
			typ, isType := strings.CutPrefix(name, ofType) // Exposed has a generic type only with its arguments
			return isType && (strings.Contains(typ, "[") || p.exposedTo(typ, false, ofLibrary)) || p.exposedUnread(name)
		})
		for len(work) > 0 {
			name := work[len(work)-1]
			work = work[:len(work)-1]
			if !p.reflected[name] && (strings.HasPrefix(name, ofType) || strings.HasPrefix(name, outside)) { // not the code of the functions
				p.reflected[name] = true
				work = append(work, p.refs[name]...)
			}
		}
	}
	return p.reflected[outside+declared(fn)]
}

// MarkOwnMethods sets OwnMethod of the findings of the package pkg, which is in the module with the path module.
func MarkOwnMethods(findings []claim.Finding, pkg *types.Package, module string) {
	var interfaces map[string][]*types.Interface // those of libraries, by the names of their methods; nil before the first use
	for i := range findings {
		typ, name, isMethod := strings.Cut(strings.TrimLeft(declared(findings[i].Func), "(*"), ").")
		typ, _, _ = strings.Cut(strings.TrimPrefix(typ, pkg.Path()+"."), "[")
		obj, ok := pkg.Scope().Lookup(typ).(*types.TypeName)
		if !isMethod || !ok || !token.IsExported(name) {
			continue
		}
		if interfaces == nil {
			interfaces = libraryInterfaces(pkg, module)
		}
		findings[i].OwnMethod = !slices.ContainsFunc(interfaces[name], func(iface *types.Interface) bool {
			return types.Implements(types.NewPointer(obj.Type()), iface)
		})
	}
}

// libraryInterfaces returns the interfaces of the packages outside of the module that pkg needs, by the names of their methods.
func libraryInterfaces(pkg *types.Package, module string) map[string][]*types.Interface {
	isError := types.Universe.Lookup("error").Type().Underlying().(*types.Interface)
	out := make(map[string][]*types.Interface)
	for _, name := range []string{"Error", "Unwrap", "Is", "As"} { // package errors calls the last three, and has no names for their interfaces
		out[name] = []*types.Interface{isError}
	}
	for _, dep := range typeutil.Dependencies(pkg) {
		if strings.HasPrefix(dep.Path()+"/", module+"/") {
			continue
		}
		for _, name := range dep.Scope().Names() {
			obj, _ := dep.Scope().Lookup(name).(*types.TypeName)
			if obj == nil || !types.IsInterface(obj.Type()) {
				continue
			}
			iface := obj.Type().Underlying().(*types.Interface)
			for method := range iface.Methods() {
				out[method.Name()] = append(out[method.Name()], iface)
			}
		}
	}
	return out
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
