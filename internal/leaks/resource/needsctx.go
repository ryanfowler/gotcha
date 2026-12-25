package resource

import (
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// ContextAnalyzer finds the functions that fail if their context already ended, and those that ignore
// this. It exports a fact for each of them, so that the leaks module also knows the functions of other
// packages.
var ContextAnalyzer = &analysis.Analyzer{
	Name:       "gotchacontexts",
	Doc:        "finds the functions that fail if their context already ended",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.NeedsContext), new(facts.IgnoresContext)},
	ResultType: reflect.TypeFor[*contextNeeds](),
	Run: func(pass *analysis.Pass) (any, error) {
		prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
		n := &contextNeeds{
			pass:     pass,
			prog:     prog.SSA.Pkg.Prog,
			known:    map[*ssa.Function]bool{},
			ignoring: map[*ssa.Function]bool{},
			methods:  map[*types.Func][]*types.Func{},
		}
		n.find(prog.Funcs, n.known, n.givesContext, func() analysis.Fact { return new(facts.NeedsContext) })
		n.find(prog.Funcs, n.ignoring, n.usesOnlyValues, func() analysis.Fact { return new(facts.IgnoresContext) })
		n.exportInterfaces()
		return n, nil
	},
}

// contextNeeds tells which functions fail if their context already ended.
type contextNeeds struct {
	pass            *analysis.Pass
	prog            *ssa.Program
	known, ignoring map[*ssa.Function]bool        // the functions of this package that need, or ignore, the context
	methods         map[*types.Func][]*types.Func // the results of implementations
	types           []concreteType                // the result of concreteTypes; nil before the first call
}

// concreteType is a named type that is not an interface, and that can have methods.
type concreteType struct {
	name    string
	typ     types.Type
	pointer *types.Pointer // the pointer to typ, whose method set has all the methods
}

// find adds the functions for which test is true to set, and exports a fact for each. The result for
// a function can depend on a function that comes later. Thus the search continues until it finds no
// new function.
func (n *contextNeeds) find(funcs []*ssa.Function, set map[*ssa.Function]bool, test func(*ssa.Function) bool, fact func() analysis.Fact) {
	for found := true; found; {
		found = false
		for _, fn := range funcs {
			if set[fn] || !test(fn) {
				continue
			}
			set[fn], found = true, true
			if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj {
				n.pass.ExportObjectFact(obj, fact())
			}
		}
	}
}

// exportInterfaces exports the facts for the methods of the interfaces of this package. The types that
// implement them are often not exported, so other packages cannot find them.
func (n *contextNeeds) exportInterfaces() {
	scope := n.pass.Pkg.Scope()
	for _, name := range scope.Names() {
		kind, ok := scope.Lookup(name).(*types.TypeName)
		if !ok || kind.IsAlias() || !types.IsInterface(kind.Type()) {
			continue
		}
		iface := kind.Type().Underlying().(*types.Interface)
		for i := range iface.NumExplicitMethods() {
			method := iface.ExplicitMethod(i)
			params := method.Signature().Params()
			if params.Len() == 0 || !isContext(params.At(0).Type()) || method.Pkg() != n.pass.Pkg || method.Origin() != method {
				continue // a package can export facts only for its own objects
			}
			methods := n.implementations(method)
			switch {
			case len(methods) == 0:
			case slices.ContainsFunc(methods, n.needs):
				n.pass.ExportObjectFact(method, new(facts.NeedsContext))
			case !slices.ContainsFunc(methods, func(m *types.Func) bool { return !n.ignores(m) }):
				n.pass.ExportObjectFact(method, new(facts.IgnoresContext))
			}
		}
	}
}

// worksAnyway matches the names of functions that do their work with an ended context: they
// make a log entry, an error, or an object.
var worksAnyway = inspect.NameWords{Starts: inspect.Words("new with from to as is get must parse debug info warn print"), Contains: inspect.Words("log err cause wrap event metric record trace rollback")}

// takesInput reports whether name starts with the word In, as in InContext, and not as in Insert.
func takesInput(name string) bool {
	return len(name) > 2 && strings.HasPrefix(name, "In") && inspect.IsUpper(name[2])
}

// changesData matches the names of methods that store or send data. An interface of the module without
// a known implementation has often only values in memory, such as a configuration.
var changesData = inspect.NameWords{Starts: inspect.Words("save insert update upsert delete remove create put store write exec commit publish send upload clean mark flush")}

// releases matches the names of functions that end the use of an object. With an ended
// context, such a function often starts the end and does not wait for it, on purpose.
var releases = inspect.NameWords{Starts: inspect.Words("close stop graceful signal kill disconnect")}

// receives matches the names of functions that wait for the next value. After the end of the context, code
// calls them until they fail, to be sure that nothing comes after that.
var receives = inspect.NameWords{Starts: inspect.Words("next recv receive")}

// call reports whether a call fails if its context already ended. The code of a function in the
// same module tells this, also for an interface that it implements. For other interfaces and
// modules, the names tell this: such code often gives the context to other goroutines or keeps it
// in objects.
func (n *contextNeeds) call(call *ssa.CallCommon) bool {
	results := call.Signature().Results()
	if contextArg(call) == nil || results.Len() == 0 || !inspect.IsError(results.At(results.Len()-1).Type()) {
		return false
	}
	callee := inspect.CalleeOf(call)
	if callee == nil || callee.Pkg() == nil || releases.Matches(callee.Name()) || receives.Matches(callee.Name()) {
		return false
	}
	if call.StaticCallee() != nil {
		if n.inModule(callee.Pkg()) {
			return n.needs(callee)
		}
	} else if methods := n.implementations(callee); len(methods) > 0 {
		return n.needs(callee) || slices.ContainsFunc(methods, n.needs)
	} else if n.inModule(callee.Pkg()) {
		return n.needs(callee) || !n.ignores(callee) && changesData.Matches(callee.Name())
	}
	if n.ignores(callee) {
		return false
	}
	if strings.HasPrefix(callee.Name(), "NewRequest") && callee.Pkg().Path() == "net/http" {
		return true
	}
	params := callee.Signature().Params()
	for i := range params.Len() {
		if inspect.IsError(params.At(i).Type()) {
			return false
		}
	}
	return !worksAnyway.Matches(callee.Name()) && !takesInput(callee.Name()) && !strings.Contains(callee.Pkg().Path(), "log")
}

// needs reports whether the code of fn, a function of the module, needs its context.
func (n *contextNeeds) needs(fn *types.Func) bool {
	return n.has(fn, n.known, new(facts.NeedsContext))
}

// ignores reports whether the code of fn shows that the end of its context has no effect.
func (n *contextNeeds) ignores(fn *types.Func) bool {
	return n.has(fn, n.ignoring, new(facts.IgnoresContext))
}

func (n *contextNeeds) has(fn *types.Func, set map[*ssa.Function]bool, fact analysis.Fact) bool {
	fn = fn.Origin()
	if fn.Pkg() == n.pass.Pkg {
		return set[n.prog.FuncValue(fn)]
	}
	return fn.Pkg() != nil && n.pass.ImportObjectFact(fn, fact)
}

// usesOnlyValues reports whether fn uses its context only to read values, or gives it only to
// functions that also do this.
func (n *contextNeeds) usesOnlyValues(fn *ssa.Function) bool {
	found := false
	for _, param := range fn.Params {
		if !isContext(param.Type()) {
			continue
		}
		found = true
		for _, ref := range *param.Referrers() {
			if _, ok := ref.(*ssa.DebugRef); ok {
				continue
			}
			call, ok := ref.(ssa.CallInstruction)
			if !ok {
				return false
			}
			if common := call.Common(); common.IsInvoke() && common.Value == param && common.Method.Name() == "Value" {
				continue
			}
			callee := call.Common().StaticCallee()
			if callee == nil {
				return false
			}
			if obj, ok := callee.Object().(*types.Func); !ok || !n.ignores(obj) {
				return false
			}
		}
	}
	return found && len(fn.Blocks) > 0
}

// standIn matches the names of types that replace the real implementation, which is in a different
// package.
var standIn = inspect.NameWords{Contains: inspect.Words("noop nop mock fake stub mem test dummy null empty discard unimplemented")}

// implementations returns the methods that a call of the interface method can run, from the types of
// this package and of the packages of the module that it imports. It ignores stand-ins.
func (n *contextNeeds) implementations(method *types.Func) []*types.Func {
	if known, ok := n.methods[method]; ok {
		return known
	}
	n.methods[method] = nil
	iface, ok := method.Signature().Recv().Type().Underlying().(*types.Interface)
	if !ok {
		return nil
	}
	var out []*types.Func
	for _, kind := range n.concreteTypes() {
		// Few types have the method, so the slow tests come after the search for it.
		obj, _, _ := types.LookupFieldOrMethod(kind.typ, true, method.Pkg(), method.Name())
		fn, ok := obj.(*types.Func)
		if ok && !types.IsInterface(fn.Signature().Recv().Type()) && types.Implements(kind.pointer, iface) && !standIn.Matches(kind.name) {
			out = append(out, fn)
		}
	}
	n.methods[method] = out
	return out
}

// concreteTypes returns the types of this package and of the packages of the module that it imports,
// without the interfaces and the types that cannot have a method. A package can ask for the
// implementations of many methods, so the types are collected only once.
func (n *contextNeeds) concreteTypes() []concreteType {
	if n.types != nil {
		return n.types
	}
	n.types = []concreteType{}
	for _, pkg := range append([]*types.Package{n.pass.Pkg}, n.pass.Pkg.Imports()...) {
		if !n.inModule(pkg) {
			continue
		}
		scope := pkg.Scope()
		for _, name := range scope.Names() {
			if kind, ok := scope.Lookup(name).(*types.TypeName); ok && !types.IsInterface(kind.Type()) && canHaveMethods(kind.Type()) {
				n.types = append(n.types, concreteType{name, kind.Type(), types.NewPointer(kind.Type())})
			}
		}
	}
	return n.types
}

// canHaveMethods reports whether t declares a method, or can get one from an embedded field.
func canHaveMethods(t types.Type) bool {
	if named, ok := types.Unalias(t).(*types.Named); ok && named.NumMethods() > 0 {
		return true
	}
	object, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := range object.NumFields() {
		if object.Field(i).Embedded() {
			return true
		}
	}
	return false
}

// inModule reports whether pkg is in the module of the package that the pass analyzes.
func (n *contextNeeds) inModule(pkg *types.Package) bool {
	module := n.pass.Module
	return pkg == n.pass.Pkg || module != nil && module.Path != "" && (pkg.Path() == module.Path || strings.HasPrefix(pkg.Path(), module.Path+"/"))
}

// givesContext reports whether fn gives its context to a call that needs it. A function that only
// waits for the end of the context is not sufficient: the caller can use it to wait for a
// goroutine for a short time after the end.
func (n *contextNeeds) givesContext(fn *ssa.Function) bool {
	isParameter := func(v ssa.Value) bool {
		param, ok := v.(*ssa.Parameter)
		return ok && param.Parent() == fn
	}
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok {
				return false
			}
			arg := contextArg(&call.Call)
			if arg == nil {
				return false
			}
			chain := contextChain(arg)
			param := slices.IndexFunc(chain, isParameter)
			return param >= 0 && (n.call(&call.Call) || runsCommand(&call.Call)) && !runsOnlyBeforeEnd(call, chain[param])
		})
	})
}

// runsCommand reports whether call makes a command that does not start if its context already ended.
func runsCommand(call *ssa.CallCommon) bool {
	callee := inspect.CalleeOf(call)
	return engine.FuncIs(callee, "os/exec.CommandContext")
}

// runsOnlyBeforeEnd reports whether instr runs only if the function sees that ctx did not end.
func runsOnlyBeforeEnd(instr ssa.Instruction, ctx ssa.Value) bool {
	found := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		found = found || failsIf(branch.Cond, ctx) == -yesNo(holds)
	})
	return found
}
