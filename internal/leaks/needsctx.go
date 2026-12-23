package leaks

import (
	"go/types"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// ContextAnalyzer finds the functions that fail if their context already ended. It exports a fact
// for each of them, so that the leaks module also knows the functions of other packages.
var ContextAnalyzer = &analysis.Analyzer{
	Name:       "gotchacontexts",
	Doc:        "finds the functions that fail if their context already ended",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.NeedsContext)},
	ResultType: reflect.TypeFor[contextNeeds](),
	Run: func(pass *analysis.Pass) (any, error) {
		prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
		n := contextNeeds{pass, prog.SSA.Pkg.Prog, map[*ssa.Function]bool{}}
		// A function can need its context because of a function that comes later. Thus the search
		// continues until it finds no new function.
		for found := true; found; {
			found = false
			for _, fn := range prog.Funcs {
				if n.known[fn] || !n.givesContext(fn) {
					continue
				}
				n.known[fn], found = true, true
				if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj {
					pass.ExportObjectFact(obj, new(facts.NeedsContext))
				}
			}
		}
		return n, nil
	},
}

// contextNeeds tells which functions fail if their context already ended.
type contextNeeds struct {
	pass  *analysis.Pass
	prog  *ssa.Program
	known map[*ssa.Function]bool // the functions of this package
}

// worksAnyway matches the names of functions that do their work with an ended context: they
// make a log entry, an error, or an object.
var worksAnyway = regexp.MustCompile(`(?i:log|err|cause|wrap|event|metric|record|trace|rollback)|^(?i:new|with|from|to|as|is|get|must|parse|debug|info|warn|print)|^In[A-Z]`)

// releases matches the names of functions that end the use of an object. With an ended
// context, such a function often starts the end and does not wait for it, on purpose.
var releases = regexp.MustCompile(`(?i)^(close|stop|signal|kill)`)

// call reports whether a call fails if its context already ended. The code of a function in the
// same module tells this, also for an interface that it implements. For other interfaces and
// modules, the names tell this: such code often gives the context to other goroutines or keeps it
// in objects.
func (n contextNeeds) call(call *ssa.CallCommon) bool {
	results := call.Signature().Results()
	if contextArg(call) == nil || results.Len() == 0 || !isError(results.At(results.Len()-1).Type()) {
		return false
	}
	callee := calleeOf(call)
	if callee == nil || callee.Pkg() == nil || releases.MatchString(callee.Name()) {
		return false
	}
	if call.StaticCallee() != nil {
		if n.inModule(callee.Pkg()) {
			return n.needs(callee)
		}
	} else if methods := n.implementations(callee); len(methods) > 0 {
		return slices.ContainsFunc(methods, n.needs)
	}
	if strings.HasPrefix(callee.Name(), "NewRequest") && callee.Pkg().Path() == "net/http" {
		return true
	}
	params := callee.Signature().Params()
	for i := range params.Len() {
		if isError(params.At(i).Type()) {
			return false
		}
	}
	return !worksAnyway.MatchString(callee.Name()) && !strings.Contains(callee.Pkg().Path(), "log")
}

// needs reports whether the code of fn, a function of the module, needs its context.
func (n contextNeeds) needs(fn *types.Func) bool {
	fn = fn.Origin()
	if fn.Pkg() == n.pass.Pkg {
		return n.known[n.prog.FuncValue(fn)]
	}
	return n.pass.ImportObjectFact(fn, new(facts.NeedsContext))
}

// implementations returns the methods that a call of the interface method can run, from the types of
// this package and of the packages of the module that it imports.
func (n contextNeeds) implementations(method *types.Func) []*types.Func {
	iface, ok := method.Signature().Recv().Type().Underlying().(*types.Interface)
	if !ok {
		return nil
	}
	var out []*types.Func
	for _, pkg := range append([]*types.Package{n.pass.Pkg}, n.pass.Pkg.Imports()...) {
		if !n.inModule(pkg) {
			continue
		}
		for _, name := range pkg.Scope().Names() {
			kind, ok := pkg.Scope().Lookup(name).(*types.TypeName)
			if !ok || types.IsInterface(kind.Type()) || !types.Implements(types.NewPointer(kind.Type()), iface) {
				continue
			}
			obj, _, _ := types.LookupFieldOrMethod(kind.Type(), true, method.Pkg(), method.Name())
			if fn, ok := obj.(*types.Func); ok && !types.IsInterface(fn.Signature().Recv().Type()) {
				out = append(out, fn)
			}
		}
	}
	return out
}

// inModule reports whether pkg is in the module of the package that the pass analyzes.
func (n contextNeeds) inModule(pkg *types.Package) bool {
	module := n.pass.Module
	return pkg == n.pass.Pkg || module != nil && module.Path != "" && (pkg.Path() == module.Path || strings.HasPrefix(pkg.Path(), module.Path+"/"))
}

// givesContext reports whether fn gives its context to a call that needs it. A function that only
// waits for the end of the context is not sufficient: the caller can use it to wait for a
// goroutine for a short time after the end.
func (n contextNeeds) givesContext(fn *ssa.Function) bool {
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
			return arg != nil && slices.ContainsFunc(contextChain(arg), isParameter) && n.call(&call.Call)
		})
	})
}
