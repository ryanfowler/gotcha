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
		n := contextNeeds{pass, map[*ssa.Function]bool{}}
		// A function can need its context because of a function that comes later. Thus the search
		// continues until it finds no new function.
		for found := true; found; {
			found = false
			for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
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
	known map[*ssa.Function]bool // the functions of this package
}

// worksAnyway matches the names of functions that do their work with an ended context: they
// make a log entry, an error, or an object.
var worksAnyway = regexp.MustCompile(`(?i:log|err|cause|wrap|event|metric|record|trace|rollback)|^(?i:new|with|from|to|as|is|get|must|parse|debug|info|warn|print)|^In[A-Z]`)

// releases matches the names of functions that end the use of an object. With an ended
// context, such a function often starts the end and does not wait for it, on purpose.
var releases = regexp.MustCompile(`(?i)^(close|stop)`)

// call reports whether a call fails if its context already ended. The code of a function in the
// same module tells this. For an interface or a different module, the names tell this: such code
// often gives the context to other goroutines or keeps it in objects.
func (n contextNeeds) call(call *ssa.CallCommon) bool {
	results := call.Signature().Results()
	if contextArg(call) == nil || results.Len() == 0 || !isError(results.At(results.Len()-1).Type()) {
		return false
	}
	callee := calleeOf(call)
	if callee == nil || callee.Pkg() == nil || releases.MatchString(callee.Name()) {
		return false
	}
	if fn := call.StaticCallee(); fn != nil {
		if origin := fn.Origin(); origin != nil {
			fn = origin
		}
		if callee.Pkg() == n.pass.Pkg {
			return n.known[fn]
		}
		if n.inModule(callee.Pkg()) {
			return n.pass.ImportObjectFact(callee.Origin(), new(facts.NeedsContext))
		}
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

// inModule reports whether pkg is in the module of the package that the pass analyzes.
func (n contextNeeds) inModule(pkg *types.Package) bool {
	module := n.pass.Module
	return module != nil && module.Path != "" && (pkg.Path() == module.Path || strings.HasPrefix(pkg.Path(), module.Path+"/"))
}

// givesContext reports whether fn gives its context to a call that needs it. A function that only
// waits for the end of the context is not sufficient: the caller can use it to wait for a
// goroutine for a short time after the end.
func (n contextNeeds) givesContext(fn *ssa.Function) bool {
	i := slices.IndexFunc(fn.Params, func(param *ssa.Parameter) bool { return isContext(param.Type()) })
	if i < 0 {
		return false
	}
	ctx := ssa.Value(fn.Params[i])
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok {
				return false
			}
			arg := contextArg(&call.Call)
			return arg != nil && slices.Contains(contextChain(arg), ctx) && n.call(&call.Call)
		})
	})
}
