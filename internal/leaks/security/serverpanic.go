package security

import (
	"cmp"
	"fmt"
	"go/token"
	"go/types"
	"path"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// panicFramework is a framework for servers that does not recover from a panic of a handler. A panic thus stops the
// complete process.
type panicFramework struct {
	name   string
	path   string         // the start of the paths of its packages
	starts engine.FuncSet // the methods that start a server
	// recovers matches the paths of the packages with a middleware that recovers from a panic.
	recovers inspect.NameWords
	// examines matches the paths of the packages with a middleware that refuses some requests. The keys tell which part of
	// a request the middleware examines.
	examines map[string]inspect.NameWords
	// canGuard reports whether a function can be a middleware, and can thus recover from the panic of a handler.
	canGuard func(fn *ssa.Function) bool
	// visit calls add for each place in fn at which a request can cause a panic, and examined for the parts of a request
	// that fn examines.
	visit func(pass *analysis.Pass, fn *ssa.Function, add func(pos token.Pos, cause, key string), examined func(key string))
}

var panicFrameworks = []panicFramework{fiberPanics, grpcPanics}

// PanicAnalyzer finds the handlers in which a request can cause a panic, and the code that recovers from it. The handlers,
// the middleware, and the start of the server are often in different packages, so it exports a fact. Its result is the sum
// of the facts about the package and all the packages that it needs, with one or more entries for a framework.
var PanicAnalyzer = &analysis.Analyzer{
	Name:       "gotcharequestpanics",
	Doc:        "finds the handlers in which a request can cause a panic",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.RequestPanics)},
	ResultType: reflect.TypeFor[*facts.RequestPanics](),
	Run: func(pass *analysis.Pass) (any, error) {
		own := new(facts.RequestPanics)
		for _, framework := range panicFrameworks {
			if panics := framework.panics(pass); len(panics.Sites) > 0 || panics.Recovers || len(panics.Examines) > 0 {
				own.Servers = append(own.Servers, panics)
			}
		}
		if len(own.Servers) > 0 {
			pass.ExportPackageFact(own)
		}
		all := &facts.RequestPanics{Servers: slices.Clone(own.Servers)}
		for _, fact := range pass.AllPackageFacts() {
			if other, ok := fact.Fact.(*facts.RequestPanics); ok && fact.Package != pass.Pkg {
				for _, panics := range other.Servers {
					if !inspect.InModule(pass, fact.Package) {
						panics.Sites = nil // the code is not that of the user
					}
					all.Servers = append(all.Servers, panics)
				}
			}
		}
		return all, nil
	},
}

// PanicMayExportFacts reports whether pkg could possibly export a
// RequestPanics package fact.
func PanicMayExportFacts(pkg *types.Package) bool {
	for _, imp := range pkg.Imports() {
		for _, f := range panicFrameworks {
			if strings.HasPrefix(imp.Path(), f.path) {
				return true
			}
		}
	}
	return false
}

// panics returns what the package of pass does with the framework.
func (f panicFramework) panics(pass *analysis.Pass) (result facts.ServerPanics) {
	result.Framework = f.name
	uses := false
	for _, pkg := range pass.Pkg.Imports() {
		uses = uses || strings.HasPrefix(pkg.Path(), f.path)
		result.Recovers = result.Recovers || f.recovers.Matches(pkg.Path())
		for key, paths := range f.examines {
			if paths.Matches(pkg.Path()) {
				result.Examines = append(result.Examines, key)
			}
		}
	}
	if !uses { // the middleware is for a different framework
		return facts.ServerPanics{}
	}
	for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
		if recovers(fn) {
			result.Recovers = result.Recovers || f.canGuard(fn)
			continue
		}
		f.visit(pass, fn, func(pos token.Pos, cause, key string) {
			result.Sites = append(result.Sites, facts.PanicSite{At: path.Join(path.Base(pass.Pkg.Path()), inspect.ShortPosition(pass.Fset.Position(pos))), Cause: cause, Key: key})
		}, func(key string) { result.Examines = append(result.Examines, key) })
	}
	slices.Sort(result.Examines)
	result.Examines = slices.Compact(result.Examines)
	return result
}

// CheckRequestPanics reports the start of a server that one request can stop:
//
//	app.Get("/me", func(c *fiber.Ctx) error {
//		token := strings.Split(c.Get("Authorization"), " ")[1] // panics without the header
//		...
//	})
//	app.Listen(":3000")
//
// fiber and gRPC do not recover from a panic of a handler.
func CheckRequestPanics(c *inspect.Checker) {
	all := c.Pass.ResultOf[PanicAnalyzer].(*facts.RequestPanics)
	for _, framework := range panicFrameworks {
		sites, recovers := panicsOf(framework.name, all.Servers)
		if recovers || len(sites) == 0 {
			continue
		}
		c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, _ string) {
			c.Emit(fn, report.RuleRequestStopsServer, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"one request can stop the server",
				describeSites(sites)+". "+framework.name+" does not recover from a panic, so one request stops the complete server",
				[]report.Evidence{{Pos: call.Pos(), Label: "this server has no middleware that recovers from a panic"}})
		}, framework.starts)
	}
}

// panicsOf returns the places at which a request can stop a server of the framework, and whether code recovers from this.
// It ignores the places that use a part of the request that other code examines.
func panicsOf(framework string, all []facts.ServerPanics) (sites []facts.PanicSite, recovers bool) {
	var examined []string
	for _, panics := range all {
		if panics.Framework == framework {
			sites, examined = append(sites, panics.Sites...), append(examined, panics.Examines...)
			recovers = recovers || panics.Recovers
		}
	}
	return slices.DeleteFunc(sites, func(site facts.PanicSite) bool { return slices.Contains(examined, site.Key) }), recovers
}

// describeSites returns a text about the places at which a request can cause a panic.
func describeSites(sites []facts.PanicSite) string {
	slices.SortFunc(sites, func(a, b facts.PanicSite) int {
		return cmp.Or(cmp.Compare(a.At, b.At), cmp.Compare(a.Cause, b.Cause))
	})
	text := "the handler at " + sites[0].At + " panics if " + sites[0].Cause
	const shown = 3
	others := make([]string, 0, shown)
	for _, site := range sites[1:min(len(sites), shown)] {
		others = append(others, site.At)
	}
	if more := len(sites) - shown; more > 0 {
		others = append(others, fmt.Sprintf("and %d more", more))
	}
	if len(others) > 0 {
		text += " (see also " + strings.Join(others, ", ") + ")"
	}
	return text
}

// namesRecover matches the names of functions that recover from a panic.
var namesRecover = inspect.NameWords{Contains: inspect.Words("recover panic crash")}

// recovers reports whether fn, or a function that it defers, calls recover.
func recovers(fn *ssa.Function) bool {
	callsRecover := func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		return ok && inspect.IsBuiltin(call.Common(), "recover")
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		deferred, ok := instr.(*ssa.Defer)
		if !ok {
			return callsRecover(instr)
		}
		callee := deferred.Call.StaticCallee()
		return callee != nil && (namesRecover.Matches(callee.Name()) || engine.AnyInstr(callee, callsRecover))
	})
}
