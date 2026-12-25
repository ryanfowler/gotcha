package security

import (
	"cmp"
	"fmt"
	"go/token"
	"go/types"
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

const (
	fiberApps     = "(*github.com/gofiber/fiber.App) (*github.com/gofiber/fiber/v2.App) (*github.com/gofiber/fiber/v3.App)"
	fiberContexts = "(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)"
)

var (
	startsFiber = engine.NewFuncSet(map[string]string{fiberApps: "Listen ListenTLS ListenTLSWithCertificate ListenMutualTLS ListenMutualTLSWithCertificate Listener"})
	continues   = engine.NewFuncSet(map[string]string{fiberContexts: "Next"})
	// givesFiberText matches the methods that give a text of a request.
	givesFiberText = engine.NewFuncSet(map[string]string{fiberContexts: "Params Query FormValue Get Cookies"})
	readsCookies   = engine.NewFuncSet(map[string]string{fiberContexts: "Cookies"})
	splitsParts    = engine.NewFuncSet(map[string]string{"strings": "Split SplitN SplitAfter SplitAfterN Fields"})
	parsesOrPanics = engine.NewFuncSet(map[string]string{"github.com/google/uuid": "MustParse"})
	// recoversFiber matches the paths of the packages with a middleware that recovers from a panic. In the first version of
	// fiber, one package has all middleware.
	recoversFiber = inspect.NameWords{Ends: inspect.Words("/recover /recoverer gofiber/fiber/middleware"), Contains: inspect.Words("fibersentry sentryfiber sentry-go/fiber")}
	// checksLogin matches the paths of the packages with a middleware for the header Authorization.
	checksLogin = inspect.NameWords{Contains: inspect.Words("fiber/jwt contrib/jwt keyauth basicauth jwtware")}
)

// PanicAnalyzer finds the handlers of fiber in which a request can cause a panic, and the code that recovers from it. The
// handlers, the middleware, and the start of the server are often in different packages, so it exports a fact. Its result
// is the sum of the facts about the package and all the packages that it needs.
var PanicAnalyzer = &analysis.Analyzer{
	Name:       "gotcharequestpanics",
	Doc:        "finds the handlers of fiber in which a request can cause a panic",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.RequestPanics)},
	ResultType: reflect.TypeFor[*facts.RequestPanics](),
	Run: func(pass *analysis.Pass) (any, error) {
		own, usesFiber := new(facts.RequestPanics), false
		for _, pkg := range pass.Pkg.Imports() {
			usesFiber = usesFiber || strings.HasPrefix(pkg.Path(), "github.com/gofiber/fiber")
			own.Recovers = own.Recovers || recoversFiber.Matches(pkg.Path())
			own.ChecksLogin = own.ChecksLogin || checksLogin.Matches(pkg.Path())
		}
		if usesFiber {
			for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
				if recovers(fn) {
					own.Recovers = own.Recovers || hasFiberContext(fn)
				} else {
					own.Sites = append(own.Sites, panicSites(pass, fn)...)
				}
			}
		}
		if len(own.Sites) > 0 || own.Recovers || own.ChecksLogin {
			pass.ExportPackageFact(own)
		}
		result := &facts.RequestPanics{Sites: slices.Clone(own.Sites), Recovers: own.Recovers, ChecksLogin: own.ChecksLogin}
		for _, fact := range pass.AllPackageFacts() {
			if other, ok := fact.Fact.(*facts.RequestPanics); ok && fact.Package != pass.Pkg {
				result.Recovers = result.Recovers || other.Recovers
				result.ChecksLogin = result.ChecksLogin || other.ChecksLogin
				if inspect.InModule(pass, fact.Package) {
					result.Sites = append(result.Sites, other.Sites...)
				}
			}
		}
		return result, nil
	},
}

// CheckRequestPanics reports the start of a server of fiber that one request can stop:
//
//	app.Get("/me", func(c *fiber.Ctx) error {
//		token := strings.Split(c.Get("Authorization"), " ")[1] // panics without the header
//		...
//	})
//	app.Listen(":3000")
//
// fiber does not recover from a panic of a handler.
func CheckRequestPanics(c *inspect.Checker) {
	panics := c.Pass.ResultOf[PanicAnalyzer].(*facts.RequestPanics)
	sites := slices.Clone(panics.Sites)
	if panics.ChecksLogin {
		sites = slices.DeleteFunc(sites, func(site facts.PanicSite) bool { return site.Login })
	}
	if panics.Recovers || len(sites) == 0 {
		return
	}
	var starts []*ssa.Call
	c.EachNamedCall(func(_ *ssa.Function, call *ssa.Call, _ string) {
		if startsFiber.HasFunc(inspect.CalleeOf(&call.Call)) {
			starts = append(starts, call)
		}
	})
	slices.SortFunc(sites, func(a, b facts.PanicSite) int {
		return cmp.Or(cmp.Compare(a.At, b.At), cmp.Compare(a.Cause, b.Cause))
	})
	const shown = 3
	others := make([]string, 0, shown)
	for _, site := range sites[1:min(len(sites), shown)] {
		others = append(others, site.At)
	}
	if more := len(sites) - shown; more > 0 {
		others = append(others, fmt.Sprintf("and %d more", more))
	}
	also := ""
	if len(others) > 0 {
		also = "; see also " + strings.Join(others, ", ")
	}
	for _, start := range starts {
		c.Emit(start.Parent(), report.RuleRequestStopsServer, start.Pos(), engine.Frame(start.Parent()).RelString(c.Pass.Pkg),
			"one request can stop the server",
			"the handler at "+sites[0].At+" panics if "+sites[0].Cause+", and fiber does not recover from a panic, so one request stops the complete server"+also,
			[]report.Evidence{{Pos: start.Pos(), Label: "this server has no middleware that recovers from a panic"}})
	}
}

// hasFiberContext reports whether fn gets the context of a request.
func hasFiberContext(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Params, func(param *ssa.Parameter) bool { return isFiberContext(param.Type()) })
}

func isFiberContext(t types.Type) bool {
	return inspect.TypeIs(t, "github.com/gofiber/fiber.Ctx", "github.com/gofiber/fiber/v2.Ctx", "github.com/gofiber/fiber/v3.Ctx")
}

// namesRecover matches the names of functions that recover from a panic.
var namesRecover = inspect.NameWords{Contains: inspect.Words("recover panic")}

// recovers reports whether fn, or a function that it defers, calls recover.
func recovers(fn *ssa.Function) bool {
	callsRecover := func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		return ok && inspect.IsBuiltin(call.Common(), "recover")
	}
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		deferred, ok := instr.(*ssa.Defer)
		if !ok {
			return callsRecover(instr)
		}
		callee := deferred.Call.StaticCallee()
		return callee != nil && (namesRecover.Matches(callee.Name()) || inspect.AnyInstr(callee, callsRecover))
	})
}

// panicSites returns the places in fn at which a request can cause a panic.
func panicSites(pass *analysis.Pass, fn *ssa.Function) (sites []facts.PanicSite) {
	add := func(pos token.Pos, cause string, login bool) {
		sites = append(sites, facts.PanicSite{At: inspect.ShortPosition(pass.Fset.Position(pos)), Cause: cause, Login: login})
	}
	inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.IndexAddr:
			split, ok := engine.Origin(x.X).(*ssa.Call)
			index, isConst := inspect.IntConst(x.Index)
			if !ok || !isConst || index < 1 || !splitsParts.HasFunc(inspect.CalleeOf(&split.Call)) {
				return false
			}
			text := fiberText(split.Call.Args[0])
			if text == nil || measuresParts(fn, split) || isGuarded(pass, fn, text) {
				return false
			}
			login := isLogin(text)
			if login && isLastHandler(fn) {
				return false // a middleware normally examined the header before
			}
			add(x.Pos(), "the "+partOfRequest(text)+" has too few parts", login)
		case *ssa.Call:
			if parsesOrPanics.HasFunc(inspect.CalleeOf(&x.Call)) {
				if text := fiberText(x.Call.Args[0]); text != nil && !isGuarded(pass, fn, text) {
					add(x.Pos(), "the "+partOfRequest(text)+" is not a UUID", false)
				}
			}
		case *ssa.TypeAssert:
			if x.CommaOk || !hasFiberContext(fn) {
				return false
			}
			entry, ok := engine.Origin(x.X).(*ssa.Lookup)
			if !ok {
				return false
			}
			key, isConst := inspect.StringConst(entry.Index)
			data, ok := rootOf(entry.X).(*ssa.Alloc)
			if !isConst || !ok || messageCall(nil, data, x, 0) == nil || examinesEntryOf(pass, data, key) {
				return false
			}
			add(x.Pos(), "the request has no correct value for \""+key+"\"", false)
		}
		return false
	})
	return sites
}

// fiberText returns the call that gives a text of a request, if v is this text, optionally without spaces around it.
func fiberText(v ssa.Value) *ssa.Call {
	for range engine.MaxSteps {
		call, ok := engine.Origin(v).(*ssa.Call)
		if !ok {
			return nil
		}
		if callee := inspect.CalleeOf(&call.Call); givesFiberText.HasFunc(callee) {
			return call
		} else if !keepsMeaning.HasFunc(callee) {
			return nil
		}
		v = call.Call.Args[0]
	}
	return nil
}

// partOfRequest returns the words for the text that the call read gives.
func partOfRequest(read *ssa.Call) string {
	kind := map[string]string{"Get": "header", "Cookies": "cookie", "Params": "path parameter"}[inspect.CalleeOf(&read.Call).Name()]
	return strings.TrimSpace(cmp.Or(kind, "parameter") + " " + constantKey(read))
}

// isLogin reports whether read gives the header Authorization or a cookie.
func isLogin(read *ssa.Call) bool {
	return readsCookies.HasFunc(inspect.CalleeOf(&read.Call)) || strings.EqualFold(constantKey(read), "Authorization")
}

// isLastHandler reports whether fn has the type of a handler, but does not call the next one.
func isLastHandler(fn *ssa.Function) bool {
	params, results := fn.Signature.Params(), fn.Signature.Results()
	return params.Len() == 1 && isFiberContext(params.At(0).Type()) && results.Len() == 1 && inspect.IsError(results.At(0).Type()) &&
		!inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			return ok && continues.HasFunc(inspect.CalleeOf(call.Common()))
		})
}

// measuresParts reports whether fn examines the number of parts that split, or the same call at a different place, gives.
func measuresParts(fn *ssa.Function, split *ssa.Call) bool {
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !inspect.IsBuiltin(&call.Call, "len") {
			return false
		}
		other, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		if !ok || !splitsParts.HasFunc(inspect.CalleeOf(&other.Call)) || constantKey(other) != constantKey(split) { // the separator
			return false
		}
		return isSameText(fiberText(other.Call.Args[0]), fiberText(split.Call.Args[0]))
	})
}

// isSameText reports whether both calls give the same text of a request.
func isSameText(a, b *ssa.Call) bool {
	return a != nil && b != nil && (a == b || inspect.CalleeName(a) == inspect.CalleeName(b) && constantKey(a) != "" && constantKey(a) == constantKey(b))
}

// isGuarded reports whether fn, or an earlier middleware in the function that has fn, possibly refuses some texts such as
// text.
func isGuarded(pass *analysis.Pass, fn *ssa.Function, text *ssa.Call) bool {
	return examinesFiberText(pass, fn, text) || fn.Parent() != nil && slices.ContainsFunc(fn.Parent().AnonFuncs, func(other *ssa.Function) bool {
		return other.Pos() < fn.Pos() && !isLastHandler(other) && examinesFiberText(pass, other, text)
	})
}

// examinesFiberText reports whether fn possibly refuses some texts that a call such as text gives. A comparison with "" does not
// refuse a text without a space. A function of the program that gets the context and the name of the parameter, such as
// validateUUID(c, "id"), possibly examines the text.
func examinesFiberText(pass *analysis.Pass, fn *ssa.Function, text *ssa.Call) bool {
	key := constantKey(text)
	same := func(v ssa.Value) bool { return isSameText(fiberText(v), text) }
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Call:
			callee := inspect.CalleeOf(&x.Call)
			if callee == nil {
				return inspect.IsBuiltin(&x.Call, "len") && same(x.Call.Args[0])
			}
			args := inspect.ArgsOf(&x.Call)
			if receiver := inspect.ReceiverOf(&x.Call); receiver != nil && isFiberContext(receiver.Type()) && callee.Type().(*types.Signature).Recv() != nil {
				return false // for example a reply with the text
			}
			if callee.Pkg() != nil && inspect.InModule(pass, callee.Pkg()) && x.Call.Signature().Results().Len() > 0 && key != "" &&
				slices.ContainsFunc(args, func(arg ssa.Value) bool { return isFiberContext(inspect.Unconverted(arg).Type()) }) &&
				slices.ContainsFunc(args, func(arg ssa.Value) bool { name, ok := inspect.StringConst(arg); return ok && name == key }) {
				return true
			}
			if splitsParts.HasFunc(callee) || !slices.ContainsFunc(args, same) {
				return false
			}
			result, ok := x.Type().Underlying().(*types.Basic)
			return inspect.CanRefuse(x) || ok && result.Info()&types.IsInteger != 0 // strings.Index
		case *ssa.BinOp:
			if x.Op == token.ADD {
				return false
			}
			for _, sides := range [][2]ssa.Value{{x.X, x.Y}, {x.Y, x.X}} {
				if constant, ok := inspect.StringConst(sides[1]); same(sides[0]) && !(ok && constant == "") {
					return true
				}
			}
		}
		return false
	})
}

// examinesEntryOf reports whether the code possibly examines the entry of the map data with this key. It also reports this
// for a loop over keys, and if a function that can refuse the data gets the map or the entry.
func examinesEntryOf(pass *analysis.Pass, data *ssa.Alloc, key string) bool {
	isEntry := func(v ssa.Value) bool {
		entry, ok := engine.Origin(v).(*ssa.Lookup)
		if !ok || rootOf(entry.X) != ssa.Value(data) {
			return false
		}
		text, isConst := inspect.StringConst(entry.Index)
		return !isConst || text == key
	}
	isMap := func(v ssa.Value) bool {
		v = inspect.MadeFrom(v)
		if load, ok := v.(*ssa.UnOp); ok {
			v = load.X
		}
		return v == ssa.Value(data)
	}
	return inspect.AnyInstr(data.Parent(), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Lookup:
			return x.CommaOk && isEntry(x)
		case *ssa.TypeAssert:
			return x.CommaOk && isEntry(x.X)
		case *ssa.MapUpdate:
			text, isConst := inspect.StringConst(x.Key)
			return isConst && text == key && rootOf(x.Map) == ssa.Value(data)
		case *ssa.BinOp:
			return isEntry(x.X) || isEntry(x.Y)
		case *ssa.Call:
			if inspect.FillsFromRequest(x) || !inspect.CanRefuse(x) {
				return false
			}
			args, callee := inspect.ArgsOf(&x.Call), inspect.CalleeOf(&x.Call)
			return slices.ContainsFunc(args, isEntry) ||
				callee != nil && callee.Pkg() != nil && inspect.InModule(pass, callee.Pkg()) && slices.ContainsFunc(args, isMap)
		}
		return false
	})
}
