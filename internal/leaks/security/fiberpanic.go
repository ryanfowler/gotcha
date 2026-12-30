package security

import (
	"cmp"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

const (
	fiberApps     = "(*github.com/gofiber/fiber.App) (*github.com/gofiber/fiber/v2.App) (*github.com/gofiber/fiber/v3.App)"
	fiberContexts = "(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)"
)

// loginKey is the key of the header Authorization and of the cookies in facts.ServerPanics.
const loginKey = "authorization"

var fiberPanics = panicFramework{
	name:   "fiber",
	path:   "github.com/gofiber/fiber",
	starts: engine.NewFuncSet(map[string]string{fiberApps: "Listen ListenTLS ListenTLSWithCertificate ListenMutualTLS ListenMutualTLSWithCertificate Listener"}),
	// In the first version of fiber, one package has all middleware.
	recovers: inspect.NameWords{Ends: inspect.Words("/recover /recoverer gofiber/fiber/middleware"), Contains: inspect.Words("fibersentry sentryfiber sentry-go/fiber")},
	examines: map[string]inspect.NameWords{
		loginKey: {Contains: inspect.Words("fiber/jwt contrib/jwt keyauth basicauth jwtware")},
	},
	canGuard: hasFiberContext,
	visit:    visitFiber,
}

var (
	continues = engine.NewFuncSet(map[string]string{fiberContexts: "Next"})
	// givesFiberText matches the methods that give a text of a request.
	givesFiberText = engine.NewFuncSet(map[string]string{fiberContexts: "Params Query FormValue Get Cookies"})
	readsCookies   = engine.NewFuncSet(map[string]string{fiberContexts: "Cookies"})
	splitsParts    = engine.NewFuncSet(map[string]string{"strings bytes": "Split SplitN SplitAfter SplitAfterN Fields"})
	parsesOrPanics = engine.NewFuncSet(map[string]string{"github.com/google/uuid": "MustParse"})
)

// hasFiberContext reports whether fn gets the context of a request.
func hasFiberContext(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Params, func(param *ssa.Parameter) bool { return isFiberContext(param.Type()) })
}

func isFiberContext(t types.Type) bool {
	return inspect.TypeIs(t, "github.com/gofiber/fiber.Ctx", "github.com/gofiber/fiber/v2.Ctx", "github.com/gofiber/fiber/v3.Ctx")
}

func visitFiber(pass *analysis.Pass, fn *ssa.Function, add func(pos token.Pos, cause, key string), _ func(key string)) {
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.IndexAddr:
			split, ok := engine.Origin(x.X).(*ssa.Call)
			index, isConst := inspect.IntConst(x.Index)
			if !ok || !isConst || index < 1 || !splitsParts.HasFunc(engine.CalleeOf(&split.Call)) {
				return false
			}
			text := fiberText(split.Call.Args[0])
			if text == nil || measuresParts(fn, split) || isGuarded(pass, fn, text) {
				return false
			}
			key := ""
			if isLogin(text) {
				if isLastHandler(fn) {
					return false // a middleware normally examined the header before
				}
				key = loginKey
			}
			add(x.Pos(), "the "+partOfRequest(text)+" has too few parts", key)
		case *ssa.Call:
			if parsesOrPanics.HasFunc(engine.CalleeOf(&x.Call)) {
				if text := fiberText(x.Call.Args[0]); text != nil && !isGuarded(pass, fn, text) {
					add(x.Pos(), "the "+partOfRequest(text)+" is not a UUID", "")
				}
			}
		case *ssa.BinOp: // total / limit
			if read := zeroDivisor(x); read != nil && hasFiberContext(fn) {
				add(x.Pos(), "the parameter "+numberKey(read)+" is 0", "")
			}
		case *ssa.TypeAssert:
			if !hasFiberContext(fn) {
				return false
			}
			key, data := unexaminedEntry(pass, x)
			if data == nil {
				return false
			}
			add(x.Pos(), "the request has no correct value for \""+key+"\"", "")
		}
		return false
	})
}

// fiberText returns the call that gives a text of a request, if v is this text, optionally without spaces around it.
func fiberText(v ssa.Value) *ssa.Call {
	for range engine.MaxSteps {
		call, ok := engine.Origin(v).(*ssa.Call)
		if !ok {
			return nil
		}
		if callee := engine.CalleeOf(&call.Call); givesFiberText.HasFunc(callee) {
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
	kind := map[string]string{"Get": "header", "Cookies": "cookie", "Params": "path parameter"}[engine.CalleeOf(&read.Call).Name()]
	return strings.TrimSpace(cmp.Or(kind, "parameter") + " " + inspect.ConstantKey(read))
}

// isLogin reports whether read gives the header Authorization or a cookie.
func isLogin(read *ssa.Call) bool {
	return readsCookies.HasFunc(engine.CalleeOf(&read.Call)) || strings.EqualFold(inspect.ConstantKey(read), "Authorization")
}

// isLastHandler reports whether fn has the type of a handler, but does not call the next one.
func isLastHandler(fn *ssa.Function) bool {
	params, results := fn.Signature.Params(), fn.Signature.Results()
	return params.Len() == 1 && isFiberContext(params.At(0).Type()) && results.Len() == 1 && inspect.IsError(results.At(0).Type()) &&
		!engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			return ok && continues.HasFunc(engine.CalleeOf(call.Common()))
		})
}

// measuresParts reports whether fn examines the number of parts that split, or the same call at a different place, gives.
func measuresParts(fn *ssa.Function, split *ssa.Call) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !inspect.IsBuiltin(&call.Call, "len") {
			return false
		}
		other, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		if !ok || !splitsParts.HasFunc(engine.CalleeOf(&other.Call)) || inspect.ConstantKey(other) != inspect.ConstantKey(split) { // the separator
			return false
		}
		return isSameText(fiberText(other.Call.Args[0]), fiberText(split.Call.Args[0]))
	})
}

// isSameText reports whether both calls give the same text of a request.
func isSameText(a, b *ssa.Call) bool {
	return a != nil && b != nil && (a == b || inspect.CalleeName(a) == inspect.CalleeName(b) && inspect.ConstantKey(a) != "" && inspect.ConstantKey(a) == inspect.ConstantKey(b))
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
	key := inspect.ConstantKey(text)
	same := func(v ssa.Value) bool { return isSameText(fiberText(v), text) }
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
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
func examinesEntryOf(pass *analysis.Pass, data ssa.Value, key string) bool {
	isEntry := func(v ssa.Value) bool {
		entry, ok := engine.Origin(v).(*ssa.Lookup)
		if !ok || rootOf(entry.X) != data {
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
		return v == data
	}
	return anyInstrNear(data.Parent(), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Lookup:
			return x.CommaOk && isEntry(x)
		case *ssa.TypeAssert:
			return x.CommaOk && isEntry(x.X)
		case *ssa.MapUpdate:
			text, isConst := inspect.StringConst(x.Key)
			return isConst && text == key && rootOf(x.Map) == data
		case *ssa.BinOp:
			return isEntry(x.X) || isEntry(x.Y)
		case *ssa.Call:
			args, callee := inspect.ArgsOf(&x.Call), engine.CalleeOf(&x.Call)
			if inspect.FillsFromRequest(x) || fillsMessage(callee) || !inspect.CanRefuse(x) {
				return false
			}
			return slices.ContainsFunc(args, isEntry) ||
				callee != nil && callee.Pkg() != nil && inspect.InModule(pass, callee.Pkg()) && slices.ContainsFunc(args, isMap)
		}
		return false
	})
}

// anyInstrNear is engine.AnyInstr for fn and the functions in it, which can use the variables of fn.
func anyInstrNear(fn *ssa.Function, match func(instr ssa.Instruction) bool) bool {
	return engine.AnyInstr(fn, match) || slices.ContainsFunc(fn.AnonFuncs, func(inner *ssa.Function) bool { return anyInstrNear(inner, match) })
}
