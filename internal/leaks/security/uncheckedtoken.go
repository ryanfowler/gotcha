package security

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// saysCheck matches the names of functions that decide whether they accept something, and saysToken those that are
	// about the identity of a client.
	saysCheck = inspect.NameWords{Contains: inspect.Words("validat verify verifi check require protect")}
	saysToken = inspect.NameWords{Contains: inspect.Words("token jwt auth session login")}
	// callsNext matches the methods that run the handler after a middleware.
	callsNext = inspect.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Context)": "Next",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Next",
		"(net/http.Handler) (net/http.HandlerFunc)":                                                            "ServeHTTP",
	})
)

// CheckUncheckedTokens reports the functions that must check a JSON Web Token, but ignore the result of the check:
//
//	func ValidateToken(text string) *Claims {
//		token, _ := jwt.ParseWithClaims(text, &Claims{}, key)
//		return token.Claims.(*Claims)
//	}
//
// The parser gives the claims also if the signature is wrong. Other functions can read a token that a middleware checked
// before, so the rule examines only a middleware, and a function whose name says that it checks a token.
func CheckUncheckedTokens(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !inspect.ParsesToken.Has(name) || !mustCheckToken(fn) || !givesKey(call) || usesResult(call) || checksElsewhere(fn, call) {
			return
		}
		parser := inspect.CalleeOf(&call.Call).Name()
		c.Emit(fn, report.RuleUncheckedToken, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the code accepts a token with a wrong signature",
			"the code ignores the error of "+parser+", which gives the claims also if the signature is wrong, so a client can make a token for each user; refuse the request if the error is not nil",
			[]report.Evidence{{Pos: call.Pos(), Label: "the code ignores the error of this call", Kind: report.StepConflict}})
	})
}

// mustCheckToken reports whether the purpose of fn is to check the token of a client.
func mustCheckToken(fn *ssa.Function) bool {
	frame := engine.Frame(fn)
	if saysCheck.Matches(frame.Name()) && saysToken.Matches(frame.Name()) {
		return true
	}
	// The name of the package or of the receiver can say the purpose, as in auth.Middleware.
	name := frame.Name()
	if frame.Pkg != nil {
		name = frame.Pkg.Pkg.Name() + "." + frame.RelString(frame.Pkg.Pkg)
	}
	return (saysToken.Matches(name) || saysCheck.Matches(name)) && refusesRequests(fn)
}

// refusesRequests reports whether fn is a middleware that can return without a call of the next handler. A different
// middleware only reads the data of the token.
func refusesRequests(fn *ssa.Function) bool {
	var nexts []ssa.Instruction
	inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if call, ok := instr.(*ssa.Call); ok && isNext(call) {
			nexts = append(nexts, call)
		}
		return false
	})
	return len(nexts) > 0 && inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		ret, ok := instr.(*ssa.Return)
		return ok && !inspect.UnreachableBlock(ret.Block()) &&
			!slices.ContainsFunc(nexts, func(next ssa.Instruction) bool { return inspect.CanFollow(next, ret) })
	})
}

// isNext reports whether call runs the handler after a middleware.
func isNext(call *ssa.Call) bool {
	if callee := inspect.CalleeOf(&call.Call); callee != nil {
		return callsNext.HasFunc(callee)
	}
	t := call.Call.Value.Type()
	return engine.TypeIs(t, "net/http.HandlerFunc") || engine.TypeIs(t, "github.com/labstack/echo/v4.HandlerFunc")
}

// givesKey reports whether the function for the key of call, which parses a token, can give a key. Code that wants to read
// a token without a check gives no function, or a function without a key.
func givesKey(call *ssa.Call) bool {
	key := inspect.TokenKeyFunction(call)
	if key == nil {
		return !slices.ContainsFunc(call.Call.Args, engine.IsNilConst)
	}
	return len(key.Blocks) == 0 || slices.ContainsFunc(key.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && !isNoKey(engine.ReturnedValue(ret, 0))
	})
}

// isNoKey reports whether v is nil, an empty text, or a parameter, which is the token itself.
func isNoKey(v ssa.Value) bool {
	v = inspect.MadeFrom(v)
	if convert, ok := v.(*ssa.Convert); ok {
		v = convert.X
	}
	switch x := v.(type) {
	case *ssa.Const:
		text, ok := inspect.StringConst(x)
		return x.Value == nil || ok && text == ""
	case *ssa.Slice: // []byte{}
		pointer, ok := x.X.Type().Underlying().(*types.Pointer)
		if !ok {
			return false
		}
		array, ok := pointer.Elem().Underlying().(*types.Array)
		return ok && array.Len() == 0
	case *ssa.Parameter:
		return true
	}
	return false
}

// usesResult reports whether the code uses the error of call, which parses a token, or possibly reads token.Valid.
func usesResult(call *ssa.Call) bool {
	return slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
		result, ok := ref.(*ssa.Extract)
		if !ok {
			return true
		}
		return slices.ContainsFunc(*result.Referrers(), func(ref ssa.Instruction) bool {
			switch x := ref.(type) {
			case *ssa.DebugRef:
				return false
			case *ssa.BinOp: // token == nil
				return result.Index == 1
			case *ssa.FieldAddr:
				field, ok := engine.FieldVar(x)
				return !ok || field.Name() == "Valid"
			}
			return true
		})
	})
}

// checksElsewhere reports whether fn has a different call that possibly checks the token: a parser, a function whose name
// says it, or a function that gets the same text and gives an error.
func checksElsewhere(fn *ssa.Function, call *ssa.Call) bool {
	texts := textsOf(call)
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		other, ok := instr.(*ssa.Call)
		if !ok || other == call {
			return false
		}
		callee := inspect.CalleeOf(&other.Call)
		if inspect.ParsesToken.HasFunc(callee) {
			return usesResult(other)
		}
		if callee != nil && saysCheck.Matches(callee.Name()) && saysToken.Matches(callee.Name()) {
			return true
		}
		results := other.Call.Signature().Results()
		return results.Len() > 0 && inspect.IsError(results.At(results.Len()-1).Type()) &&
			slices.ContainsFunc(textsOf(other), func(text ssa.Value) bool { return slices.Contains(texts, text) })
	})
}

// textsOf returns the arguments of call that are strings and not constants.
func textsOf(call *ssa.Call) (texts []ssa.Value) {
	for _, arg := range call.Call.Args {
		if inspect.IsString(arg.Type()) && !inspect.IsConst(arg) {
			texts = append(texts, engine.Origin(arg))
		}
	}
	return texts
}
