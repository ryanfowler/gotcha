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
	// saysBlocked matches the names of functions that look for a token in a list of blocked tokens. They do not examine the
	// signature.
	saysBlocked = inspect.NameWords{Contains: inspect.Words("black block deny denied revok")}
	// callsNext matches the methods that run the handler after a middleware.
	callsNext = engine.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Context)": "Next",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Next",
		"(net/http.Handler) (net/http.HandlerFunc)":                                                            "ServeHTTP",
	})
)

// stopsNext matches the methods of gin that stop the handlers after a middleware.
var stopsNext = engine.NewFuncSet(map[string]string{
	"(*github.com/gin-gonic/gin.Context)": "Abort AbortWithStatus AbortWithStatusJSON AbortWithError",
})

// CheckUncheckedTokens reports the functions that must check a JSON Web Token, but ignore the result of the check:
//
//	func ValidateToken(text string) *Claims {
//		token, _ := jwt.ParseWithClaims(text, &Claims{}, key)
//		return token.Claims.(*Claims)
//	}
//
// The parser gives the claims also if the signature is wrong. Other functions can read a token that a middleware checked
// before, so the rule examines only a middleware that can refuse the request. A function whose name says that it checks a token is
// a guess.
func CheckUncheckedTokens(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, _ string) {
		refuses := refusesAfter(call)
		if !refuses && !saysTokenCheck(fn) || c.HelpsTestsAt(call.Pos()) || !givesKey(call) || usesResult(call) || checksElsewhere(fn, call) {
			return
		}
		parser := engine.CalleeOf(&call.Call).Name()
		f := c.Emit(fn, report.RuleUncheckedToken, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the code accepts a token with a wrong signature",
			"the code ignores the error of "+parser+", which gives the claims also if the signature is wrong, so a client can make a token for any user; reject the token if the error is not nil",
			[]report.Evidence{{Pos: call.Pos(), Label: "the code ignores the error of this call", Kind: report.StepConflict}})
		if !refuses {
			f.Guess(engine.Frame(fn).Name())
		}
	}, inspect.ParsesToken)
}

// saysTokenCheck reports whether the name of fn says that it checks the token of a client.
func saysTokenCheck(fn *ssa.Function) bool {
	name := engine.Frame(fn).Name()
	return saysCheck.Matches(name) && saysToken.Matches(name)
}

// refusesAfter reports whether parse is in a middleware that stops the next handler if the token does not have the correct
// data. A different middleware only reads the data, and stops the request for a different reason.
func refusesAfter(parse *ssa.Call) bool {
	fn := parse.Parent()
	var nexts []ssa.Instruction
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if call, ok := instr.(*ssa.Call); ok && isNext(call) {
			nexts = append(nexts, call)
		}
		return false
	})
	if len(nexts) == 0 {
		return false
	}
	if len(parse.Call.Args) == 2 && !slices.ContainsFunc(*parse.Referrers(), func(ref ssa.Instruction) bool { _, ok := ref.(*ssa.DebugRef); return !ok }) {
		return true // the check is the only purpose of the call
	}
	data := []ssa.Value{parse}
	for _, arg := range parse.Call.Args {
		if types.IsInterface(arg.Type()) {
			data = append(data, inspect.MadeFrom(arg)) // the parser stores the claims there
		}
	}
	continues := func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(nexts, func(next ssa.Instruction) bool {
			return b.Instrs[0] == next || inspect.CanFollow(b.Instrs[0], next)
		})
	}
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		return ok && inspect.CanFollow(parse, branch) && inspect.DependsOn(branch.Cond, func(part ssa.Value) bool { return slices.Contains(data, part) }) &&
			continues(b.Succs[0]) != continues(b.Succs[1])
	})
}

// isNext reports whether call runs the handler after a middleware.
func isNext(call *ssa.Call) bool {
	if callee := engine.CalleeOf(&call.Call); callee != nil {
		return callsNext.HasFunc(callee)
	}
	t := call.Call.Value.Type()
	return engine.TypeIs(t, "net/http.HandlerFunc") || engine.TypeIs(t, "github.com/labstack/echo/v4.HandlerFunc") ||
		engine.TypeIs(t, "github.com/labstack/echo/v5.HandlerFunc")
}

// givesKey reports whether the function for the key of call, which parses a token, can give a key. Code that wants to read
// a token without a check gives no function, or a function without a key.
func givesKey(call *ssa.Call) bool {
	key := inspect.TokenKeyFunction(call)
	if key == nil {
		return !slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
			_, isFunc := arg.Type().Underlying().(*types.Signature)
			return isFunc && engine.IsNilConst(arg)
		})
	}
	return len(key.Blocks) == 0 || slices.ContainsFunc(key.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && !isNoKey(key, engine.ReturnedValue(ret, 0))
	})
}

// isNoKey reports whether v, a result of the function key, is nil, an empty text, or the token itself.
func isNoKey(key *ssa.Function, v ssa.Value) bool {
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
		return x.Parent() == key
	}
	return false
}

// usesResult reports whether the code uses the error of call, which parses a token, or possibly reads token.Valid or the
// signature.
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
				return !ok || field.Name() != "Claims" && field.Name() != "Header"
			}
			return true
		})
	})
}

// checksElsewhere reports whether fn has a different call that possibly checks the token: a parser, a function whose name
// says it, or a function that gets the same text and gives an error that the code uses.
func checksElsewhere(fn *ssa.Function, call *ssa.Call) bool {
	texts := textsOf(call)
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		other, ok := instr.(*ssa.Call)
		if !ok || other == call {
			return false
		}
		callee := engine.CalleeOf(&other.Call)
		if inspect.ParsesToken.HasFunc(callee) {
			return usesResult(other)
		}
		if callee != nil && saysCheck.Matches(callee.Name()) && saysToken.Matches(callee.Name()) {
			return true
		}
		return usesError(other) && (callee == nil || !saysBlocked.Matches(callee.Name())) &&
			slices.ContainsFunc(textsOf(other), func(text ssa.Value) bool { return slices.Contains(texts, text) })
	})
}

// usesError reports whether the code uses the error of call.
func usesError(call *ssa.Call) bool {
	if inspect.IsError(call.Type()) {
		return len(*call.Referrers()) > 0
	}
	return slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
		result, ok := ref.(*ssa.Extract)
		return ok && inspect.IsError(result.Type()) && len(*result.Referrers()) > 0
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
