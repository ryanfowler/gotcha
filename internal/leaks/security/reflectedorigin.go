package security

import (
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// originFlow follows a header of a request into a header of the answer.
var originFlow = requestFlow{
	gives: engine.NewFuncSet(map[string]string{
		"(net/http.Header)":                   "Get",
		"(*github.com/gin-gonic/gin.Context)": "GetHeader",
		"(*github.com/gofiber/fiber/v*.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Get",
	}),
	uses: func(_ *ssa.Call, name string, _ ssa.Value) bool {
		return setsHeader.Has(name) || setsFiberHeader.Has(name)
	},
}

var setsFiberHeader = engine.NewFuncSet(map[string]string{"(*github.com/gofiber/fiber/v*.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Set"})

// CheckReflectedOrigins reports the answers that permit credentials for each website:
//
//	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
//	w.Header().Set("Access-Control-Allow-Credentials", "true")
//
// The rule is silent if the code possibly examines the origin, or if the browser sends no cookie of the server with the
// requests of other sites. A server that knows its users by a header is thus correct.
func CheckReflectedOrigins(c *inspect.Checker) {
	eachCORSCredentials(c, func(fn *ssa.Function, credentials corsSetting, settings []corsSetting) {
		var origin ssa.Instruction
		for _, s := range settings {
			if s.kind != corsOther || !inspect.SameOrigin(s.target, credentials.target) {
				continue
			}
			if origin != nil || !allowsEachOrigin(s.at) || !engine.Dominates(s.at, credentials.at) && !engine.Dominates(credentials.at, s.at) {
				return
			}
			origin = s.at
		}
		if origin == nil || engine.AnyInstr(fn, checksOrigin) {
			return
		}
		finding := c.Emit(fn, report.RuleReflectedOrigin, credentials.at.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"each website can use the session of a user of this server",
			"the code permits credentials, and allows the origin of each request, so a different website can send requests with the cookies of the user and read the answers; compare the origin with a list",
			[]report.Evidence{
				{Pos: origin.Pos(), Label: "the code allows each origin here"},
				{Pos: credentials.at.Pos(), Label: "the code permits credentials here", Kind: report.StepConflict},
			})
		if finding != nil {
			finding.Unless, finding.OnlyWith = claim.SameSiteCookies, claim.CrossSiteSessions
		}
	})
}

// checksOrigin reports whether instr calls a function that possibly examines the origin of a full request, as in
// s.checkOrigin(r).
func checksOrigin(instr ssa.Instruction) bool {
	call, ok := instr.(*ssa.Call)
	if !ok || !inspect.CanRefuse(call) {
		return false
	}
	return originWords.Matches(call.Call.Value.Name()) || engine.CalleeOf(&call.Call) != nil && originWords.Matches(engine.CalleeOf(&call.Call).Name())
}

var originWords = inspect.NameWords{Contains: inspect.Words("origin cors")}

// allowsEachOrigin reports whether setting gives the origin of the request back, or has a function that accepts each origin.
func allowsEachOrigin(setting ssa.Instruction) bool {
	switch x := setting.(type) {
	case *ssa.Call:
		args := inspect.ArgsOf(&x.Call)
		source, ok := originFlow.source(args[len(args)-1], 0).(*ssa.Call)
		return ok && strings.EqualFold(inspect.ConstantKey(source), "Origin") && !originFlow.examines(source)
	case *ssa.Store:
		value := x.Val
		if converted, ok := value.(*ssa.ChangeType); ok {
			value = converted.X
		}
		if closure, ok := value.(*ssa.MakeClosure); ok {
			value = closure.Fn
		}
		accepts, ok := value.(*ssa.Function)
		if !ok || len(accepts.Blocks) == 0 {
			return false
		}
		returns := false
		for _, b := range accepts.Blocks {
			if inspect.UnreachableBlock(b) || len(b.Instrs) == 0 {
				continue
			}
			result, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			if !ok || len(result.Results) == 0 {
				continue
			}
			returns = true
			if yes, _ := inspect.BoolConstVal(engine.ReturnedValue(result, 0)); !yes {
				return false
			}
		}
		return returns
	}
	return false
}
