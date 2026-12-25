package security

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// personCookies has the names of cookies that tell who a person is, and roleCookies the names of cookies that tell the
	// rights of a person, in small letters and without separators.
	personCookies = inspect.Words("userid uid user username email useremail accountid customerid adminid")
	roleCookies   = inspect.Words("role userrole isadmin admin")
	// parsesNumber matches the functions that change a text to a number and thus keep its meaning.
	parsesNumber = engine.NewFuncSet(map[string]string{"strconv": "Atoi ParseInt ParseUint", "strings": "TrimSpace"})
	// keepsPerson matches the functions with which a middleware tells the next handlers who the person is.
	keepsPerson = engine.NewFuncSet(map[string]string{
		"context":                             "WithValue",
		"(*github.com/gin-gonic/gin.Context)": "Set",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "Set",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Locals",
	})
	// namesFind matches the names of functions of the program that find a person or the data of a person.
	namesFind = inspect.NameWords{Contains: inspect.Words("byid byuserid byuser byemail byusername getuser finduser loaduser")}
	// namesProof matches the names of functions and cookies that prove who a person is.
	namesProof = inspect.NameWords{Contains: inspect.Words("session token jwt decrypt hmac signature unsign sid")}
)

// CheckPlainCookies reports a server that believes a cookie without a proof:
//
//	cookie, _ := r.Cookie("user_id")
//	db.QueryRow("SELECT name FROM users WHERE id = ?", cookie.Value)
//
// A client can change the cookie to the ID of a different person. The rule is silent if the package also examines a session,
// a token, or a signature.
func CheckPlainCookies(c *inspect.Checker) {
	proof := false
	c.EachNamedCall(func(_ *ssa.Function, call *ssa.Call, name string) {
		callee := inspect.CalleeOf(&call.Call)
		proof = proof || callee != nil && namesProof.Matches(callee.Name()) || readsCookie.Has(name) && namesProof.Matches(constantKey(call))
	})
	if proof {
		return
	}
	reported := make(map[*ssa.Call]bool)
	emit := func(fn *ssa.Function, read *ssa.Call, at token.Pos, what string) {
		if read == nil || reported[read] || isForTests(c, fn, at) {
			return
		}
		reported[read] = true
		c.Emit(fn, report.RulePlainCookie, at, engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client can use the account of a different person",
			"the server "+what+" the cookie "+constantKey(read)+" and has no proof that the value is correct, so a client can change it; store a random session ID in the cookie, or sign the value",
			[]report.Evidence{
				{Pos: read.Pos(), Label: "the client gives this cookie"},
				{Pos: at, Label: "the server believes the value here", Kind: report.StepConflict},
			})
	}
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if x.Op == token.EQL || x.Op == token.NEQ {
					emit(fn, comparedRole(x), x.Pos(), "gives rights to a person with")
				}
			case *ssa.Call:
				callee := inspect.CalleeOf(&x.Call)
				if callee == nil || !findsRows.HasFunc(callee) && !getsSQL.HasFunc(callee) && !keepsPerson.HasFunc(callee) &&
					!(namesFind.Matches(callee.Name()) && callee.Pkg() != nil && inspect.InModule(c.Pass, callee.Pkg())) {
					return false
				}
				for _, arg := range inspect.ArgsOf(&x.Call) {
					emit(fn, cookieIn(arg, personCookies, 0), x.Pos(), "identifies a person with")
				}
			}
			return false
		})
	}
}

// comparedRole returns the call that reads a cookie with rights, if x compares its value with a constant such as "admin".
func comparedRole(x *ssa.BinOp) *ssa.Call {
	for _, sides := range [][2]ssa.Value{{x.X, x.Y}, {x.Y, x.X}} {
		if text, ok := inspect.StringConst(sides[1]); ok && text != "" {
			return cookieIn(sides[0], roleCookies, 0)
		}
	}
	return nil
}

// cookieIn returns the call that reads a cookie with one of the names, if v is the value of this cookie, or the number in it.
// v can also be the result of a function of the same package, such as currentUserID(r). depth is the number of such functions
// around v.
func cookieIn(v ssa.Value, names []string, depth int) *ssa.Call {
	for range engine.MaxSteps {
		v = engine.Origin(inspect.Unconverted(inspect.MadeFrom(v)))
		if load, ok := v.(*ssa.UnOp); ok {
			addr, ok := load.X.(*ssa.FieldAddr)
			if !ok || !inspect.PointsTo(addr.X.Type(), "net/http.Cookie") {
				return nil
			}
			if field, ok := engine.FieldVar(addr); !ok || field.Name() != "Value" {
				return nil
			}
			v = engine.Origin(addr.X)
		}
		result := 0
		if pair, ok := v.(*ssa.Extract); ok {
			v, result = pair.Tuple, pair.Index
		}
		call, ok := v.(*ssa.Call)
		if !ok {
			return nil
		}
		if parsesNumber.HasFunc(inspect.CalleeOf(&call.Call)) {
			v = call.Call.Args[0]
			continue
		}
		name := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(constantKey(call)))
		if readsCookie.Has(inspect.CalleeName(call)) {
			if result == 0 && slices.Contains(names, name) && !makesCookie(call.Parent()) {
				return call
			}
			return nil
		}
		return returnedCookie(call, result, names, depth+1)
	}
	return nil
}

// returnedCookie is cookieIn for a result of the function that call uses, if it is a function of the same package.
func returnedCookie(call *ssa.Call, result int, names []string, depth int) (read *ssa.Call) {
	callee := call.Call.StaticCallee()
	if callee == nil || callee.Pkg != call.Parent().Pkg || depth > 2 {
		return nil
	}
	inspect.AnyInstr(callee, func(instr ssa.Instruction) bool {
		if ret, ok := instr.(*ssa.Return); ok && result < len(ret.Results) {
			read = cookieIn(engine.ReturnedValue(ret, result), names, depth)
		}
		return read != nil
	})
	return read
}

// makesCookie reports whether fn sends a cookie to the client. A function that reads a cookie and also makes it normally
// gives a random name to a visitor without an account.
func makesCookie(fn *ssa.Function) bool {
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		callee := inspect.CalleeOf(&call.Call)
		return callee != nil && (sendsCookie(callee) || sendsFiberCookie.HasFunc(callee) || callee.Name() == "SetCookie")
	})
}
