package security

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// namesLoginCookie matches the names of cookies with which a person stays logged in.
	namesLoginCookie = inspect.NameWords{Contains: inspect.Words("token jwt session auth")}
	// namesOpenCookie matches the names of cookies that a script in the page must read.
	namesOpenCookie = inspect.NameWords{Contains: inspect.Words("csrf xsrf")}
	// readsCookie matches the methods that read the cookie with a given name from a request.
	readsCookie = engine.NewFuncSet(map[string]string{
		"(*net/http.Request) (*github.com/gin-gonic/gin.Context) (github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "Cookie",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)":                                 "Cookies",
	})
	// sendsFiberCookie matches the methods of fiber that send a cookie.
	sendsFiberCookie = engine.NewFuncSet(map[string]string{
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Cookie",
	})
)

// CheckReadableCookies reports the cookies for a login that a script in the page can read:
//
//	c.SetCookie("token", token, 3600, "/", "", true, false)
//	...
//	token, err := c.Cookie("token")
//
// The rule needs the code that reads the cookie on the server. Without it, a script of the page possibly reads the token
// and sends it in a header.
func CheckReadableCookies(c *inspect.Checker) {
	reads := make(map[string]*ssa.Call)
	c.EachNamedCall(func(_ *ssa.Function, call *ssa.Call, name string) {
		if args := argsAfterReceiver(call); readsCookie.Has(name) && len(args) > 0 {
			if cookie := constantText(args[0]); reads[cookie] == nil {
				reads[cookie] = call
			}
		}
	})
	if len(reads) == 0 {
		return
	}
	reported := make(map[string]bool)
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, _ string) {
		cookie := readableCookie(c, call)
		read := reads[cookie]
		if read == nil || reported[cookie] || !namesLoginCookie.Matches(cookie) || namesOpenCookie.Matches(cookie) || isForTests(c, fn, call.Pos()) {
			return
		}
		reported[cookie] = true
		c.Emit(fn, report.RuleReadableCookie, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"each script in the page can read the login of a person",
			"the cookie "+cookie+" does not have HttpOnly, so each script in the page can read it and send it to an attacker; the server reads this cookie itself, so set HttpOnly to true, and also remove the cookie on the server",
			[]report.Evidence{
				{Pos: read.Pos(), Label: "the server reads the cookie here"},
				{Pos: call.Pos(), Label: "the code sends the cookie without HttpOnly here", Kind: report.StepConflict},
			})
	})
}

// readableCookie returns the name of the cookie that call sends, if a script can read it, or "". The cookie has a value,
// so that call does not remove it.
func readableCookie(c *inspect.Checker, call *ssa.Call) string {
	callee := inspect.CalleeOf(&call.Call)
	if callee == nil {
		return ""
	}
	if args := call.Call.Args; c.FullName(callee) == ginSetCookie && len(args) == 8 {
		if only, known := inspect.BoolConstVal(args[7]); only || !known || inspect.IsConst(args[2]) {
			return ""
		}
		return constantText(args[1])
	}
	if !sendsCookie(callee) && !sendsFiberCookie.HasFunc(callee) {
		return ""
	}
	made, ok := engine.Origin(call.Call.Args[len(call.Call.Args)-1]).(*ssa.Alloc)
	if !ok || !inspect.PointsTo(made.Type(), "net/http.Cookie", "github.com/gofiber/fiber.Cookie", "github.com/gofiber/fiber/v2.Cookie", "github.com/gofiber/fiber/v3.Cookie") {
		return ""
	}
	name, hasValue := "", false
	for _, ref := range *made.Referrers() {
		field, ok := ref.(*ssa.FieldAddr)
		if !ok {
			if _, debug := ref.(*ssa.DebugRef); debug || ref == ssa.Instruction(call) {
				continue
			}
			return "" // different code can change the cookie
		}
		variable, ok := engine.FieldVar(field)
		if !ok {
			return ""
		}
		values := inspect.StoredIn(field)
		switch {
		case strings.EqualFold(variable.Name(), "HttpOnly"):
			if slices.ContainsFunc(values, func(v ssa.Value) bool { only, known := inspect.BoolConstVal(v); return only || !known }) {
				return ""
			}
		case variable.Name() == "Name" && len(values) == 1:
			name = constantText(values[0])
		case variable.Name() == "Value":
			hasValue = slices.ContainsFunc(values, func(v ssa.Value) bool { return !inspect.IsConst(v) })
		}
	}
	if !hasValue {
		return ""
	}
	return name
}
