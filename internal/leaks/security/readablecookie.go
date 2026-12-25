package security

import (
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// namesLoginCookie matches the names of cookies with which a person stays logged in.
	namesLoginCookie = inspect.NameWords{Contains: inspect.Words("token jwt session auth")}
	// namesOpenCookie matches the names of cookies that a script in the page must read, or that do not log a person in.
	namesOpenCookie = inspect.NameWords{Contains: inspect.Words("csrf xsrf state theme locale lang flash captcha provider error redirect page device"), Ends: inspect.Words("author")}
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
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		args := argsAfterReceiver(call)
		if !readsCookie.Has(name) || len(args) == 0 || isForTests(c, fn, call.Pos()) {
			return
		}
		if cookie := constantText(args[0]); cookie != "" && reads[cookie] == nil {
			reads[cookie] = call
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
		if age, known := inspect.IntConst(args[3]); known && age < 0 {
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
	var cookie sentCookie
	if !cookie.examine(made, call) || !cookie.hasValue {
		return ""
	}
	return cookie.name
}

// A sentCookie is the result of the examination of a variable with a cookie that a script can read.
type sentCookie struct {
	name     string
	hasValue bool // the value is not a constant
}

// examine adds the fields of made, the cookie that call sends. It returns false if the cookie has HttpOnly, if the code
// removes the cookie, or if different code can change the cookie.
func (k *sentCookie) examine(made *ssa.Alloc, call *ssa.Call) bool {
	for _, ref := range *made.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.FieldAddr:
			if !k.examineField(x) {
				return false
			}
		case *ssa.Store:
			literal := inspect.CopiedLiteral(x)
			if x.Addr != made || literal == nil || !k.examine(literal, nil) {
				return false
			}
		case *ssa.UnOp:
			if made.Comment != "complit" {
				return false
			}
		default:
			if ref != ssa.Instruction(call) {
				return false
			}
		}
	}
	return true
}

// examineField adds the values that the code stores in one field. Its result is the same as the result of examine.
func (k *sentCookie) examineField(addr *ssa.FieldAddr) bool {
	field, ok := engine.FieldVar(addr)
	if !ok {
		return false
	}
	for _, use := range *addr.Referrers() {
		store, ok := use.(*ssa.Store)
		if !ok {
			switch use.(type) {
			case *ssa.UnOp, *ssa.DebugRef:
				continue
			}
			return false // different code gets the address of the field
		}
		switch field.Name() {
		case "HttpOnly", "HTTPOnly":
			if only, known := inspect.BoolConstVal(store.Val); only || !known {
				return false
			}
		case "MaxAge":
			if age, known := inspect.IntConst(store.Val); known && age < 0 {
				return false
			}
		case "Name":
			if k.name != "" {
				return false
			}
			k.name = constantText(store.Val)
		case "Value":
			k.hasValue = k.hasValue || !inspect.IsConst(store.Val)
		}
	}
	return true
}
