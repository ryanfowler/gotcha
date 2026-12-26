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

// sendsRedirect matches the functions that send a redirect. The address is their only text argument.
var sendsRedirect = engine.NewFuncSet(map[string]string{
	"net/http": "Redirect",
	"(*github.com/gin-gonic/gin.Context) (github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context) (*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx)": "Redirect",
})

// redirectFlow follows a text of a request into the address of a redirect. It does not know the parameters of a route,
// because they normally cannot contain a slash.
var redirectFlow = requestFlow{
	gives:  pathFlow.gives,
	builds: engine.NewFuncSet(map[string]string{"strings": "TrimSpace"}),
	uses: func(_ *ssa.Call, name string, _ ssa.Value) bool {
		return sendsRedirect.Has(name) || name == "errors.New"
	},
}

// CheckRequestRedirects reports the redirects to an address that starts with a text of a request:
//
//	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
//
// The rule is silent if the code possibly examines the text, and if the text comes from the body of the request. A link
// cannot have a body.
func CheckRequestRedirects(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, _ string) {
		for _, arg := range call.Call.Args {
			if !inspect.IsString(arg.Type()) {
				continue
			}
			source := redirectFlow.source(arg, 0)
			if source == nil || joinsRedirectText(arg, 0) || redirectFlow.examines(source) ||
				isInBody(source, call) || isForTests(c, fn, call.Pos()) {
				return
			}
			c.Emit(fn, report.RuleRequestInRedirect, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a client can select each website as the target of this redirect",
				"the address of the redirect is "+requestTextName(source)+", so a link to this server can go to a different website; refuse an address that has a scheme or a host",
				[]report.Evidence{
					{Pos: source.Pos(), Label: "the text of the request comes from here"},
					{Pos: call.Pos(), Label: "the redirect goes to this address", Kind: report.StepConflict},
				})
			return
		}
	}, sendsRedirect)
}

var (
	// givesBodyText matches the functions that read only the body of a request.
	givesBodyText = engine.NewFuncSet(map[string]string{
		"(*net/http.Request)":                 "PostFormValue",
		"(*github.com/gin-gonic/gin.Context)": "PostForm DefaultPostForm GetPostForm",
	})
	// givesFormText matches the functions that read the body of a request with the method POST, and also the link.
	givesFormText = engine.NewFuncSet(map[string]string{
		"(*net/http.Request)": "FormValue",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "FormValue",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "FormValue",
	})
)

// isInBody reports whether source, a text of a request, normally comes from its body when the code sends redirect.
func isInBody(source ssa.Value, redirect *ssa.Call) bool {
	call, ok := source.(*ssa.Call)
	if !ok {
		return true // a field of a struct for the body
	}
	callee := engine.CalleeOf(&call.Call)
	return givesBodyText.HasFunc(callee) || givesFormText.HasFunc(callee) && (strings.HasSuffix(engine.Frame(redirect.Parent()).Name(), "POST") || needsPost(redirect))
}

// needsPost reports whether instr runs only for a request with the method POST.
func needsPost(instr ssa.Instruction) (needs bool) {
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if !ok || compare.Op != token.EQL && compare.Op != token.NEQ || holds != (compare.Op == token.EQL) {
			return
		}
		for _, sides := range [][2]ssa.Value{{compare.X, compare.Y}, {compare.Y, compare.X}} {
			if text, ok := inspect.StringConst(sides[1]); ok && text == "POST" && isMethod(sides[0]) {
				needs = true
			}
		}
	})
	return needs
}

// isMethod reports whether v is the method of a request, as in r.Method or strings.ToUpper(r.Method).
func isMethod(v ssa.Value) bool {
	v = engine.Origin(v)
	if call, ok := v.(*ssa.Call); ok {
		callee := engine.CalleeOf(&call.Call)
		if engine.FuncIs(callee, "strings.ToUpper") {
			return isMethod(call.Call.Args[0])
		}
		return callee != nil && callee.Name() == "Method"
	}
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	field, ok := engine.FieldVar(addr)
	return ok && field.Name() == "Method"
}

// joinsRedirectText reports whether v is possibly a text made from more than one part, also after calls in
// redirectFlow.builds such as strings.TrimSpace.
func joinsRedirectText(v ssa.Value, depth int) bool {
	if depth == inspect.MaxTextSteps {
		return false
	}
	v = engine.Origin(v)
	if joinsText(v) {
		return true
	}
	switch x := v.(type) {
	case *ssa.Phi:
		return slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return joinsRedirectText(edge, depth+1) })
	case *ssa.Call:
		args := inspect.ArgsOf(&x.Call)
		return redirectFlow.builds.HasFunc(engine.CalleeOf(&x.Call)) && len(args) > 0 && joinsRedirectText(args[0], depth+1)
	}
	return false
}
