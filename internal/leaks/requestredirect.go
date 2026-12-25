package leaks

import (
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// sendsRedirect matches the functions that send a redirect. The address is their only text argument.
var sendsRedirect = newFuncSet(map[string]string{
	"net/http": "Redirect",
	"(*github.com/gin-gonic/gin.Context) (github.com/labstack/echo/v*.Context) (*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx)": "Redirect",
})

// redirectFlow follows a text of a request into the address of a redirect. It does not know the parameters of a route,
// because they normally cannot contain a slash.
var redirectFlow = requestFlow{
	gives:  pathFlow.gives,
	builds: newFuncSet(map[string]string{"strings": "TrimSpace"}),
	uses: func(_ *ssa.Call, name string) bool {
		return sendsRedirect.has(name) || name == "errors.New"
	},
}

// checkRequestRedirects reports the redirects to an address that starts with a text of a request:
//
//	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
//
// The rule is silent if the code possibly examines the text.
func (c *checker) checkRequestRedirects() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !sendsRedirect.has(name) {
			return
		}
		for _, arg := range call.Call.Args {
			if !isString(arg.Type()) {
				continue
			}
			source := redirectFlow.source(arg, 0)
			if source == nil || joinsRedirectText(arg) || redirectFlow.examines(source) {
				return
			}
			c.emit(fn, report.RuleRequestInRedirect, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
				"a client can select each website as the target of this redirect",
				"the address of the redirect is "+requestTextName(source)+", so a link to this server can go to a different website; refuse an address that has a scheme or a host",
				[]report.Evidence{
					{Pos: source.Pos(), Label: "the text of the request comes from here"},
					{Pos: call.Pos(), Label: "the redirect goes to this address", Kind: report.StepConflict},
				})
			return
		}
	})
}

// joinsRedirectText reports whether v is a text made from more than one part, also after calls in redirectFlow.builds
// such as strings.TrimSpace.
func joinsRedirectText(v ssa.Value) bool {
	for range maxTextSteps {
		v = engine.Origin(v)
		if joinsText(v) {
			return true
		}
		call, ok := v.(*ssa.Call)
		if !ok || !redirectFlow.builds.hasFunc(calleeOf(&call.Call)) {
			return false
		}
		args := argsOf(&call.Call)
		if len(args) == 0 {
			return false
		}
		v = args[0]
	}
	return false
}
