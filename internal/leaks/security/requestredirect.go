package security

import (
	"slices"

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
// The rule is silent if the code possibly examines the text.
func CheckRequestRedirects(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if !sendsRedirect.Has(name) {
			return
		}
		for _, arg := range call.Call.Args {
			if !inspect.IsString(arg.Type()) {
				continue
			}
			source := redirectFlow.source(arg, 0)
			if source == nil || joinsRedirectText(arg, 0) || redirectFlow.examines(source) {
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
	})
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
		return redirectFlow.builds.HasFunc(inspect.CalleeOf(&x.Call)) && len(args) > 0 && joinsRedirectText(args[0], depth+1)
	}
	return false
}
