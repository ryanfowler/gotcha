package security

import (
	"slices"
	"strconv"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	startsLogin = engine.NewFuncSet(map[string]string{"(*golang.org/x/oauth2.Config)": "AuthCodeURL"})
	setsOption  = engine.NewFuncSet(map[string]string{"golang.org/x/oauth2": "SetAuthURLParam"})
	// bindsLogin has the parameters of the address that can connect the login to one browser, as the state does.
	bindsLogin = []string{"state", "nonce", "code_challenge"}
)

// CheckConstantStates reports a handler that starts a login with a constant state:
//
//	http.Redirect(w, r, conf.AuthCodeURL("state"), http.StatusFound)
//
// The state must connect the callback to the browser that started the login. An attacker knows a constant, and can give a
// victim the address of the callback with a code for the account of the attacker. The rule is silent for a program that
// does not start the login in a handler, because it usually runs on the computer of the person.
func CheckConstantStates(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, _ string) {
		state, ok := inspect.StringConst(declaredValue(c, call.Call.Args[1]))
		if !ok || !inHandler(fn) || bindsOtherwise(call) || isForTests(c, fn, call.Pos()) {
			return
		}
		what := "the constant state " + strconv.Quote(state)
		if state == "" {
			what = "an empty state"
		}
		c.Emit(fn, report.RuleConstantOAuthState, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"an attacker can log in a person to a different account",
			"the login starts with "+what+", so the callback cannot know if the same browser started it; use a random state for each login, keep it in a cookie, and compare it in the callback",
			[]report.Evidence{{Pos: call.Pos(), Label: "the login starts here", Kind: report.StepConflict}})
	}, startsLogin)
}

// inHandler reports whether fn, or a function that contains it, handles a request.
func inHandler(fn *ssa.Function) bool {
	for ; fn != nil; fn = fn.Parent() {
		if inspect.IsHandler(fn) {
			return true
		}
	}
	return false
}

// bindsOtherwise reports whether an option of the login possibly connects it to one browser, as PKCE does.
func bindsOtherwise(call *ssa.Call) bool {
	options, ok := inspect.VariadicArgs(&call.Call)
	return !ok || slices.ContainsFunc(options, func(option ssa.Value) bool {
		switch x := inspect.MadeFrom(option).(type) {
		case *ssa.UnOp: // oauth2.AccessTypeOffline
			global, ok := x.X.(*ssa.Global)
			return !ok || global.Pkg.Pkg.Path() != "golang.org/x/oauth2"
		case *ssa.Call:
			if !setsOption.HasFunc(engine.CalleeOf(&x.Call)) {
				return true
			}
			name, ok := inspect.StringConst(x.Call.Args[0])
			return !ok || slices.Contains(bindsLogin, name)
		}
		return true
	})
}
