package security

import (
	"fmt"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/leaks/textflow"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// getsAddress matches the functions that send a request, and makesRequest those that make one. The address is in their parameter url.
	getsAddress  = engine.NewFuncSet(map[string]string{"net/http (*net/http.Client)": "Get Head Post PostForm"})
	makesRequest = engine.NewFuncSet(map[string]string{"net/http": "NewRequest NewRequestWithContext"})
)

// hostSink is the start of the host in the address of a request to a different server.
var hostSink = flowSink{place: facts.InHost, origins: (*textflow.Flow).HostsOf, textOf: func(call *ssa.Call, name string) (ssa.Value, bool) {
	if !getsAddress.Has(name) && !makesRequest.Has(name) {
		return nil, false
	}
	return textNamed(call, "url"), false
}}

// CheckRequestURLs reports the requests that this server sends to a host that a client selects:
//
//	http.Get(r.FormValue("url"))
//	http.Get("http://" + c.Query("host") + "/status")
//	fetch(input.URL) // if fetch sends a request to its parameter
//
// The rule is silent if a condition on the way to the request possibly examines the host, or if the client for the request possibly
// refuses some addresses.
func CheckRequestURLs(c *inspect.Checker) {
	t := c.Pass.ResultOf[TextAnalyzer].(*textUses)
	flow := t.flow.Fork()
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, _ string) {
		t.eachOrigin(&hostSink, flow, call, func(origin textflow.Origin, place placedText) bool {
			if origin.Parameter() != textflow.NoParameter || isForTests(c, fn, call.Pos()) {
				return true
			}
			why := "the address contains " + origin.String()
			if place.inside {
				why = fmt.Sprintf("%s sends a request at %s to %s", engine.CalleeOf(&call.Call).Name(), place.at, origin.String())
			}
			c.Emit(fn, report.RuleRequestInURL, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a client can select the server that gets this request",
				why+", so a client can make this server send a request to an address in its own network; permit only known hosts, or refuse the private addresses in the function Control of a net.Dialer",
				[]report.Evidence{
					{Pos: origin.Pos(), Label: "the text of the request comes from here"},
					{Pos: call.Pos(), Label: "the server uses this address", Kind: report.StepConflict},
				})
			return false
		})
	})
}

// connectFuncs has the fields of http.Transport and net.Dialer with the functions that decide to which address a client connects.
var connectFuncs = inspect.Words("Dial DialContext DialTLS DialTLSContext Proxy Control ControlContext")

// findLimits returns the functions that make or use an HTTP client that possibly refuses some addresses, and the fields and
// the variables that have such a client. A client of a different package of the project is not known, so it is one of them.
func findLimits(pass *analysis.Pass, prog *engine.Program) map[any]bool {
	limits := make(map[any]bool)
	engine.Repeat(append(slices.Clip(prog.Funcs), prog.SSA.Pkg.Func("init")), func(fn *ssa.Function) (changed bool) {
		if limits[fn] || !engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.Store:
				setting, ok := variableAt(x.Addr).(*types.Var)
				return ok && slices.Contains(connectFuncs, setting.Name()) && connects(x.Addr.(*ssa.FieldAddr).X.Type()) && isOwnFunc(x.Val)
			case *ssa.Call:
				callee := engine.CalleeOf(&x.Call)
				return callee != nil && (limits[x.Call.StaticCallee()] || callee.Pkg() != pass.Pkg) && connects(x.Type()) &&
					(limits[x.Call.StaticCallee()] || !engine.IsStdlibPkg(callee.Pkg().Path()) && inspect.InModule(pass, callee.Pkg()))
			case *ssa.UnOp:
				return limits[variableAt(x.X)] && connects(x.Type())
			}
			return false
		}) {
			return false
		}
		limits[fn] = true
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if store, ok := instr.(*ssa.Store); ok && connects(store.Val.Type()) {
				limits[variableAt(store.Addr)] = true
			}
			return false
		})
		return true
	})
	return limits
}

var connectTypes = inspect.Words("*net/http.Client *net/http.Transport net/http.RoundTripper *net.Dialer")

// connects reports whether t, or the first of the results t, is an HTTP client or a part of one.
func connects(t types.Type) bool {
	if results, ok := t.(*types.Tuple); ok && results.Len() > 0 {
		t = results.At(0).Type()
	}
	return slices.ContainsFunc(connectTypes, func(name string) bool { return engine.TypeIs(t, name) })
}

// variableAt returns the field with the address addr, or addr itself, which is the same for each use of a variable of the package.
func variableAt(addr ssa.Value) any {
	if x, ok := addr.(*ssa.FieldAddr); ok {
		if field, ok := engine.FieldVar(x); ok {
			return field.Origin()
		}
	}
	return addr
}

// isOwnFunc reports whether v is possibly a function that is not from the standard library, as (&net.Dialer{}).DialContext is.
func isOwnFunc(v ssa.Value) bool {
	if closure, ok := v.(*ssa.MakeClosure); ok {
		if _, ok := closure.Bindings[0].(*ssa.Alloc); !ok {
			return true // possibly the method of a dialer that other code makes
		}
		v = closure.Fn
	}
	fn, ok := v.(*ssa.Function)
	return !ok && !engine.IsNilConst(v) || ok && (fn.Object() == nil || fn.Object().Pkg() == nil || !engine.IsStdlibPkg(fn.Object().Pkg().Path()))
}
