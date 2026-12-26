package security

import (
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// getsAddress matches the functions that send a request, and whose first text argument is the address.
	getsAddress = engine.NewFuncSet(map[string]string{"net/http (*net/http.Client)": "Get Head Post PostForm"})
	// makesRequest matches the functions that make a request. Their second text argument is the address, after the method.
	makesRequest = engine.NewFuncSet(map[string]string{"net/http": "NewRequest NewRequestWithContext"})
)

// addressFlow follows a text of a request into the address of a different request. It does not know the parameters of a
// route, which normally cannot contain a slash and are thus not a full address.
var addressFlow = requestFlow{
	gives:  pathFlow.gives,
	builds: engine.NewFuncSet(map[string]string{"strings": "TrimSpace TrimRight TrimSuffix", "fmt": "Sprintf"}),
	uses: func(_ *ssa.Call, name string, _ ssa.Value) bool {
		return getsAddress.Has(name) || makesRequest.Has(name) || name == "errors.New"
	},
}

// CheckRequestURLs reports the requests that this server sends to a host that a client selects:
//
//	http.Get(r.FormValue("url"))
//	http.Get("http://" + c.Query("host") + "/status")
//
// The rule is silent if the code possibly examines the text.
func CheckRequestURLs(c *inspect.Checker) {
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, name string) {
		index := 0
		if makesRequest.Has(name) {
			index = 1
		}
		var texts []ssa.Value
		for _, arg := range call.Call.Args {
			if inspect.IsString(arg.Type()) {
				texts = append(texts, arg)
			}
		}
		if len(texts) <= index {
			return
		}
		var sources []ssa.Value
		if !selectsHost(addressFlow.render(texts[index], &sources)) || len(sources) == 0 || addressFlow.examines(sources[0]) || isForTests(c, fn, call.Pos()) {
			return
		}
		c.Emit(fn, report.RuleRequestInURL, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client can select the server that gets this request",
			"the address contains "+requestTextName(sources[0])+", so a client can make this server send a request to an address in its own network; permit only known hosts, or refuse the private addresses in the function Control of a net.Dialer",
			[]report.Evidence{
				{Pos: sources[0].Pos(), Label: "the text of the request comes from here"},
				{Pos: call.Pos(), Label: "the server uses this address", Kind: report.StepConflict},
			})
	}, makesRequest, getsAddress)
}

// selectsHost reports whether a text of a request is at the start of the host in address, which is a result of render.
func selectsHost(address string) bool {
	host, hasScheme := strings.CutPrefix(address, "http://")
	if !hasScheme {
		host = strings.TrimPrefix(address, "https://")
	}
	return strings.HasPrefix(host, clientText)
}
