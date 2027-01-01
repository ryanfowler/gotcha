package security

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	setsRequestHeader = engine.NewFuncSet(map[string]string{"(net/http.Header)": "Set Add"})
	setsPassword      = engine.NewFuncSet(map[string]string{"(*net/http.Request)": "SetBasicAuth"})
	copiesRequest     = engine.NewFuncSet(map[string]string{"(*net/http.Request)": "Clone WithContext"})
	namesCopy         = inspect.NameWords{Contains: inspect.Words("clone copy")}
	namesTokenHeader  = inspect.NameWords{Is: inspect.Words("Authorization Private-Token Job-Token X-Api-Key X-Auth-Token X-Access-Token")}
)

// CheckTokenHosts reports the tokens that the server of an attacker can get, because its address passes a check:
//
//	req, err := http.NewRequest("GET", url, nil)
//	...
//	if strings.Contains(url, "github.com") { // also for https://evil.example/github.com
//		req.Header.Set("Authorization", "Bearer "+token)
//	}
//
// The rule runs the function with different addresses, as CheckHostChecks does. The address is a parameter of the function,
// or the field URL of the request.
func CheckTokenHosts(c *inspect.Checker) {
	var lists map[*ssa.Global]*textList
	examined := make(map[*ssa.Function]bool)
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, _ string) {
		if examined[fn] || !addsToken(call) || isForTests(c, fn, call.Pos()) {
			return
		}
		examined[fn] = true
		if lists == nil {
			lists = constantLists(c.FuncsAndInit())
		}
		examine := func(param *ssa.Parameter) bool {
			var token *ssa.Call
			permits := func(address string, visit func(*ssa.Call, []any)) (p permission) {
				token, p.complete = tokenFor(fn, param, address, lists, visit)
				p.given = token != nil
				return p
			}
			for _, part := range comparedParts(otherAddresses, permits) {
				for _, address := range part.hostileAddresses() {
					if !permits(address, nil).given {
						continue
					}
					if param != nil && hasConstantHost(c, param, 0) || hasConstantHost(c, requestWith(token), 0) {
						return false
					}
					reportTokenHost(c, part, token, address)
					return true
				}
			}
			return false
		}
		if examine(nil) {
			return
		}
		for _, param := range fn.Params {
			if inspect.IsString(param.Type()) && examine(param) {
				return
			}
		}
	}, setsRequestHeader, setsPassword)
}

// addsToken reports whether call adds a token or a password, which is not constant, to a request.
func addsToken(call *ssa.Call) bool {
	if setsPassword.HasFunc(engine.CalleeOf(&call.Call)) {
		return true
	}
	if !setsRequestHeader.HasFunc(engine.CalleeOf(&call.Call)) {
		return false
	}
	args := inspect.ArgsOf(&call.Call)
	_, constant := inspect.StringConst(args[len(args)-1])
	return !constant && namesTokenHeader.Matches(inspect.ConstantKey(call)) && requestWith(call) != nil
}

// requestWith returns the request to which call adds a token, or nil if it is not known.
func requestWith(call *ssa.Call) ssa.Value {
	object := call.Call.Args[0]
	if setsPassword.HasFunc(engine.CalleeOf(&call.Call)) {
		return engine.Origin(object)
	}
	if load, ok := engine.Origin(object).(*ssa.UnOp); ok {
		if field, ok := load.X.(*ssa.FieldAddr); ok && engine.TypeIs(field.X.Type(), "*net/http.Request") {
			return engine.Origin(field.X)
		}
	}
	return nil
}

// tokenFor runs fn, and returns the call that adds a token to a request for address, or nil if there is none. The address is
// the value of param, or of the field URL of each request if param is nil. complete reports whether the run examined all
// paths.
func tokenFor(fn *ssa.Function, param *ssa.Parameter, address string, lists map[*ssa.Global]*textList, visit func(*ssa.Call, []any)) (token *ssa.Call, complete bool) {
	origin := originOf(address)
	var requests []ssa.Value // the requests for the address
	// A request that fn gets is probably for the same address, but only if fn makes no request.
	makes := engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && givesRequest(call) && !copiesRequest.HasFunc(engine.CalleeOf(&call.Call))
	})
	run := &textRun{steps: maxRunSteps, lists: lists, visit: func(call *ssa.Call, args []any) {
		if visit != nil {
			visit(call, args)
		}
		if param != nil && origin != "" && givesRequest(call) && slices.ContainsFunc(args, func(arg any) bool {
			text, ok := arg.(string)
			return ok && originOf(text) == origin
		}) {
			requests = append(requests, call)
		}
		if token == nil && addsToken(call) {
			request := firstRequest(requestWith(call))
			_, given := request.(*ssa.Parameter)
			if slices.Contains(requests, request) || param != nil && given && !makes {
				token = call
			}
		}
	}}
	run.give = func(call *ssa.Call, _ []any) (any, bool) {
		return []any{unknown{}, nilValue{}}, makesRequest.HasFunc(engine.CalleeOf(&call.Call))
	}
	args := make([]any, len(fn.Params))
	for i, p := range fn.Params {
		args[i] = unknown{}
		if p == param {
			args[i] = address
		}
	}
	if param == nil {
		run.read = func(v ssa.Value) (any, bool) {
			field, object := readField(v)
			if field == nil || field.Name() != "URL" || !engine.TypeIs(object.Type(), "*net/http.Request") {
				return nil, false
			}
			requests = append(requests, firstRequest(object))
			link, err := url.Parse(address)
			return link, err == nil
		}
	}
	run.call(fn, args, 0)
	return token, run.complete()
}

// givesRequest reports whether call returns a request.
func givesRequest(call *ssa.Call) bool {
	results := call.Call.Signature().Results()
	return results.Len() > 0 && engine.TypeIs(results.At(0).Type(), "*net/http.Request")
}

// firstRequest returns the request that request is a copy of, as in req.Clone(ctx). For a new request, it returns the call
// that makes it.
func firstRequest(request ssa.Value) ssa.Value {
	for range 8 {
		request = engine.Origin(request)
		call := resultOf(request)
		if call == nil || !givesRequest(call) {
			return request
		}
		original := slices.IndexFunc(call.Call.Args, func(arg ssa.Value) bool { return engine.TypeIs(arg.Type(), "*net/http.Request") })
		callee := engine.CalleeOf(&call.Call) // nil for a function in a variable
		if original < 0 || callee == nil || !copiesRequest.HasFunc(callee) && !namesCopy.Matches(callee.Name()) {
			return call
		}
		request = call.Call.Args[original]
	}
	return request
}

// addressFlow finds the texts of a request in the address of a different request. It does not know the parameters of a
// route, which normally cannot contain a slash and are thus not a full address.
var addressFlow = requestFlow{
	gives:  pathFlow.gives,
	builds: engine.NewFuncSet(map[string]string{"strings": "TrimSpace TrimRight TrimSuffix", "fmt": "Sprintf"}),
}

// hasConstantHost reports whether v, an address or a request, surely has a host that the program selects.
func hasConstantHost(c *inspect.Checker, v ssa.Value, depth int) bool {
	if v == nil || depth == 4 {
		return false
	}
	v = firstRequest(v)
	if inspect.IsString(v.Type()) {
		text := addressFlow.render(v, new([]ssa.Value))
		if end := strings.IndexAny(text, clientText+otherText); end >= 0 {
			text = text[:end]
		}
		if _, rest, ok := strings.Cut(text, "://"); ok && strings.Contains(rest, "/") {
			return true
		}
	}
	switch x := v.(type) {
	case *ssa.Extract, *ssa.Call:
		call := resultOf(v)
		if call == nil || !makesRequest.HasFunc(engine.CalleeOf(&call.Call)) {
			return false
		}
		texts := slices.DeleteFunc(slices.Clone(call.Call.Args), func(arg ssa.Value) bool { return !inspect.IsString(arg.Type()) })
		return len(texts) == 2 && hasConstantHost(c, texts[1], depth+1)
	case *ssa.Phi:
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return edge == v || !hasConstantHost(c, edge, depth+1) })
	case *ssa.Parameter:
		index := slices.Index(x.Parent().Params, x)
		uses := c.FindCallers()[x.Parent()]
		return len(uses) > 0 && !slices.ContainsFunc(uses, func(use ssa.Instruction) bool {
			call, ok := use.(ssa.CallInstruction)
			return !ok || call.Common().StaticCallee() != x.Parent() || !hasConstantHost(c, call.Common().Args[index], depth+1)
		})
	}
	return false
}

func reportTokenHost(c *inspect.Checker, part hostPart, token *ssa.Call, address string) {
	fn := part.call.Parent()
	c.Emit(fn, report.RuleTokenForWrongHost, part.call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the server of an attacker can get this token",
		fmt.Sprintf("strings.%s with %q accepts the address %s, and %s, so a different server gets the token; compare the complete host of the address", part.kind, part.text, address, part.whyAddress(address)),
		[]report.Evidence{
			{Pos: part.call.Pos(), Label: "the check accepts " + address},
			{Pos: token.Pos(), Label: "the code adds the token here", Kind: report.StepConflict},
		})
}
