package inspect

import (
	"cmp"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// This file tells how sure it is that the response of a call keeps a connection until the code closes its body.

// The conditions that the code of a request does not always show.
const (
	doubtMethod  = "The method of the request is not HEAD: the response to such a request has no body."
	doubtClient  = "The client sends the request over the network, and has no time limit."
	doubtLimit   = "The program sends many requests before the time limit of the client ends: this limit closes each connection."
	doubtContext = "The context of the request does not end soon after the function returns."
	doubtLoop    = "The loop sends many requests: their contexts end only when the function returns."
	doubtTarget  = "The server still gives a response after the code possibly changes the address of the request."
	doubtRead    = "The code does not read the body to its end: a complete read also releases the connection."
)

// InspectConnection adds the ends of the context of the request to a, the acquisition of an HTTP response: this end closes the connection. The
// other actions of a must be known. a.Assumes then has the conditions that the code does not show, but that are necessary so that the response
// keeps a connection until the code closes the body. If the code tells nothing about them, known is false. An example is a RoundTripper.
func (c *Checker) InspectConnection(a *Acquisition) (known bool) {
	_, known = c.inspectConnection(a, false)
	return known
}

// inspectConnection is InspectConnection. conn.doubts has the conditions without those about conn.request. If forCallers is true, the
// conditions are for each caller of the function, and not only for one run. conn.method is then a parameter with the method, or nil.
func (c *Checker) inspectConnection(a *Acquisition, forCallers bool) (conn connection, known bool) {
	conn, known = c.connectionOf(a.Call)
	a.Assumes = append(a.Assumes, conn.doubts...)
	switch {
	case conn.request != nil:
		made := c.inspectRequest(a, conn.request)
		conn.method = c.inspectMethod(a, made.method, made.user, forCallers)
	default:
		if conn.method != nil {
			conn.method = c.inspectMethod(a, conn.method, a.Call, forCallers)
		}
		if conn.context != nil {
			c.inspectRequestContext(a, conn.context, false)
		}
	}
	return conn, known
}

// inspectMethod adds the condition about the method of a request to a. user is the call that gets the method. If the callers of the function
// know the method, it returns the parameter with the method, and adds nothing.
func (c *Checker) inspectMethod(a *Acquisition, method ssa.Value, user ssa.Instruction, forCallers bool) (given ssa.Value) {
	if p, ok := method.(*ssa.Parameter); ok && forCallers && p.Parent() == a.Call.Parent() && !isExamined(p, user) {
		return p
	}
	if !c.canGetBody(method, user, 0) {
		a.Assumes = append(a.Assumes, doubtMethod)
	}
	return nil
}

// GetsBody reports whether the code shows that the HTTP response of a comes over the network, and that its request is not HEAD.
func (c *Checker) GetsBody(a Acquisition) bool {
	a.Assumes = nil
	return c.InspectConnection(&a) && !slices.Contains(a.Assumes, doubtClient) && !slices.Contains(a.Assumes, doubtMethod)
}

// BodyGetsTo reports whether a run surely gets from the call of a, which gives an HTTP response with a usual status and a body, to the
// instruction use, and runs no instruction for which stop is true.
func (a Acquisition) BodyGetsTo(outcomes *outcome.Results, use ssa.Instruction, stop func(ssa.Instruction) bool) bool {
	way := outcome.Way{Start: outcome.After(a.Call), Blocked: a.NothingAfter(), Response: a.response()}
	found := outcome.Walk(outcomes, way, struct{}{}, outcome.Steps[struct{}]{Visit: func(instr ssa.Instruction, _ struct{}) (struct{}, outcome.Verdict) {
		switch {
		case instr == use:
			return struct{}{}, outcome.Occurs
		case stop(instr):
			return struct{}{}, outcome.Prevented
		}
		return struct{}{}, outcome.Continues
	}})
	return found != nil && found.Open == nil && found.Status == ""
}

// connection is what the code shows about the connection of a response.
type connection struct {
	doubts  []string  // see InspectConnection; without the doubts about request and context
	request ssa.Value // the *http.Request that the function of the call sends, or nil if a different function makes the request
	method  ssa.Value // the method of a request that a different function makes, or nil if this function shows it
	context ssa.Value // the context of a request that a different function makes, or nil if the code does not show it
}

func (c *Checker) connectionOf(call *ssa.Call) (conn connection, known bool) {
	common := &call.Call
	fn := common.StaticCallee()
	if c.GetsObject(common) {
		if i := contextArg(common.Args); i >= 0 {
			conn.context = common.Args[i]
		}
		return conn, false
	}
	if fn == nil {
		if len(common.Args) > 0 && IsRequest(common.Args[0].Type()) {
			conn.request = common.Args[0] // the method RoundTrip of an interface
		}
		return conn, false
	}
	if !IsHTTPResponseCall(common) {
		h := c.HelperOf(fn)
		if h == nil {
			return connection{}, false
		}
		if h.context > 0 {
			conn.context = common.Args[h.context-1]
		}
		if h.connects == nil {
			return conn, false
		}
		conn.doubts = h.connects.doubts
		if i := h.connects.request; i >= 0 {
			conn.request = common.Args[i]
		}
		if i := h.connects.method; i >= 0 {
			conn.method = common.Args[i]
		}
		return conn, true
	}
	client := plainClient
	switch {
	case strings.HasPrefix(fn.Synthetic, "bound method"):
		client = unknownClient // a method value: the arguments do not have the client
	case fn.Signature.Recv() == nil:
		client = c.defaultClient() // such as http.Get
	default:
		if engine.PointsTo(common.Args[0].Type(), "net/http.Client") {
			client = c.clientOf(common.Args[0])
		}
		if req := common.Args[1]; IsRequest(req.Type()) {
			conn.request = req
		}
	}
	switch client {
	case unknownClient:
		conn.doubts = []string{doubtClient}
	case limitedClient:
		conn.doubts = []string{doubtLimit}
	}
	return conn, true
}

// helperConnection is what the code of a helper shows about the connections of the responses that it gives.
type helperConnection struct {
	doubts  []string
	request int // the index of the parameter with the request of each response, or -1; doubts has no doubt about this request
	method  int // the index of the parameter with the method of each request, or -1; doubts has no doubt about this method
}

// connectionIn is InspectConnection for a function that gives the response of a to its callers. It returns the connection for them, or nil if
// the code shows nothing.
func (c *Checker) connectionIn(a *Acquisition) *helperConnection {
	conn, known := c.inspectConnection(a, true)
	if !known {
		return nil
	}
	if conn.request != nil {
		if p, ok := loaded(conn.request).(*ssa.Parameter); ok {
			return &helperConnection{conn.doubts, slices.Index(p.Parent().Params, p), -1}
		}
	}
	doubts := a.Assumes
	if a.given != nil { // the caller knows this context
		doubts = slices.DeleteFunc(slices.Clone(doubts), func(doubt string) bool { return doubt == doubtContext })
	}
	method := -1
	if p, ok := conn.method.(*ssa.Parameter); ok {
		method = slices.Index(p.Parent().Params, p)
	}
	return &helperConnection{doubts, -1, method}
}

// or returns the connection of a helper that gives the response of h or of other.
func (h *helperConnection) or(other *helperConnection) *helperConnection {
	if h == nil || other == nil {
		return nil
	}
	both := &helperConnection{slices.Concat(h.doubts, other.doubts), h.request, h.method}
	if h.request != other.request || h.method != other.method {
		both.doubts, both.request, both.method = append(both.doubts, doubtMethod, doubtContext), -1, -1
	}
	return both
}

// LeakingBody is like LeakingReturn, for a response with the given values of its body. A complete read also releases the connection. So it
// prefers a path on which the code does not read the body, and then a path on which each read leaves a part of a long body. If there is none,
// doubts has the assumption about the read.
func (a Acquisition) LeakingBody(fn *ssa.Function, bodies []ssa.Value) (ret *ssa.Return, witness *leakWitness, doubts []string) {
	unread, unended := a, a
	unread.Releases, unended.Releases = slices.Clip(a.Releases), slices.Clip(a.Releases)
	for _, body := range bodies {
		for _, ref := range *body.Referrers() {
			if call, ok := ref.(ssa.CallInstruction); ok {
				unread.AddRelease(call, nil)
				if !a.readsPart(call) {
					unended.AddRelease(call, nil)
				}
			}
		}
	}
	if ret, witness = unread.LeakingReturn(fn); ret != nil || len(unread.Releases) == len(a.Releases) {
		return ret, witness, nil
	}
	if ret, witness = unended.LeakingReturn(fn); ret != nil {
		witness.Status = cmp.Or(witness.Status, "more data than the code reads")
		return ret, witness, nil
	}
	ret, witness = a.LeakingReturn(fn)
	return ret, witness, []string{doubtRead}
}

// readsPart reports whether call makes a decoder for the body of the response of a, and the code decodes only one value:
//
//	err := json.NewDecoder(resp.Body).Decode(&v)
//
// The decoder stops after the value, or at the first byte that is not correct, so each long response has a rest that it does not read. This is
// not true for the error io.EOF, or after an error of the connection. So the code must not ask which error it got. A loop possibly decodes the
// other values.
func (a Acquisition) readsPart(call ssa.CallInstruction) bool {
	decoder := call.Value()
	if decoder == nil || !engine.SSAFuncIs(call.Common().StaticCallee(), "encoding/json.NewDecoder", "encoding/xml.NewDecoder") {
		return false
	}
	repeats := func(read ssa.Instruction) bool {
		return engine.Reaches(read, read, func(instr ssa.Instruction) bool { return instr == a.Call }, nil)
	}
	return !slices.ContainsFunc(*decoder.Referrers(), func(use ssa.Instruction) bool {
		if _, ok := use.(*ssa.DebugRef); ok {
			return false
		}
		read, ok := use.(*ssa.Call)
		return !ok || repeats(read) || !engine.SSAFuncIs(read.Call.StaticCallee(), "(*encoding/json.Decoder).Decode",
			"(*encoding/json.Decoder).DisallowUnknownFields", "(*encoding/json.Decoder).UseNumber", "(*encoding/xml.Decoder).Decode") ||
			IsError(read.Type()) && AsksKind(read)
	})
}

// AsksKind reports whether the code possibly asks which error err is, and not only if there is one.
func AsksKind(err ssa.Value) bool { return asksKind(err, make(map[ssa.Value]bool)) }

func asksKind(err ssa.Value, seen map[ssa.Value]bool) bool {
	return slices.ContainsFunc(LoadsOf(err), func(v ssa.Value) bool {
		if seen[v] {
			return false
		}
		seen[v] = true
		return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
			switch x := ref.(type) {
			case *ssa.BinOp:
				return !engine.IsNilConst(x.X) && !engine.IsNilConst(x.Y)
			case *ssa.TypeAssert:
				return true
			case *ssa.Phi:
				return asksKind(x, seen)
			case ssa.CallInstruction:
				results := x.Common().Signature().Results()
				for result := range results.Variables() {
					if IsBasic(result.Type(), types.IsBoolean) {
						return true
					}
				}
			}
			return false
		})
	})
}

// inspectRequest adds to a the ends of the context of its request req, and the condition about this context if the function does not show it.
func (c *Checker) inspectRequest(a *Acquisition, req ssa.Value) requestParts {
	made := madeRequest(req, 0)
	if made.setsTarget {
		a.Assumes = append(a.Assumes, doubtTarget)
	}
	if !made.knowsContext {
		if made.context != nil {
			life, _ := c.endWithContext(a, made.context)
			a.Ended = a.Ended || life == endsAtReturn
		}
		a.Assumes = append(a.Assumes, doubtContext)
		return made
	}
	c.inspectRequestContext(a, made.context, made.setsCancel)
	return made
}

// inspectRequestContext adds to a the ends of ctx, the context of its request, or nil if there is none. If setsCancel is true, the channel in
// the field Cancel of the request can also end it.
func (c *Checker) inspectRequestContext(a *Acquisition, ctx ssa.Value, setsCancel bool) {
	life := neverEnds
	if ctx != nil {
		life, a.given = c.endWithContext(a, ctx)
	}
	if setsCancel {
		life, a.given = max(life, possiblyEnds), nil
	}
	switch life {
	case endsAtReturn:
		a.Ended = true
	case endsAfterLoop:
		a.Assumes = append(a.Assumes, doubtLoop)
	case possiblyEnds:
		if a.given == nil || !c.GivesOutside(a.given) { // else a caller can give context.Background()
			a.Assumes = append(a.Assumes, doubtContext)
		}
	}
}

// canGetBody reports whether a run gets to user, which uses the given method for a request, with a method whose response has a body. It is
// false if code on the way possibly examines the method, as in if method != "HEAD" { return }.
func (c *Checker) canGetBody(method ssa.Value, user ssa.Instruction, depth int) bool {
	if text, known := StringConst(method); known {
		return text != "HEAD"
	}
	p, ok := method.(*ssa.Parameter)
	if !ok || depth == maxRequestDepth || isExamined(p, user) {
		return false
	}
	calls, _ := c.Prog.CallsOf(p.Parent())
	return c.GivesOutside(p) || slices.ContainsFunc(calls, func(call ssa.CallInstruction) bool {
		i, args := slices.Index(p.Parent().Params, p), call.Common().Args
		return len(args) == len(p.Parent().Params) && c.canGetBody(args[i], call, depth+1)
	})
}

// isExamined reports whether code other than user possibly examines the text p. An interface with the text is only for a message.
func isExamined(p *ssa.Parameter, user ssa.Instruction) bool {
	return slices.ContainsFunc(*p.Referrers(), func(ref ssa.Instruction) bool {
		switch ref.(type) {
		case *ssa.DebugRef, *ssa.MakeInterface:
			return false
		}
		return ref != user
	})
}

// GivesOutside reports whether other modules can call the function of p, and thus give p each value.
func (c *Checker) GivesOutside(p *ssa.Parameter) bool { return c.CalledOutside(p.Parent()) }

// CalledOutside reports whether other modules can call fn. A method of an unexported type does not count: the package possibly gives no object
// of the type to other packages.
func (c *Checker) CalledOutside(fn *ssa.Function) bool {
	obj, ok := fn.Object().(*types.Func)
	if !ok || !obj.Exported() || !c.isImportable() {
		return false
	}
	recv := obj.Signature().Recv()
	return recv == nil || isExportedType(recv.Type())
}

// isImportable reports whether other modules can import the package. If they cannot, all callers of an exported function are in this module, and
// possibly none of them gives a value that makes the defect occur.
func (c *Checker) isImportable() bool {
	return c.Pass.Pkg.Name() != "main" && !slices.Contains(strings.Split(c.Pass.Pkg.Path(), "/"), "internal")
}

// isExportedType reports whether t, or the type to which it points, has an exported name.
func isExportedType(t types.Type) bool {
	t = types.Unalias(t)
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	named, ok := t.(*types.Named)
	return ok && named.Obj().Exported()
}

// requestParts is what the function of a request shows about it.
type requestParts struct {
	method       ssa.Value       // nil if the function does not show it
	user         ssa.Instruction // the call that gets the method
	context      ssa.Value       // nil for a request without one
	knowsContext bool            // false if the function does not show that the request has the context
	setsCancel   bool            // code possibly assigns the field Cancel
	setsTarget   bool            // code possibly changes the server to which the request goes
}

// madeRequest examines how the function of req makes it: with a function of net/http, or with a function of the package that does this, and
// then possibly a copy with a different context.
func madeRequest(req ssa.Value, depth int) (made requestParts) {
	methodChanges := false
	for range engine.MaxSteps {
		req = loaded(req)
		made.setsCancel = made.setsCancel || assigns(req, 0, "Cancel")
		methodChanges = methodChanges || assigns(req, 0, "Method")
		made.setsTarget = made.setsTarget || assigns(req, 0, "URL", "Scheme") || assigns(req, 0, "URL", "Host")
		if result, ok := req.(*ssa.Extract); ok {
			req = result.Tuple
		}
		call, ok := req.(*ssa.Call)
		if !ok {
			return made
		}
		callee, args := call.Call.StaticCallee(), call.Call.Args
		if engine.SSAFuncIs(callee, "(*net/http.Request).WithContext", "(*net/http.Request).Clone") {
			if !made.knowsContext {
				made.context, made.knowsContext = args[1], true
			}
			req = args[0]
			continue
		}
		var method, ctx ssa.Value
		switch {
		case engine.SSAFuncIs(callee, "net/http.NewRequest"):
			method = args[0]
		case engine.SSAFuncIs(callee, "net/http.NewRequestWithContext"):
			method, ctx = args[1], args[0]
		default:
			inner := constructedRequest(call, depth)
			made.setsCancel = made.setsCancel || inner.setsCancel
			made.setsTarget = made.setsTarget || inner.setsTarget
			if !methodChanges {
				made.method, made.user = inner.method, call
			}
			if inner.knowsContext && !made.knowsContext {
				made.context, made.knowsContext = inner.context, true
			}
			// Other code that gets a context and gives a request puts the context in it, or a context that ends with it.
			if i := contextArg(args); i >= 0 && !made.knowsContext {
				made.context = args[i]
			}
			return made
		}
		if !methodChanges {
			made.method, made.user = method, call
		}
		if !made.knowsContext {
			made.context, made.knowsContext = ctx, true
		}
		return made
	}
	return made
}

// constructedRequest is madeRequest for the request that call, a call of a function of the package, gives as its first result. The parts are
// values of the caller:
//
//	func (a *api) newRequest(method, path string) (*http.Request, error) {
//		return http.NewRequest(method, a.url+path, nil)
//	}
func constructedRequest(call *ssa.Call, depth int) (made requestParts) {
	fn := call.Call.StaticCallee()
	if fn == nil || len(fn.Blocks) == 0 || fn.Signature.Results().Len() == 0 || depth == maxRequestDepth {
		return made
	}
	found := false
	for _, v := range engine.NonNilResults(fn, 0) {
		one := madeRequest(v, depth+1)
		if found && one != made {
			return requestParts{}
		}
		made, found = one, true
	}
	args := call.Call.Args
	if p, ok := made.method.(*ssa.Parameter); ok {
		// A function literal can also give a request that uses a parameter of the function around it.
		if i := slices.Index(fn.Params, p); i >= 0 && !isExamined(p, made.user) {
			made.method = args[i]
		} else {
			made.method = nil
		}
	}
	made.user = call
	switch ctx := made.context.(type) {
	case nil:
	case *ssa.Parameter:
		if i := slices.Index(fn.Params, ctx); i >= 0 {
			made.context = args[i]
		} else {
			made.knowsContext = false
		}
	case *ssa.Call:
		made.knowsContext = made.knowsContext && IsContextFunc(ctx, "Background", "TODO")
	default:
		made.knowsContext = false // the function possibly ends it
	}
	return made
}

// loaded returns the value of the variable that v loads, if the variable gets only one value. Otherwise, it returns v.
func loaded(v ssa.Value) ssa.Value {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if sole, ok := engine.SoleValue(load.X); ok {
			return sole
		}
	}
	return v
}

// maxRequestDepth limits the calls that assigns follows.
const maxRequestDepth = 3

// assigns reports whether code can change a field of v: this function, or a function that gets v. v is a request, or the URL of one. path has
// the names of the fields to the field, such as URL and Host. The functions of net/http and net/url do not change a field that matters here,
// only URL.UnmarshalBinary does.
func assigns(v ssa.Value, depth int, path ...string) bool {
	if v.Referrers() == nil {
		return !engine.IsNilConst(v) // other code can change the request in a package variable
	}
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
			return false
		case *ssa.UnOp:
			return x.Op != token.MUL || len(path) > 1 // a copy of the struct, which has the same pointers
		case *ssa.Return:
			return depth > 0 // the caller has the result as a different value
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return !ok || field.Name() == path[0] && slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool {
				if load, ok := use.(*ssa.UnOp); ok && len(path) > 1 {
					return assigns(load, depth, path[1:]...)
				}
				return !engine.OnlyLoads(use)
			})
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Alloc)
			return !ok || slices.ContainsFunc(*variable.Referrers(), func(use ssa.Instruction) bool {
				load, ok := use.(*ssa.UnOp)
				return use != x && (!ok || assigns(load, depth, path...))
			})
		case ssa.CallInstruction:
			callee := engine.CalleeOf(x.Common())
			if callee != nil && callee.Pkg() != nil && slices.Contains([]string{"net/http", "net/url"}, callee.Pkg().Path()) && callee.Name() != "UnmarshalBinary" {
				return false
			}
			fn := x.Common().StaticCallee()
			if fn == nil || len(fn.Blocks) == 0 || depth == maxRequestDepth {
				return true
			}
			for i, arg := range x.Common().Args {
				if arg == v && assigns(fn.Params[i], depth+1, path...) {
					return true
				}
			}
			return false
		}
		return true
	})
}
