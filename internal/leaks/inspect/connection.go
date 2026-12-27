package inspect

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells how sure it is that the response of a call keeps a connection until the code closes its body.

// The conditions that the code of a request does not always show.
const (
	doubtMethod  = "The method of the request is not HEAD: the response to such a request has no body."
	doubtClient  = "The client sends the request over the network, and has no time limit."
	doubtLimit   = "The program sends many requests before the time limit of the client ends: this limit closes each connection."
	doubtContext = "The context of the request does not end soon after the function returns."
	doubtLoop    = "The loop sends many requests: their contexts end only when the function returns."
	doubtRead    = "The code does not read the body to its end: a complete read also releases the connection."
)

// ConnectionDoubts returns the conditions that the code does not show, but that are necessary so that the response of call keeps a
// connection until the code closes the body. If the code tells nothing about them, known is false. An example is a RoundTripper.
func (c *Checker) ConnectionDoubts(call *ssa.Call) (doubts []string, known bool) {
	conn, known := c.connectionOf(call)
	if conn.request != nil {
		conn.doubts = append(slices.Clip(conn.doubts), requestDoubts(call, conn.request)...)
	}
	return conn.doubts, known
}

// connection is what the code shows about the connection of a response.
type connection struct {
	doubts  []string  // see ConnectionDoubts; without the doubts about request
	request ssa.Value // the *http.Request that the function of the call sends, or nil if a different function makes the request
}

func (c *Checker) connectionOf(call *ssa.Call) (conn connection, known bool) {
	common := &call.Call
	fn := common.StaticCallee()
	if fn == nil {
		return connection{}, false
	}
	if !IsHTTPResponseCall(common) {
		h := c.HelperOf(fn)
		if h == nil || h.connects == nil {
			return connection{}, false
		}
		conn.doubts = h.connects.doubts
		if i := h.connects.request; i >= 0 {
			conn.request = common.Args[i]
		}
		return conn, true
	}
	client := plainClient
	if fn.Signature.Recv() == nil {
		client = c.defaultClient() // such as http.Get
	} else {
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
}

// connectionIn returns the connection of call for the callers of its function. It returns nil if the code shows nothing.
func (c *Checker) connectionIn(call *ssa.Call) *helperConnection {
	conn, known := c.connectionOf(call)
	if !known {
		return nil
	}
	if conn.request != nil {
		if p, ok := loaded(conn.request).(*ssa.Parameter); ok {
			return &helperConnection{conn.doubts, slices.Index(p.Parent().Params, p)}
		}
	}
	doubts, _ := c.ConnectionDoubts(call)
	return &helperConnection{doubts, -1}
}

// or returns the connection of a helper that gives the response of h or of other.
func (h *helperConnection) or(other *helperConnection) *helperConnection {
	if h == nil || other == nil {
		return nil
	}
	both := &helperConnection{slices.Concat(h.doubts, other.doubts), h.request}
	if h.request != other.request {
		both.doubts, both.request = append(both.doubts, doubtMethod, doubtContext), -1
	}
	return both
}

// LeakingBody is like LeakingReturn, for a response with the given values of its body. It prefers a path on which the code does not read
// the body: a complete read also releases the connection. If there is none, doubts has the assumption about the read.
func (a Acquisition) LeakingBody(fn *ssa.Function, bodies []ssa.Value) (ret *ssa.Return, witness *leakWitness, doubts []string) {
	unread := a
	unread.Releases = slices.Clip(a.Releases)
	for _, body := range bodies {
		for _, ref := range *body.Referrers() {
			if call, ok := ref.(ssa.CallInstruction); ok {
				unread.AddRelease(call, nil)
			}
		}
	}
	if ret, witness = unread.LeakingReturn(fn); ret != nil || len(unread.Releases) == len(a.Releases) {
		return ret, witness, nil
	}
	ret, witness = a.LeakingReturn(fn)
	return ret, witness, []string{doubtRead}
}

// requestDoubts returns the conditions about the method and the context of the request req of call that its function does not show.
func requestDoubts(call *ssa.Call, req ssa.Value) []string {
	method, ctx, ok := madeRequest(req)
	if !ok {
		return []string{doubtMethod, doubtContext}
	}
	var doubts []string
	if text, known := StringConst(method); !known || text == "HEAD" || assigns(loaded(req), "Method", 0) {
		doubts = append(doubts, doubtMethod)
	}
	switch {
	case (ctx == nil || neverEnds(ctx)) && !assigns(loaded(req), "Cancel", 0):
	case defersCancel(ctx, call):
		doubts = append(doubts, doubtLoop)
	default:
		doubts = append(doubts, doubtContext)
	}
	return doubts
}

// madeRequest returns the method and the context with which the function of req makes it. The context is nil for a request without one.
func madeRequest(req ssa.Value) (method, ctx ssa.Value, ok bool) {
	made, isResult := loaded(req).(*ssa.Extract)
	if !isResult || made.Index != 0 {
		return nil, nil, false
	}
	call, isCall := made.Tuple.(*ssa.Call)
	switch {
	case !isCall:
	case engine.SSAFuncIs(call.Call.StaticCallee(), "net/http.NewRequest"):
		return call.Call.Args[0], nil, true
	case engine.SSAFuncIs(call.Call.StaticCallee(), "net/http.NewRequestWithContext"):
		return call.Call.Args[1], call.Call.Args[0], true
	}
	return nil, nil, false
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

// assigns reports whether code can change the field with the given name of the request req: this function, or a function that gets the
// request. The functions of net/http do not change the fields Method and Cancel.
func assigns(req ssa.Value, name string, depth int) bool {
	return slices.ContainsFunc(*req.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return !ok || field.Name() == name && slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool { return !OnlyLoads(use) })
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Alloc)
			return !ok || slices.ContainsFunc(*variable.Referrers(), func(use ssa.Instruction) bool {
				load, ok := use.(*ssa.UnOp)
				return use != x && (!ok || assigns(load, name, depth))
			})
		case ssa.CallInstruction:
			callee := engine.CalleeOf(x.Common())
			if callee != nil && callee.Pkg() != nil && callee.Pkg().Path() == "net/http" {
				return false
			}
			fn := x.Common().StaticCallee()
			if fn == nil || len(fn.Blocks) == 0 || depth == maxRequestDepth {
				return true
			}
			for i, arg := range x.Common().Args {
				if arg == req && assigns(fn.Params[i], name, depth+1) {
					return true
				}
			}
			return false
		}
		return true
	})
}

// neverEnds reports whether ctx is a context without an end.
func neverEnds(ctx ssa.Value) bool {
	call, ok := ctx.(*ssa.Call)
	if !ok {
		return false
	}
	callee := call.Call.StaticCallee()
	return engine.SSAFuncIs(callee, "context.Background", "context.TODO", "context.WithoutCancel") ||
		engine.SSAFuncIs(callee, "context.WithValue") && neverEnds(call.Call.Args[0])
}

// EndsAtReturn reports whether the function of call cancels the context of the request when it returns. This closes the connection, so the
// response needs no other release:
//
//	ctx, cancel := context.WithTimeout(ctx, time.Second)
//	defer cancel()
//
// The connections of a loop accumulate until then; see Acquisition.Accumulates.
func (c *Checker) EndsAtReturn(call *ssa.Call) bool {
	conn, known := c.connectionOf(call)
	if !known || conn.request == nil {
		return false
	}
	_, ctx, ok := madeRequest(conn.request)
	return ok && defersCancel(ctx, call)
}

// defersCancel reports whether the function of call defers the cancel function of the context ctx before the call.
func defersCancel(ctx ssa.Value, call *ssa.Call) bool {
	made, ok := ctx.(*ssa.Extract)
	return ok && slices.ContainsFunc(*made.Tuple.Referrers(), func(ref ssa.Instruction) bool {
		cancel, ok := ref.(*ssa.Extract)
		return ok && engine.TypeIs(types.Unalias(cancel.Type()), "context.CancelFunc") && slices.ContainsFunc(*cancel.Referrers(), func(use ssa.Instruction) bool {
			d, ok := use.(*ssa.Defer)
			return ok && d.Call.Value == cancel && engine.Dominates(d, call)
		})
	})
}

// NoBodyEdges returns the edges after which the response resp has a status that never comes with a body.
func NoBodyEdges(resp ssa.Value) []Edge {
	var edges []Edge
	for _, ref := range *resp.Referrers() {
		fa, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		if field, ok := engine.FieldVar(fa); !ok || field.Name() != "StatusCode" {
			continue
		}
		for _, use := range *fa.Referrers() {
			if status, ok := use.(*ssa.UnOp); ok && status.Op == token.MUL {
				edges = append(edges, EqualEdges(status, true, func(v ssa.Value) bool {
					code, ok := v.(*ssa.Const)
					return ok && code.Value != nil && code.Value.Kind() == constant.Int && (code.Int64() == 204 || code.Int64() == 304)
				})...)
			}
		}
	}
	return edges
}
