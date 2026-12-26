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
	doubtContext = "The context of the request does not end soon after the function returns."
	doubtRead    = "The code does not read the body to its end: a complete read also releases the connection."
)

// ConnectionDoubts returns the conditions that the code does not show, but that are necessary so that the response of call keeps a
// connection until the code closes the body. If the code tells nothing about them, known is false. An example is a RoundTripper.
func (c *Checker) ConnectionDoubts(call *ssa.Call) (doubts []string, known bool) {
	common := &call.Call
	fn := common.StaticCallee()
	if fn == nil {
		return nil, false
	}
	if !IsHTTPResponseCall(common) {
		h := c.HelperOf(fn)
		return h.connection()
	}
	if fn.Signature.Recv() == nil {
		return nil, true // such as http.Get
	}
	if engine.PointsTo(common.Args[0].Type(), "net/http.Client") && !plainClient(common.Args[0]) {
		doubts = append(doubts, doubtClient)
	}
	if req := common.Args[1]; IsRequest(req.Type()) {
		doubts = append(doubts, requestDoubts(req)...)
	}
	return doubts, true
}

// ReadDoubts is like ConnectionDoubts, for the body of the response: code can read it before the return ret.
func ReadDoubts(bodies []ssa.Value, ret *ssa.Return) []string {
	for _, body := range bodies {
		for _, ref := range *body.Referrers() {
			if call, ok := ref.(ssa.CallInstruction); ok && engine.MayPrecede(call, ret, nil) {
				return []string{doubtRead}
			}
		}
	}
	return nil
}

// plainClient reports whether v is http.DefaultClient, or a client that the function makes with the usual connections and without a
// time limit.
func plainClient(v ssa.Value) bool {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if global, ok := load.X.(*ssa.Global); ok {
			return global.Pkg != nil && global.Pkg.Pkg.Path() == "net/http" && global.Name() == "DefaultClient"
		}
		if v, ok = engine.SoleValue(load.X); !ok {
			return false
		}
	}
	client, ok := v.(*ssa.Alloc)
	return ok && !slices.ContainsFunc(*client.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.Store:
			return x.Addr == client || x.Val == client && !isVariable(x.Addr)
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return !ok || field.Name() == "Timeout" || field.Name() == "Transport"
		case ssa.CallInstruction:
			return !engine.SSAFuncIs(x.Common().StaticCallee(), "(*net/http.Client).Do", "(*net/http.Client).Get", "(*net/http.Client).Head",
				"(*net/http.Client).Post", "(*net/http.Client).PostForm", "(*net/http.Client).CloseIdleConnections")
		}
		return true
	})
}

// isVariable reports whether addr is a local variable that gets one value.
func isVariable(addr ssa.Value) bool {
	_, ok := engine.SoleValue(addr)
	return ok
}

// requestDoubts returns the conditions about the method and the context of a request that its function does not show.
func requestDoubts(req ssa.Value) []string {
	method, ctx, ok := madeRequest(req)
	if !ok {
		return []string{doubtMethod, doubtContext}
	}
	var doubts []string
	if text, known := StringConst(method); !known || text == "HEAD" {
		doubts = append(doubts, doubtMethod)
	}
	if ctx != nil && !neverEnds(ctx) {
		doubts = append(doubts, doubtContext)
	}
	return doubts
}

// madeRequest returns the method and the context with which the function of req makes it. The context is nil for a request without one.
func madeRequest(req ssa.Value) (method, ctx ssa.Value, ok bool) {
	if load, isLoad := req.(*ssa.UnOp); isLoad && load.Op == token.MUL {
		if req, ok = engine.SoleValue(load.X); !ok {
			return nil, nil, false
		}
	}
	made, isResult := req.(*ssa.Extract)
	if !isResult || made.Index != 0 || changesMethod(req) {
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

// changesMethod reports whether the function changes the field Method of a request.
func changesMethod(req ssa.Value) bool {
	return slices.ContainsFunc(*req.Referrers(), func(ref ssa.Instruction) bool {
		fa, ok := ref.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		field, ok := engine.FieldVar(fa)
		return ok && field.Name() == "Method" && slices.ContainsFunc(*fa.Referrers(), func(use ssa.Instruction) bool {
			_, load := use.(*ssa.UnOp)
			return !load
		})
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
func EndsAtReturn(call *ssa.Call) bool {
	if len(call.Call.Args) < 2 || !IsRequest(call.Call.Args[1].Type()) {
		return false
	}
	_, ctx, ok := madeRequest(call.Call.Args[1])
	if !ok {
		return false
	}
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
