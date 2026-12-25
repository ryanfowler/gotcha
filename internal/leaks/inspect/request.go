package inspect

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// http.Error does not stop the handler. Without a return statement, the handler continues
// with the request that it refused:
//
//	if !allowed(r) {
//		http.Error(w, "forbidden", http.StatusForbidden)
//	}
//	next.ServeHTTP(w, r)

// Reply is what a call does to the response of a request.
type Reply struct {
	// to is the http.ResponseWriter, or the context of gin or of echo.
	To ssa.Value
	// status is the status code that the call sends. It is nil if the call sends only a
	// part of the body.
	Status ssa.Value
	// refuses is true if the call sends an error or a redirect, whatever status is.
	Refuses bool
	// complete is true if the response needs no more data after the call.
	Complete bool
	// certain is true if the call always sends the header. A call of ServeHTTP, for
	// example, can leave the response to its caller.
	Certain bool
}

// IsRefusal reports whether the reply tells the client that the request failed, or that it
// must go to a different address.
func (r Reply) IsRefusal() bool {
	if r.Refuses {
		return true
	}
	code, ok := IntConstVal(r.Status)
	return ok && code >= 400
}

func IsGinContext(t types.Type) bool {
	return engine.TypeIs(t, "*github.com/gin-gonic/gin.Context")
}

// A server ends a request when its handler returns. It then cancels the context of the
// request, closes the body, and uses the response for other work. A goroutine that the
// handler does not wait for must not use them:
//
//	func (s *server) create(w http.ResponseWriter, r *http.Request) {
//		go s.notify(r.Context(), user) // stops when create returns
//		w.WriteHeader(http.StatusCreated)
//	}

// RequestPart is a part of a request that ends with the handler.
type RequestPart int

const (
	NoPart        RequestPart = iota
	WholeRequest              // *http.Request
	RequestCtx                // the context of a request
	RequestBody               // the Body of a request
	ResponseOut               // http.ResponseWriter
	PooledContext             // the context of a web framework, which uses it again for other requests
)

// pooledContexts holds the types that a web framework takes from a pool for each request.
var pooledContexts = []string{
	"*github.com/gin-gonic/gin.Context",
	"github.com/labstack/echo/v4.Context",
	"github.com/labstack/echo.Context",
	"*github.com/gofiber/fiber/v2.Ctx",
	"*github.com/valyala/fasthttp.RequestCtx",
	"*github.com/cloudwego/hertz/pkg/app.RequestContext",
}

// HandlerPart returns the part of a request that a parameter of the handler fn holds.
func HandlerPart(p *ssa.Parameter) RequestPart {
	is := func(name string) bool { return engine.TypeIs(p.Type(), name) }
	switch {
	case is("*net/http.Request"):
		return WholeRequest
	case is("net/http.ResponseWriter"):
		return ResponseOut
	case slices.ContainsFunc(pooledContexts, is):
		return PooledContext
	case is("context.Context") && isRPC(p.Parent()):
		return RequestCtx
	}
	return NoPart
}

// isRPC reports whether fn is a method of a gRPC server:
//
//	func (s *server) Get(ctx context.Context, in *pb.Request) (*pb.Response, error)
//
// A method of a client can have the same form. Only the server embeds a type such as
// pb.UnimplementedStoreServer.
func isRPC(fn *ssa.Function) bool {
	params, results := fn.Signature.Params(), fn.Signature.Results()
	if fn.Signature.Recv() == nil || params.Len() != 2 || results.Len() != 2 ||
		!isMessage(params.At(1).Type()) || !isMessage(results.At(0).Type()) || !engine.TypeIs(results.At(1).Type(), "error") {
		return false
	}
	t := fn.Signature.Recv().Type()
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for i := range st.NumFields() {
		if f := st.Field(i); f.Embedded() && strings.HasSuffix(f.Name(), "Server") {
			return true
		}
	}
	return false
}

// isMessage reports whether t is a type that the protobuf compiler made.
func isMessage(t types.Type) bool {
	if _, ok := t.(*types.Pointer); !ok {
		return false
	}
	m, _, _ := types.LookupFieldOrMethod(t, true, nil, "ProtoMessage")
	_, ok := m.(*types.Func)
	return ok
}

// IsHandler reports whether a request ends when fn returns. A function that has only a
// request can also be a part of a client.
func IsHandler(fn *ssa.Function) bool {
	request, response := false, false
	for _, p := range fn.Params {
		switch HandlerPart(p) {
		case WholeRequest:
			request = true
		case ResponseOut:
			response = true
		case PooledContext, RequestCtx:
			return true
		}
	}
	return request && response
}

// ofLogger matches the names of functions that work with a logger or a trace.
var ofLogger = NameWords{MatchCase: true, Is: Words("RecordError"), Contains: Words("logger Logger span Span")}

// logVerbs has the starts of the names of functions that write to a log.
var logVerbs = Words("debug info warn warning error fatal trace print log")

// WritesLog reports whether name is that of a function that writes to a log or a trace, such as Infof or
// LogRequest, and not informs.
func WritesLog(name string) bool {
	return ofLogger.Matches(name) || slices.ContainsFunc(logVerbs, func(verb string) bool {
		form, ok := CutPrefixFold(name, verb)
		return ok && (form == "" || form == "f" || form == "ln" || form == "w" || IsUpper(form[0]))
	})
}

// IsLogCall reports whether a call writes to a log, or runs a built-in function.
func IsLogCall(call *ssa.Call) bool {
	if _, builtin := call.Call.Value.(*ssa.Builtin); builtin {
		return true
	}
	callee := CalleeOf(&call.Call)
	return callee != nil && WritesLog(callee.Name())
}
