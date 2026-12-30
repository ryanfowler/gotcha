package inspect

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// IsGinContext reports whether t is the context of a request in the framework gin.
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
	"*github.com/labstack/echo/v5.Context",
	"github.com/labstack/echo.Context",
	"*github.com/gofiber/fiber.Ctx",
	"*github.com/gofiber/fiber/v2.Ctx",
	"github.com/gofiber/fiber/v3.Ctx",
	"*github.com/valyala/fasthttp.RequestCtx",
	"*github.com/cloudwego/hertz/pkg/app.RequestContext",
}

// HandlerPart returns the part of a request that a parameter of the handler fn holds.
func HandlerPart(p *ssa.Parameter) RequestPart {
	if part := partIn(p.Type()); part != NoPart || !engine.TypeIs(p.Type(), "context.Context") || !isRPC(p.Parent()) {
		return part
	}
	return RequestCtx
}

// partIn returns the part of a request that each value of the type t holds.
func partIn(t types.Type) RequestPart {
	is := func(name string) bool { return engine.TypeIs(t, name) }
	switch {
	case is("*net/http.Request"):
		return WholeRequest
	case is("net/http.ResponseWriter"):
		return ResponseOut
	case slices.ContainsFunc(pooledContexts, is):
		return PooledContext
	}
	return NoPart
}

// IsHandlerType reports whether a function with the signature is a handler of net/http or of a web framework.
func IsHandlerType(signature *types.Signature) bool {
	params := signature.Params()
	return params.Len() == 1 && partIn(params.At(0).Type()) == PooledContext ||
		params.Len() == 2 && partIn(params.At(0).Type()) == ResponseOut && partIn(params.At(1).Type()) == WholeRequest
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
	callee := engine.CalleeOf(&call.Call)
	return callee != nil && WritesLog(callee.Name())
}

var (
	// fillsFromRequest matches the methods that fill a struct from a request.
	fillsFromRequest = engine.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Context)": "Bind BindJSON BindQuery BindWith ShouldBind ShouldBindJSON ShouldBindQuery " +
			"ShouldBindWith ShouldBindBodyWith ShouldBindBodyWithJSON",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)": "Bind",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx)":           "BodyParser QueryParser",
		"(*github.com/gofiber/fiber/v3.Bind)":                                          "Body JSON Form Query All",
	})
	readsAll = engine.NewFuncSet(map[string]string{"io io/ioutil": "ReadAll"})
	// readsBody matches the methods that return the full body of a request.
	readsBody = engine.NewFuncSet(map[string]string{
		"(*github.com/gin-gonic/gin.Context)": "GetRawData",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Body BodyRaw",
	})
)

// FillsFromRequest reports whether call fills a struct from a request.
func FillsFromRequest(call *ssa.Call) bool {
	name := CalleeName(call)
	switch name {
	case "(*encoding/json.Decoder).Decode":
		decoder, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		return ok && CalleeName(decoder) == "encoding/json.NewDecoder" && isRequestBody(ArgsOf(&decoder.Call)[0])
	case "encoding/json.Unmarshal":
		data := engine.Origin(call.Call.Args[0])
		if result, ok := data.(*ssa.Extract); ok {
			data = result.Tuple
		}
		read, ok := data.(*ssa.Call)
		if !ok {
			return false
		}
		return GivesBody(read) || ReadsBody(read)
	}
	return fillsFromRequest.Has(name)
}

// GivesBody reports whether call is a method that returns the full body of a request.
func GivesBody(call *ssa.Call) bool { return readsBody.HasFunc(engine.CalleeOf(&call.Call)) }

// ReadsBody reports whether call reads the full body of a request from the field Body.
func ReadsBody(call *ssa.Call) bool {
	return readsAll.HasFunc(engine.CalleeOf(&call.Call)) && isRequestBody(ArgsOf(&call.Call)[0])
}

// isRequestBody reports whether v is the field Body of an http.Request, optionally wrapped in
// http.MaxBytesReader, io.LimitReader, or io.NopCloser.
func isRequestBody(v ssa.Value) bool {
	for range engine.MaxSteps {
		v = MadeFrom(v)
		call, ok := v.(*ssa.Call)
		if !ok {
			break
		}
		switch CalleeName(call) {
		case "net/http.MaxBytesReader":
			if len(call.Call.Args) > 1 {
				v = call.Call.Args[1]
				continue
			}
		case "io.LimitReader", "io.NopCloser", "io/ioutil.NopCloser":
			if len(call.Call.Args) > 0 {
				v = call.Call.Args[0]
				continue
			}
		}
		break
	}
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok || !strings.HasSuffix(addr.X.Type().String(), "net/http.Request") {
		return false
	}
	field, ok := engine.FieldVar(addr)
	return ok && field.Name() == "Body"
}

// CanRefuse reports whether instr is a call that can examine an argument and refuse it, such as
// validate.Var(id, "uuid").
func CanRefuse(instr ssa.Instruction) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	results := call.Call.Signature().Results()
	for i := range results.Len() {
		if basic, ok := results.At(i).Type().Underlying().(*types.Basic); IsError(results.At(i).Type()) || ok && basic.Kind() == types.Bool {
			return true
		}
	}
	return false
}

// ParsesAddress matches the functions that parse an address or its query.
var ParsesAddress = engine.NewFuncSet(map[string]string{"net/url": "Parse ParseRequestURI ParseQuery"})

// ReadsParsedText reports whether call gets a parameter from a text that this function parses, such as the address of a
// database, and not from a request:
//
//	params, err := url.ParseQuery(dsn[start:])
//	size := params.Get("cache_size")
func ReadsParsedText(call *ssa.Call) bool {
	if CalleeName(call) != "(net/url.Values).Get" {
		return false
	}
	values := engine.Origin(call.Call.Args[0])
	if query, ok := values.(*ssa.Call); ok && CalleeName(query) == "(*net/url.URL).Query" {
		values = engine.Origin(query.Call.Args[0])
	}
	parsed, ok := values.(*ssa.Extract)
	if !ok {
		return false
	}
	parse, ok := parsed.Tuple.(*ssa.Call)
	return ok && ParsesAddress.HasFunc(engine.CalleeOf(&parse.Call))
}
