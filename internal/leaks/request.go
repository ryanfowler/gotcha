package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A server ends a request when its handler returns. It then cancels the context of the
// request, closes the body, and uses the response for other work. A goroutine that the
// handler does not wait for must not use them:
//
//	func (s *server) create(w http.ResponseWriter, r *http.Request) {
//		go s.notify(r.Context(), user) // stops when create returns
//		w.WriteHeader(http.StatusCreated)
//	}

// requestPart is a part of a request that ends with the handler.
type requestPart int

const (
	noPart        requestPart = iota
	wholeRequest              // *http.Request
	requestCtx                // the context of a request
	requestBody               // the Body of a request
	responseOut               // http.ResponseWriter
	pooledContext             // the context of a web framework, which uses it again for other requests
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

// handlerPart returns the part of a request that a parameter of the handler fn holds.
func handlerPart(p *ssa.Parameter) requestPart {
	is := func(name string) bool { return engine.TypeIs(p.Type(), name) }
	switch {
	case is("*net/http.Request"):
		return wholeRequest
	case is("net/http.ResponseWriter"):
		return responseOut
	case slices.ContainsFunc(pooledContexts, is):
		return pooledContext
	case is("context.Context") && isRPC(p.Parent()):
		return requestCtx
	}
	return noPart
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

// isHandler reports whether a request ends when fn returns. A function that has only a
// request can also be a part of a client.
func isHandler(fn *ssa.Function) bool {
	request, response := false, false
	for _, p := range fn.Params {
		switch handlerPart(p) {
		case wholeRequest:
			request = true
		case responseOut:
			response = true
		case pooledContext, requestCtx:
			return true
		}
	}
	return request && response
}

// checkRequestUses reports the goroutines of a handler that use a request after its end.
func (c *checker) checkRequestUses() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) || !isHandler(fn) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if start, ok := instr.(*ssa.Go); ok && !unreachableBlock(b) {
					c.checkRequestUse(fn, start)
				}
			}
		}
	}
}

func (c *checker) checkRequestUse(fn *ssa.Function, start *ssa.Go) {
	end := endsAfter(start)
	if end == nil || givesWait(fn, start) {
		return
	}
	u := requestUses{parts: make(map[ssa.Value]requestPart), seen: make(map[*ssa.Function]bool)}
	for _, p := range fn.Params {
		u.parts[p] = handlerPart(p)
	}
	if fn := start.Call.StaticCallee(); fn != nil && len(fn.Blocks) > 0 {
		u.call(&start.Call, 0)
	} else {
		u.examine(start, 0)
	}
	if u.use == nil || u.part == requestCtx && u.ends {
		return
	}
	var what, effect string
	switch u.part {
	case requestCtx:
		what, effect = "the context of the request", "the server cancels it when the handler returns, and this work then stops; use context.WithoutCancel, or a new context"
	case requestBody:
		what, effect = "the body of the request", "the server closes it when the handler returns; read it before the go statement"
	case responseOut:
		what, effect = "the response", "it is not valid after the handler returns; write the response in the handler"
	case pooledContext:
		what, effect = "the context of the web framework", "the framework uses it for another request after the handler returns; copy the data before the go statement"
	}
	c.emit(fn, report.RuleRequestUse, engine.PosOf(u.use), engine.Frame(fn).RelString(c.pass.Pkg),
		what+" is used after the handler can return",
		fmt.Sprintf("the goroutine that starts at %s uses %s, but the handler can return first at %s; %s", c.at(start.Pos()), what, c.at(engine.PosOf(end)), effect),
		[]report.Evidence{
			{Pos: start.Pos(), Label: "the handler starts a goroutine"},
			{Pos: engine.PosOf(end), Label: "the handler can return without a wait for it"},
			{Pos: engine.PosOf(u.use), Label: "the goroutine uses " + what, Kind: report.StepConflict},
		})
}

// givesWait reports whether fn returns a closure that can wait for the goroutine of start: both
// use the same channel or WaitGroup. The handler is then the caller of fn:
//
//	finish := keepAlive(w, r)
//	finish(work())
func givesWait(fn *ssa.Function, start *ssa.Go) bool {
	used := slices.Clone(start.Call.Args)
	if goroutine, ok := start.Call.Value.(*ssa.MakeClosure); ok {
		used = append(used, goroutine.Bindings...)
	}
	shares := func(closure *ssa.MakeClosure) bool {
		return slices.ContainsFunc(closure.Bindings, func(v ssa.Value) bool { return canSignal(v.Type()) && slices.Contains(used, v) })
	}
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			return false
		}
		for i := range ret.Results {
			closure, ok := engine.ReturnedValue(ret, i).(*ssa.MakeClosure)
			if ok && shares(closure) && slices.ContainsFunc(closure.Fn.(*ssa.Function).Blocks, func(b *ssa.BasicBlock) bool {
				return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool { return waitsHere(instr, 0) })
			}) {
				return true
			}
		}
		return false
	})
}

// canSignal reports whether t is a channel or a WaitGroup, or a pointer to one of them.
func canSignal(t types.Type) bool {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	_, channel := t.Underlying().(*types.Chan)
	return channel || typeIs(t, "sync.WaitGroup")
}

// longName matches the names of functions that can run for the rest of the request.
var longName = nameWords{matchCase: true, is: words("Do"), starts: words("Read Recv Receive Next Scan Accept Serve Copy Listen Stream Proxy")}

// endsAfter returns a return statement that the function can reach soon after start. It
// returns nil if the function can wait after start on any path, or can call code that takes
// as long as the goroutine: its author then thought about the end of the goroutine.
func endsAfter(start *ssa.Go) ssa.Instruction {
	fn := start.Parent()
	delays := func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			return waitsHere(instr, 0)
		}
		if _, isGo := instr.(*ssa.Go); isGo {
			return false
		}
		name := ""
		if callee := calleeOf(call.Common()); callee != nil {
			name = callee.Name()
			if callee.Pkg() != nil && callee.Pkg().Path() == "sync" && strings.HasSuffix(name, "ock") || name == "Close" {
				return false
			}
		}
		return longName.matches(name) || waitsHere(instr, 0)
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, deferred := instr.(*ssa.Defer); delays(instr) && (deferred || engine.MayPrecede(start, instr, nil)) {
				return nil
			}
		}
	}
	for _, b := range fn.Blocks {
		if b == fn.Recover {
			continue
		}
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && engine.Reaches(start, ret, never, nil) {
			return ret
		}
	}
	return nil
}

// maxUseCalls is the number of calls that requestUses follows from the goroutine.
const maxUseCalls = 3

// requestUses finds the first use of a part of a request in a goroutine.
type requestUses struct {
	parts map[ssa.Value]requestPart // the part that each known value holds
	seen  map[*ssa.Function]bool
	use   ssa.Instruction
	part  requestPart
	// ends is true if the goroutine examines whether the context is done. Its author
	// expects that the request ends first.
	ends bool
}

// of returns the part of a request that v holds.
func (u *requestUses) of(v ssa.Value) requestPart {
	v = engine.Origin(v)
	part, known := u.parts[v]
	if !known {
		u.parts[v] = noPart // a variable can get a value that is made from the variable
		part = u.find(v)
		u.parts[v] = part
	}
	return part
}

// find returns the part of a request that v holds, for a value that is not in u.parts.
func (u *requestUses) find(v ssa.Value) requestPart {
	switch x := v.(type) {
	case *ssa.MakeInterface:
		return u.of(x.X)
	case *ssa.ChangeInterface:
		return u.of(x.X)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && x.Index == 0 {
			return u.derived(call)
		}
	case *ssa.Call:
		return u.derived(x)
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		if !ok || x.Op != token.MUL {
			return noPart
		}
		v, ok := engine.FieldVar(field)
		if !ok {
			return noPart
		}
		name := v.Name()
		switch u.of(field.X) {
		case wholeRequest:
			if name == "Body" {
				return requestBody
			}
		case pooledContext:
			switch name {
			case "Request":
				return wholeRequest
			case "Writer":
				return responseOut
			}
		}
	}
	return noPart
}

// derived returns the part of a request that the first result of a call holds.
func (u *requestUses) derived(call *ssa.Call) requestPart {
	common := &call.Call
	callee := calleeOf(common)
	if callee == nil {
		return noPart
	}
	args := common.Args
	if common.IsInvoke() {
		args = append([]ssa.Value{common.Value}, args...)
	}
	if len(args) == 0 {
		return noPart
	}
	name := callee.Name()
	switch u.of(args[0]) {
	case wholeRequest:
		if name == "Context" {
			return requestCtx
		}
	case pooledContext:
		switch name {
		case "Request": // echo
			return wholeRequest
		case "Response", "UserContext":
			return noPart
		}
	case requestCtx:
		if callee.Pkg() != nil && callee.Pkg().Path() == "context" && name != "WithoutCancel" {
			return requestCtx
		}
	}
	if name == "Start" && len(args) > 1 && u.of(args[1]) == requestCtx { // a tracer
		return requestCtx
	}
	return noPart
}

// call examines the function that a call or a go statement runs.
func (u *requestUses) call(common *ssa.CallCommon, depth int) {
	fn := common.StaticCallee()
	if fn == nil || u.seen[fn] {
		return
	}
	u.seen[fn] = true
	for i, arg := range common.Args {
		if i < len(fn.Params) {
			u.parts[fn.Params[i]] = u.of(arg)
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			u.examine(instr, depth)
		}
	}
}

// found records the use of a part. A use of the context is only a defect if the goroutine
// does not examine the context, so a use of another part is better.
func (u *requestUses) found(instr ssa.Instruction, part requestPart) {
	if u.use == nil || u.part == requestCtx && part != requestCtx {
		u.use, u.part = instr, part
	}
}

func (u *requestUses) examine(instr ssa.Instruction, depth int) {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return
	}
	common := call.Common()
	callee := calleeOf(common)
	if common.IsInvoke() {
		switch part := u.of(common.Value); part {
		case requestCtx:
			u.ends = u.ends || callee.Name() == "Done" || callee.Name() == "Err"
			return
		case requestBody:
			if callee.Name() == "Read" {
				u.found(instr, part)
			}
			return
		case responseOut, pooledContext:
			u.found(instr, part)
			return
		}
	}
	if callee == nil {
		return
	}
	if fn := common.StaticCallee(); fn != nil && len(fn.Blocks) > 0 && depth < maxUseCalls {
		if slices.ContainsFunc(common.Args, func(arg ssa.Value) bool { return u.of(arg) != noPart }) {
			u.call(common, depth+1)
		}
		return
	}
	for i, arg := range common.Args {
		switch part := u.of(arg); part {
		case requestCtx:
			if worksWith(callee) {
				u.found(instr, part)
			}
		case requestBody, responseOut:
			u.found(instr, part)
		case pooledContext:
			// A copy is valid after the request, but the copy itself must be first.
			if i == 0 && callee.Signature().Recv() != nil {
				u.found(instr, part)
			}
		}
	}
}

// logName matches the names of functions that use a context only for its values.
var logName = nameWords{is: words("start add"), starts: words("debug info warn error fatal trace print log with from ctx record observe inject extract newincoming newoutgoing"), contains: words("logger span metadata requestid traceid")}

// logPath matches the import paths of packages for logs, traces, and metrics.
var logPath = nameWords{matchCase: true, contains: words("log otel opentelemetry trac metric sentry")}

// worksWith reports whether a function that gets a context can stop when the context is
// done. A logger, for example, only takes values from the context.
func worksWith(callee *types.Func) bool {
	results := callee.Signature().Results()
	if logName.matches(callee.Name()) || results.Len() > 0 && engine.TypeIs(results.At(0).Type(), "context.Context") {
		return false
	}
	return callee.Pkg() == nil || !strings.HasSuffix(callee.Pkg().Name(), "context") && !logPath.matches(callee.Pkg().Path())
}

// ofLogger matches the names of functions that work with a logger or a trace.
var ofLogger = nameWords{matchCase: true, is: words("RecordError"), contains: words("logger Logger span Span")}

// logVerbs has the starts of the names of functions that write to a log.
var logVerbs = words("debug info warn warning error fatal trace print log")

// writesLog reports whether name is that of a function that writes to a log or a trace, such as Infof or
// LogRequest, and not informs.
func writesLog(name string) bool {
	return ofLogger.matches(name) || slices.ContainsFunc(logVerbs, func(verb string) bool {
		form, ok := cutPrefixFold(name, verb)
		return ok && (form == "" || form == "f" || form == "ln" || form == "w" || isUpper(form[0]))
	})
}

// isLogCall reports whether a call writes to a log, or runs a built-in function.
func isLogCall(call *ssa.Call) bool {
	if _, builtin := call.Call.Value.(*ssa.Builtin); builtin {
		return true
	}
	callee := calleeOf(&call.Call)
	return callee != nil && writesLog(callee.Name())
}
