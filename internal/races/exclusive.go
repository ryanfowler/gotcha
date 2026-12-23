package races

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// limit is a rule in the documentation of a library: only one goroutine at a
// time can use a part of an object.
type limit struct {
	part string // the name of the part
	verb string // what a use does to the object, in messages
	text string // the rule
}

var (
	websocketWriter = &limit{"writer", "written", "only one goroutine at a time can write messages to a websocket connection"}
	websocketReader = &limit{"reader", "read", "only one goroutine at a time can read messages from a websocket connection"}
	streamSender    = &limit{"sender", "written", "only one goroutine at a time can send to a gRPC stream"}
	streamReceiver  = &limit{"receiver", "read", "only one goroutine at a time can receive from a gRPC stream"}
	responseWriter  = &limit{"writer", "written", "only one goroutine at a time can write to an http.ResponseWriter"}
)

// exclusiveUse is a call that a limit applies to.
type exclusiveUse struct {
	object ssa.Value
	limit  *limit
	// order is what the call contributes to the order of events. Only an
	// argument other than the object can contribute.
	order order
}

// exclusive returns the exclusive use of an object by a call. It knows:
//
//   - A connection of github.com/gorilla/websocket and of its copy
//     github.com/fasthttp/websocket. Two writes at the same time cause a
//     panic. Close and WriteControl can run at the same time as all methods.
//   - A stream of gRPC.
//   - An http.ResponseWriter.
//
// The libraries use locks for their own state. These locks do not order the
// calls of the program. A different implementation of such an interface can
// have a lock that does, and then the call is not an exclusive use.
func (o *orders) exclusive(instr ssa.CallInstruction) (exclusiveUse, bool) {
	common := instr.Common()
	use, ok := libraryUse(common)
	if !ok {
		return exclusiveUse{}, false
	}
	var callees []*ssa.Function
	switch {
	case common.IsInvoke():
		callees = o.prog.Callees(instr)
	case use.limit == responseWriter:
		callees = o.writers // the function calls Write of an unknown implementation
	}
	for _, callee := range callees {
		if o.synchronizes(callee) {
			return exclusiveUse{}, false
		}
	}
	return use, true
}

// synchronizes reports whether an implementation of a method orders the calls
// of the program.
func (o *orders) synchronizes(callee *ssa.Function) bool {
	if ord, local := o.funcs[callee]; local {
		return ord != order{}
	}
	if callee.Pkg == nil {
		return false
	}
	switch callee.Pkg.Pkg.Path() {
	case "net/http", "google.golang.org/grpc":
		return false
	}
	fact, ok := o.foreignFact(callee)
	return ok && channel(fact.Acquire)&byLock != 0
}

// implementsResponseWrite reports whether fn is the method Write of a type that
// implements http.ResponseWriter.
func implementsResponseWrite(fn *ssa.Function) bool {
	recv := fn.Signature.Recv()
	if recv == nil || fn.Name() != "Write" {
		return false
	}
	methods := types.NewMethodSet(recv.Type())
	return methods.Lookup(nil, "Header") != nil && methods.Lookup(nil, "WriteHeader") != nil
}

func libraryUse(common *ssa.CallCommon) (exclusiveUse, bool) {
	var m *types.Func
	var object ssa.Value
	if common.IsInvoke() {
		m, object = common.Method, common.Value
	} else if callee := common.StaticCallee(); callee != nil && len(common.Args) > 0 {
		m, _ = callee.Object().(*types.Func)
		object = common.Args[0]
	}
	if m == nil || m.Pkg() == nil {
		return exclusiveUse{}, false
	}
	var l *limit
	var ord order
	switch {
	case m.Signature().Recv() == nil:
		if !writesToFirst(m) {
			return exclusiveUse{}, false
		}
		if c, ok := object.(*ssa.ChangeInterface); ok {
			object = c.X
		}
		if isNamed(object.Type(), "net/http", "ResponseWriter") {
			l = responseWriter
		}
		if strings.HasPrefix(m.Name(), "Copy") && canSynchronize(common.Args[1].Type(), nil) {
			ord = unknownOrder // the source can wait for another goroutine
		}
	case isNamed(object.Type(), "net/http", "ResponseWriter"):
		switch m.Name() {
		case "Write", "WriteHeader":
			l = responseWriter
		}
	case recvName(m) == "Conn" && (m.Pkg().Path() == "github.com/gorilla/websocket" || m.Pkg().Path() == "github.com/fasthttp/websocket"):
		switch m.Name() {
		case "WriteMessage", "WriteJSON", "WritePreparedMessage", "NextWriter":
			l = websocketWriter
		case "ReadMessage", "ReadJSON", "NextReader":
			l = websocketReader
		}
	case isStream(object.Type()):
		switch m.Name() {
		case "Send", "SendMsg", "SendAndClose", "CloseSend":
			l = streamSender
		case "Recv", "RecvMsg":
			l = streamReceiver
		}
	}
	return exclusiveUse{object, l, ord}, l != nil
}

// writesToFirst reports whether a function of the standard library writes to
// its first argument.
func writesToFirst(fn *types.Func) bool {
	switch fn.Pkg().Path() {
	case "fmt":
		return strings.HasPrefix(fn.Name(), "Fprint")
	case "io":
		return fn.Name() == "WriteString" || strings.HasPrefix(fn.Name(), "Copy")
	case "net/http":
		return fn.Name() == "Error" || fn.Name() == "Redirect"
	}
	return false
}

// isStream reports whether t is an interface that contains the methods of a
// stream of gRPC, such as the stream type of generated code.
func isStream(t types.Type) bool {
	iface, ok := t.Underlying().(*types.Interface)
	if !ok {
		return false
	}
	for i := range iface.NumMethods() {
		if m := iface.Method(i); m.Name() == "SendMsg" {
			return m.Pkg() != nil && m.Pkg().Path() == "google.golang.org/grpc"
		}
	}
	return false
}
