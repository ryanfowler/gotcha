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
// calls of the program. A type of this package that implements such an
// interface can have a lock that does, and then the call is not an exclusive
// use.
func (o *orders) exclusive(instr ssa.CallInstruction) (exclusiveUse, bool) {
	use, ok := libraryUse(instr.Common())
	if !ok {
		return exclusiveUse{}, false
	}
	for _, callee := range o.prog.Callees(instr) {
		if o.funcs[callee] != (order{}) {
			return exclusiveUse{}, false
		}
	}
	return use, true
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
	return exclusiveUse{object, l}, l != nil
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
