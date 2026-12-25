package engine

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// Limit is a rule in the documentation of a library: only one goroutine at a
// time can use a part of an object.
type Limit struct {
	Part  string // the name of the part
	Verb  string // what a use does to the object, in messages
	Text  string // the rule
	Write bool   // the use gives data to the object
}

var (
	websocketWriter = &Limit{"writer", "written", "only one goroutine at a time can write messages to a websocket connection", true}
	websocketReader = &Limit{"reader", "read", "only one goroutine at a time can read messages from a websocket connection", false}
	streamSender    = &Limit{"sender", "written", "only one goroutine at a time can send to a gRPC stream", true}
	streamReceiver  = &Limit{"receiver", "read", "only one goroutine at a time can receive from a gRPC stream", false}

	// ResponseWriter is the limit of http.ResponseWriter.
	ResponseWriter = &Limit{"writer", "written", "only one goroutine at a time can write to an http.ResponseWriter", true}
)

// ExclusiveCall returns the object of a call that only one goroutine at a time can
// make, and the limit that applies. The limit is nil for all other calls.
func ExclusiveCall(common *ssa.CallCommon) (ssa.Value, *Limit) {
	var m *types.Func
	var object ssa.Value
	if common.IsInvoke() {
		m, object = common.Method, common.Value
	} else if callee := common.StaticCallee(); callee != nil {
		m, _ = callee.Object().(*types.Func)
		if strings.HasPrefix(callee.Synthetic, "bound method") {
			mc, ok := common.Value.(*ssa.MakeClosure)
			if !ok || len(mc.Bindings) != 1 {
				return nil, nil
			}
			object = mc.Bindings[0]
		} else if len(common.Args) > 0 {
			object = common.Args[0]
		}
	}
	if m == nil || m.Pkg() == nil || object == nil {
		return nil, nil
	}
	switch {
	case m.Signature().Recv() == nil:
		if !writesToFirst(m) {
			return nil, nil
		}
		if c, ok := object.(*ssa.ChangeInterface); ok {
			object = c.X
		}
		if isNamed(object.Type(), "net/http", "ResponseWriter") {
			return object, ResponseWriter
		}
	case isNamed(object.Type(), "net/http", "ResponseWriter"):
		switch m.Name() {
		case "Write", "WriteHeader":
			return object, ResponseWriter
		}
	case isWebsocketConn(m.Signature().Recv().Type()) && isWebsocketConn(object.Type()):
		switch m.Name() {
		case "WriteMessage", "WriteJSON", "WritePreparedMessage", "NextWriter":
			return object, websocketWriter
		case "ReadMessage", "ReadJSON", "NextReader":
			return object, websocketReader
		}
	case isStream(object.Type()):
		switch m.Name() {
		case "Send", "SendMsg", "SendAndClose", "CloseSend":
			return object, streamSender
		case "Recv", "RecvMsg":
			return object, streamReceiver
		}
	}
	return nil, nil
}

func isWebsocketConn(t types.Type) bool {
	ptr, ok := types.Unalias(t).(*types.Pointer)
	return ok && (isNamed(ptr.Elem(), "github.com/gorilla/websocket", "Conn") || isNamed(ptr.Elem(), "github.com/fasthttp/websocket", "Conn"))
}

func isNamed(t types.Type, pkg, name string) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == pkg && named.Obj().Name() == name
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
