package security

import (
	"go/token"
	"go/types"
	"slices"
	"strconv"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const websocketConns = "(*github.com/gorilla/websocket.Conn) (*github.com/fasthttp/websocket.Conn) (*github.com/coder/websocket.Conn) (*nhooyr.io/websocket.Conn)"

var (
	opensWebSocket = engine.NewFuncSet(map[string]string{
		"(*github.com/gorilla/websocket.Upgrader) (*github.com/fasthttp/websocket.FastHTTPUpgrader)": "Upgrade",
		"github.com/coder/websocket nhooyr.io/websocket":                                             "Accept",
	})
	dialsWebSocket = engine.NewFuncSet(map[string]string{
		"(*github.com/gorilla/websocket.Dialer) (*github.com/fasthttp/websocket.Dialer)": "Dial DialContext",
		"github.com/coder/websocket nhooyr.io/websocket":                                 "Dial",
	})
	// readsMessage matches the methods with the results type, message, and error.
	readsMessage = engine.NewFuncSet(map[string]string{websocketConns: "ReadMessage Read"})
	// decodesMessage matches the functions that read a message into the variable that is the last argument.
	decodesMessage = engine.NewFuncSet(map[string]string{
		websocketConns: "ReadJSON",
		"github.com/coder/websocket/wsjson nhooyr.io/websocket/wsjson": "Read",
	})
	decodesJSON = engine.NewFuncSet(map[string]string{"(*encoding/json.Decoder)": "Decode"})
	unmarshals  = engine.NewFuncSet(map[string]string{"encoding/json": "Unmarshal"})
	readsLine   = engine.NewFuncSet(map[string]string{"(*bufio.Reader)": "ReadString ReadBytes ReadLine"})
	scansLine   = engine.NewFuncSet(map[string]string{"(*bufio.Scanner)": "Text Bytes"})
	// usesMessage matches the methods of a WebSocket that fail if the client closes it.
	usesMessage = engine.NewFuncSet(map[string]string{
		websocketConns: "ReadMessage ReadJSON WriteMessage WriteJSON Read Write",
		"github.com/coder/websocket/wsjson nhooyr.io/websocket/wsjson": "Read Write",
	})
	// usesConn matches the functions that fail if the client closes the connection that is one of the arguments.
	usesConn = engine.NewFuncSet(map[string]string{
		"(net.Conn) (*net.TCPConn) (io.Reader) (io.Writer)": "Read Write",
		"(*crypto/tls.Conn)": "Read Write Handshake HandshakeContext",
		"(*bufio.Reader) (*bufio.Writer) (*bufio.ReadWriter)": "Read ReadString ReadBytes ReadLine ReadByte ReadRune Peek Write WriteString Flush",
		"(*bufio.Scanner)": "Err",
		"(*encoding/json.Decoder) (*encoding/gob.Decoder)": "Decode",
		"(*encoding/json.Encoder) (*encoding/gob.Encoder)": "Encode",
		"io":              "ReadFull ReadAtLeast ReadAll Copy CopyN WriteString",
		"io/ioutil":       "ReadAll",
		"fmt":             "Fprint Fprintf Fprintln",
		"encoding/binary": "Read Write",
	})
	exits = engine.NewFuncSet(map[string]string{"os": "Exit"})
	// trimsText matches the functions whose result can be empty if their first argument is not correct.
	trimsText = engine.NewFuncSet(map[string]string{
		"strings": "TrimSpace Trim TrimRight TrimLeft TrimSuffix TrimPrefix ToLower ToUpper Replace ReplaceAll",
		"bytes":   "TrimSpace Trim TrimRight TrimLeft TrimSuffix TrimPrefix ToLower ToUpper Replace ReplaceAll",
	})
	splitsWords = engine.NewFuncSet(map[string]string{"strings bytes": "Fields"})
)

// maxMessageDepth is the number of calls between the goroutine that reads a message and the function that uses it.
const maxMessageDepth = 4

// CheckClientStops reports the code of a server with which one client can stop the complete server. The code ends the process
// if the connection of the client fails:
//
//	go client.read()
//	...
//	func (c *client) read() {
//		_, data, err := c.conn.ReadMessage()
//		if err != nil {
//			log.Fatal(err) // the client closed the connection
//		}
//
// Or the code panics if a message does not have the expected form, as in message["room"].(string). The server net/http
// recovers from a panic of a handler, but not from that of a goroutine that a handler starts.
func CheckClientStops(c *inspect.Checker) {
	m := clientStops{c: c}
	c.EachInstr(func(fn *ssa.Function, instr ssa.Instruction) {
		if slices.Contains(m.reported, fn) || isForTests(c, fn, instr.Pos()) {
			return
		}
		cause, exits := m.failureOf(instr)
		if cause == "" {
			cause = m.panicOf(fn, instr)
		}
		if cause == "" {
			return
		}
		start := m.goroutineOf(fn, exits, 0)
		if start == nil {
			return
		}
		m.reported = append(m.reported, fn)
		effect := "this code panics if " + cause + ", and no code recovers from a panic in the goroutine that starts at " + c.At(start.Pos())
		if exits {
			effect = "this code ends the process if " + cause
		}
		c.Emit(fn, report.RuleClientStopsServer, instr.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"one client can stop the server",
			effect+", so one client stops the server for all clients",
			[]report.Evidence{
				{Pos: start.Pos(), Label: "this goroutine serves a client"},
				{Pos: instr.Pos(), Label: "a client can stop the process here", Kind: report.StepConflict},
			})
	})
}

// clientStops finds the places at which a client can stop the process.
type clientStops struct {
	c        *inspect.Checker
	origins  *connOrigins
	servesWS *bool
	reported []*ssa.Function
}

// failureOf returns the words for the failure of the connection of a client after which instr ends the process or panics, or
// "". exits reports whether instr ends the process.
func (m *clientStops) failureOf(instr ssa.Instruction) (cause string, exits bool) {
	err, exits := stopsFor(instr)
	if err == nil {
		// The function that instr calls can do this for an error, as in checkError(err).
		call, ok := instr.(*ssa.Call)
		if !ok {
			return "", false
		}
		callee := call.Call.StaticCallee()
		if callee == nil {
			return "", false
		}
		for i, param := range callee.Params {
			if inspect.IsError(param.Type()) && engine.AnyInstr(callee, func(instr ssa.Instruction) bool {
				var checked ssa.Value
				checked, exits = stopsFor(instr)
				return checked == ssa.Value(param)
			}) {
				err = call.Call.Args[i]
				break
			}
		}
	}
	if err == nil {
		return "", false
	}
	err = engine.Origin(err)
	if result, ok := err.(*ssa.Extract); ok {
		err = result.Tuple
	}
	call, ok := err.(*ssa.Call)
	if !ok {
		return "", false
	}
	callee := engine.CalleeOf(&call.Call)
	switch {
	case usesMessage.HasFunc(callee) && m.servesWebSockets(),
		usesConn.HasFunc(callee) && (call.Call.IsInvoke() && m.isFromClient(call.Call.Value) || slices.ContainsFunc(inspect.ArgsOf(&call.Call), m.isFromClient)):
		return "the client closes the connection", exits
	case unmarshals.HasFunc(callee) && m.isText(call.Call.Args[0], call):
		return "the message of a client is not correct", exits
	}
	return "", false
}

// stopsFor returns the error that is not nil whenever instr panics or ends the process, or nil if instr does not do this.
// exits reports whether instr ends the process.
func stopsFor(instr ssa.Instruction) (err ssa.Value, exits bool) {
	switch x := instr.(type) {
	case *ssa.Panic:
		if engine.StoppingCall(x) != nil {
			return nil, false
		}
		return inspect.FailureBefore(x), false
	case *ssa.Call:
		if endsServer(x) {
			return inspect.FailureBefore(x), true
		}
	}
	return nil, false
}

func endsServer(call *ssa.Call) bool {
	return inspect.LogsFatal(call) || exits.HasFunc(engine.CalleeOf(&call.Call))
}

// panicOf returns the words for the messages of a client for which instr panics, or "".
func (m *clientStops) panicOf(fn *ssa.Function, instr ssa.Instruction) string {
	switch x := instr.(type) {
	case *ssa.TypeAssert:
		if x.CommaOk {
			return ""
		}
		root := rootOf(x.X)
		if root == nil {
			return ""
		}
		if entry, ok := engine.Origin(x.X).(*ssa.Lookup); ok {
			key, ok := inspect.StringConst(entry.Index)
			if ok && !entry.CommaOk && m.isMessage(root, x, 0) && !m.examinesEntry(root, key, 0) {
				return "the message has no correct value for \"" + key + "\""
			}
		} else if field := messageField(x.X); field != nil && m.isMessage(root, x, 0) && !m.examinesFieldType(root, field, 0) {
			return "the field " + field.Name() + " of the message has a different type"
		}
	case *ssa.IndexAddr:
		index, ok := inspect.IntConst(x.Index)
		if !ok {
			return ""
		}
		if split, ok := engine.Origin(x.X).(*ssa.Call); ok {
			callee := engine.CalleeOf(&split.Call)
			words := splitsWords.HasFunc(callee)
			if words || splitsParts.HasFunc(callee) {
				text := split.Call.Args[0]
				if !words && index == 0 || countsParts(fn, split) || !m.isText(text, x) || m.examinesText(text, index == 0, 0) {
					return ""
				}
				if index == 0 {
					return "the message has no words"
				}
				return "the message has less than " + strconv.FormatInt(index+1, 10) + " parts"
			}
		}
		if m.isWebSocketText(x.X, x) && !m.examinesText(x.X, true, 0) {
			return "the message is too short"
		}
	case *ssa.Slice:
		if (isPositive(x.Low) || isPositive(x.High)) && m.isWebSocketText(x.X, x) && !m.examinesText(x.X, true, 0) {
			return "the message is too short"
		}
	}
	return ""
}

// isPositive reports whether v is a constant that is larger than 0. v is nil for a slice without this limit.
func isPositive(v ssa.Value) bool {
	if v == nil {
		return false
	}
	number, ok := inspect.IntConst(v)
	return ok && number > 0
}

// goroutineOf returns the statement that starts a goroutine in which fn runs. If exits is false, it returns nil if a function
// of the goroutine recovers from a panic. depth is the number of calls between fn and the function with the panic.
func (m *clientStops) goroutineOf(fn *ssa.Function, exits bool, depth int) ssa.Instruction {
	if depth > maxMessageDepth || !exits && recovers(fn) {
		return nil
	}
	callers := m.c.FindCallers()[fn]
	for _, user := range callers {
		switch x := user.(type) {
		case *ssa.Go:
			if x.Call.StaticCallee() == fn {
				return x
			}
		case *ssa.MakeClosure:
			for _, ref := range *x.Referrers() {
				if start, ok := ref.(*ssa.Go); ok && start.Call.Value == ssa.Value(x) {
					return start
				}
			}
		}
	}
	for _, user := range callers {
		if call, ok := user.(*ssa.Call); ok && call.Call.StaticCallee() == fn && call.Parent() != fn {
			if start := m.goroutineOf(call.Parent(), exits, depth+1); start != nil {
				return start
			}
		}
	}
	return nil
}

// eachArgument calls visit for the arguments that the functions of the package give to param, until visit returns true.
func (m *clientStops) eachArgument(param *ssa.Parameter, visit func(arg ssa.Value, call ssa.Instruction) bool) bool {
	fn := param.Parent()
	index := slices.Index(fn.Params, param)
	return slices.ContainsFunc(m.c.FindCallers()[fn], func(user ssa.Instruction) bool {
		call, ok := user.(ssa.CallInstruction)
		return ok && call.Common().StaticCallee() == fn && index < len(call.Common().Args) && visit(call.Common().Args[index], user)
	})
}

// isMessage reports whether the variable or the parameter data has the values of a message of a client before the
// instruction at.
func (m *clientStops) isMessage(data ssa.Value, at ssa.Instruction, depth int) bool {
	if param, ok := data.(*ssa.Parameter); ok {
		return depth < maxMessageDepth && m.eachArgument(param, func(arg ssa.Value, call ssa.Instruction) bool {
			root := rootOf(arg)
			return root != nil && m.isMessage(root, call, depth+1)
		})
	}
	variable, ok := data.(*ssa.Alloc)
	return ok && engine.AnyInstr(variable.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || len(call.Call.Args) == 0 || inspect.MadeFrom(call.Call.Args[len(call.Call.Args)-1]) != data ||
			call.Parent() == at.Parent() && !inspect.CanFollow(call, at) {
			return false
		}
		callee := engine.CalleeOf(&call.Call)
		return decodesMessage.HasFunc(callee) && m.servesWebSockets() ||
			decodesJSON.HasFunc(callee) && m.isFromClient(call.Call.Args[0]) ||
			unmarshals.HasFunc(callee) && m.isText(call.Call.Args[0], call)
	})
}

// sourceText follows a text to the value from which the code makes it, such as the message in strings.TrimSpace(string(message)).
func sourceText(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		v = engine.Origin(inspect.Unconverted(engine.Origin(v)))
		call, ok := v.(*ssa.Call)
		if !ok || !trimsText.HasFunc(engine.CalleeOf(&call.Call)) {
			return v
		}
		v = call.Call.Args[0]
	}
	return v
}

// sameSource reports whether two results of sourceText are the same text: one value, or two results of a bufio.Scanner that no
// code uses between them, except to get its text.
func sameSource(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	first, ok := a.(*ssa.Call)
	second, ok2 := b.(*ssa.Call)
	if !ok || !ok2 || first.Parent() != second.Parent() || !scansLine.HasFunc(engine.CalleeOf(&first.Call)) || !scansLine.HasFunc(engine.CalleeOf(&second.Call)) {
		return false
	}
	scanner := engine.Origin(first.Call.Args[0])
	isScanner := func(v ssa.Value) bool { return engine.Origin(v) == scanner }
	moves := func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		return ok && !scansLine.HasFunc(engine.CalleeOf(call.Common())) && slices.ContainsFunc(inspect.ArgsOf(call.Common()), isScanner)
	}
	return isScanner(second.Call.Args[0]) && (engine.Reaches(first, second, moves, nil) || engine.Reaches(second, first, moves, nil))
}

// isWebSocketText reports whether v is a complete message of a WebSocket. The other texts have a minimum length, or are
// a buffer with a fixed length.
func (m *clientStops) isWebSocketText(v ssa.Value, at ssa.Instruction) bool {
	v = sourceText(v)
	if param, ok := v.(*ssa.Parameter); ok && !isTextType(param.Type()) {
		return false
	}
	return m.isClientText(v, at, true, 0)
}

func isTextType(t types.Type) bool {
	switch t := t.Underlying().(type) {
	case *types.Basic:
		return t.Info()&types.IsString != 0
	case *types.Slice:
		elem, ok := t.Elem().Underlying().(*types.Basic)
		return ok && elem.Kind() == types.Byte
	}
	return false
}

// isText reports whether v is a text that a client sends.
func (m *clientStops) isText(v ssa.Value, at ssa.Instruction) bool {
	return m.isClientText(v, at, false, 0)
}

// isClientText reports whether v is a text that a client sends before the instruction at. If webSocket is true, only the
// complete messages of a WebSocket are correct.
func (m *clientStops) isClientText(v ssa.Value, at ssa.Instruction, webSocket bool, depth int) bool {
	index := -1
	switch x := sourceText(v).(type) {
	case *ssa.Parameter:
		return depth < maxMessageDepth && isTextType(x.Type()) && m.eachArgument(x, func(arg ssa.Value, call ssa.Instruction) bool {
			return m.isClientText(arg, call, webSocket, depth+1)
		})
	case *ssa.Slice: // the used part of a buffer
		reader := readerOf(x, at)
		return !webSocket && reader != nil && m.isFromClient(reader)
	case *ssa.Extract:
		index, v = x.Index, x.Tuple
	case *ssa.Call:
		v = x
	default:
		return false
	}
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	switch callee := engine.CalleeOf(&call.Call); {
	case readsMessage.HasFunc(callee):
		return index == 1 && m.servesWebSockets()
	case webSocket:
		return false
	case readsLine.HasFunc(callee):
		return index == 0 && m.isFromClient(call.Call.Args[0])
	case scansLine.HasFunc(callee):
		return m.isFromClient(call.Call.Args[0])
	}
	return false
}

// isFromClient reports whether v is, or uses, a connection that the server accepts. A program that accepts only one connection
// is not a server for more than one client.
func (m *clientStops) isFromClient(v ssa.Value) bool {
	if m.origins == nil {
		m.origins = &connOrigins{callers: m.c.FindCallers(), stores: storesByField(m.c)}
	}
	return slices.ContainsFunc(m.origins.of(v), func(origin ssa.Value) bool {
		return isAccepted(origin) && m.c.Prog.InLoop(origin.(*ssa.Extract))
	}) && !hasOnlyLocalClients(m.c)
}

// servesWebSockets reports whether the package opens WebSockets as a server, but not as a client. The messages of a server
// are usually correct.
func (m *clientStops) servesWebSockets() bool {
	if m.servesWS == nil {
		opens, dials := false, false
		m.c.EachNamedCall(func(_ *ssa.Function, call *ssa.Call, _ string) {
			callee := engine.CalleeOf(&call.Call)
			opens = opens || opensWebSocket.HasFunc(callee)
			dials = dials || dialsWebSocket.HasFunc(callee)
		})
		serves := opens && !dials
		m.servesWS = &serves
	}
	return *m.servesWS
}

// examinesEntry reports whether the function of data, or a function that gives data to it, possibly examines the entry with
// this key.
func (m *clientStops) examinesEntry(data ssa.Value, key string, depth int) bool {
	if examinesEntryOf(m.c.Pass, data, key) {
		return true
	}
	param, ok := data.(*ssa.Parameter)
	return ok && depth < maxMessageDepth && m.eachArgument(param, func(arg ssa.Value, _ ssa.Instruction) bool {
		root := rootOf(arg)
		return root != nil && m.examinesEntry(root, key, depth+1)
	})
}

// examinesFieldType reports whether the function of data, or a function that gives data to it, possibly examines the type of
// the value in field, or gives the field a different value.
func (m *clientStops) examinesFieldType(data ssa.Value, field *types.Var, depth int) bool {
	isField := func(v ssa.Value) bool { return messageField(v) == field }
	isData := func(v ssa.Value) bool { return isField(v) || rootOf(v) == data }
	examines := func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.TypeAssert:
			return x.CommaOk && isField(x.X)
		case *ssa.BinOp:
			return isField(x.X) || isField(x.Y)
		case *ssa.Store:
			address, ok := x.Addr.(*ssa.FieldAddr)
			if !ok {
				return false
			}
			stored, ok := engine.FieldVar(address)
			return ok && stored == field
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			return inspect.CanRefuse(x) && !fillsMessage(callee) &&
				slices.ContainsFunc(inspect.ArgsOf(&x.Call), isData)
		}
		return false
	}
	if anyInstrNear(data.Parent(), examines) {
		return true
	}
	param, ok := data.(*ssa.Parameter)
	return ok && depth < maxMessageDepth && m.eachArgument(param, func(arg ssa.Value, _ ssa.Instruction) bool {
		root := rootOf(arg)
		return root != nil && m.examinesFieldType(root, field, depth+1)
	})
}

// fillsMessage reports whether callee reads a message into a variable. An error of it does not tell about a missing value.
func fillsMessage(callee *types.Func) bool {
	return decodesMessage.HasFunc(callee) || decodesJSON.HasFunc(callee) || unmarshals.HasFunc(callee)
}

// messageField is loadedField, also for a struct that is not a pointer.
func messageField(v ssa.Value) *types.Var {
	if read, ok := engine.Origin(v).(*ssa.Field); ok {
		if owner, ok := read.X.Type().Underlying().(*types.Struct); ok {
			return owner.Field(read.Field)
		}
	}
	return loadedField(v)
}

// countsParts reports whether fn examines the number of parts of split.
func countsParts(fn *ssa.Function, split *ssa.Call) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		return (inspect.IsBuiltin(&call.Call, "len") || inspect.CanRefuse(call)) && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
			other, ok := engine.Origin(arg).(*ssa.Call)
			return ok && (other == split || engine.CalleeOf(&other.Call) == engine.CalleeOf(&split.Call) && sameSource(sourceText(other.Call.Args[0]), sourceText(split.Call.Args[0])))
		})
	})
}

// examinesText reports whether the function of text, or a function that gives text to it, possibly refuses a text with an
// incorrect form. If length is true, an examination of the length is sufficient.
func (m *clientStops) examinesText(text ssa.Value, length bool, depth int) bool {
	source := sourceText(text)
	instr, ok := source.(interface{ Parent() *ssa.Function })
	if !ok {
		return false
	}
	same := func(v ssa.Value) bool { return sameSource(sourceText(v), source) }
	examines := engine.AnyInstr(instr.Parent(), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Call:
			if inspect.IsBuiltin(&x.Call, "len") {
				return length && same(x.Call.Args[0])
			}
			callee := engine.CalleeOf(&x.Call)
			if callee == nil || unmarshals.HasFunc(callee) || !slices.ContainsFunc(inspect.ArgsOf(&x.Call), same) {
				return false
			}
			result, ok := x.Type().Underlying().(*types.Basic)
			return inspect.CanRefuse(x) || ok && result.Info()&types.IsInteger != 0
		case *ssa.BinOp:
			return length && x.Op != token.ADD && (same(x.X) || same(x.Y))
		}
		return false
	})
	if examines {
		return true
	}
	param, ok := source.(*ssa.Parameter)
	return ok && depth < maxMessageDepth && m.eachArgument(param, func(arg ssa.Value, _ ssa.Instruction) bool {
		return m.examinesText(arg, length, depth+1)
	})
}
