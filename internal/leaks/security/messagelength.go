package security

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	acceptsConn = engine.NewFuncSet(map[string]string{"(net.Listener) (*net.TCPListener)": "Accept AcceptTCP"})
	opensPort   = engine.NewFuncSet(map[string]string{"net crypto/tls": "Listen", "(*net.ListenConfig)": "Listen"})
	// wrapsConn matches the functions whose result reads from the connection that is the first argument.
	wrapsConn = engine.NewFuncSet(map[string]string{"bufio": "NewReader NewReaderSize NewReadWriter", "crypto/tls": "Server"})
	// readsBytes matches the functions and methods that fill a buffer from a reader.
	readsBytes = engine.NewFuncSet(map[string]string{
		"io": "ReadFull ReadAtLeast",
		"(io.Reader) (net.Conn) (*net.TCPConn) (*bufio.Reader) (*crypto/tls.Conn)": "Read",
	})
	readsValue = engine.NewFuncSet(map[string]string{"encoding/binary": "Read"})
	// decodesLength matches the methods that give a number with 32 or 64 bits. The largest number of 16 bits is not a problem.
	decodesLength = engine.NewFuncSet(map[string]string{
		"(encoding/binary.bigEndian) (encoding/binary.littleEndian) (encoding/binary.nativeEndian) (encoding/binary.ByteOrder)": "Uint32 Uint64",
	})
)

// smallestLimit is the smallest number that can be a limit for the length of a message. A comparison with a smaller number
// examines if the message is too short.
const smallestLimit = 32

// CheckMessageLengths reports the buffers of a server whose size is a number from the client:
//
//	conn, err := listener.Accept()
//	...
//	io.ReadFull(conn, header)
//	length := binary.BigEndian.Uint32(header)
//	message := make([]byte, length) // up to 4 GB for a client that sends 4 bytes
func CheckMessageLengths(c *inspect.Checker) {
	var m *messageServer
	c.EachInstr(func(fn *ssa.Function, instr ssa.Instruction) {
		buffer, ok := instr.(*ssa.MakeSlice)
		if !ok {
			return
		}
		length, reader := lengthFrom(buffer.Len, buffer)
		if length == nil || hasLimit(fn, length) {
			return
		}
		if m == nil {
			m = &messageServer{callers: c.FindCallers(), stores: storesByField(c), local: hasOnlyLocalClients(c), seen: make(map[ssa.Value]bool)}
		}
		if m.local || !m.isClient(reader) {
			return
		}
		c.Emit(fn, report.RuleUnlimitedMessage, buffer.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client controls the size of a buffer",
			"this buffer has the size that the client sends at "+c.At(length.Pos())+", without a limit, so a client that sends a few bytes can use up the memory of the server; compare the length with the largest correct message first",
			[]report.Evidence{
				{Pos: length.Pos(), Label: "the client sends this length"},
				{Pos: buffer.Pos(), Label: "the server makes a buffer of this size", Kind: report.StepConflict},
			})
	})
}

// lengthFrom returns the value that has a length from a reader, if size is this length, optionally with a constant added, and
// the reader. at uses size.
func lengthFrom(size ssa.Value, at ssa.Instruction) (length, reader ssa.Value) {
	for range engine.MaxSteps {
		size = engine.Origin(inspect.Unconverted(size))
		switch x := size.(type) {
		case *ssa.BinOp:
			if x.Op != token.ADD && x.Op != token.SUB || !inspect.IsConst(x.Y) {
				return nil, nil
			}
			size = x.X
		case *ssa.Call:
			if !decodesLength.HasFunc(engine.CalleeOf(&x.Call)) {
				return nil, nil
			}
			args := inspect.ArgsOf(&x.Call)
			return x, readerOf(args[len(args)-1], x)
		case *ssa.UnOp: // a variable, or a field of a header, that binary.Read fills
			if basic, ok := x.Type().Underlying().(*types.Basic); x.Op != token.MUL || !ok || !isWide(basic) {
				return nil, nil
			}
			return x, readerOf(x.X, x)
		default:
			return nil, nil
		}
	}
	return nil, nil
}

// isWide reports whether a number of type t can be large.
func isWide(t *types.Basic) bool {
	switch t.Kind() {
	case types.Int32, types.Uint32, types.Int64, types.Uint64:
		return true
	}
	return false
}

// readerOf returns the reader from which a call before at fills the memory that data points to, or nil.
func readerOf(data ssa.Value, at ssa.Instruction) (reader ssa.Value) {
	memory := memoryOf(data)
	if memory == nil {
		return nil
	}
	engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !inspect.CanFollow(call, at) {
			return false
		}
		args, target := inspect.ArgsOf(&call.Call), 1
		if callee := engine.CalleeOf(&call.Call); readsValue.HasFunc(callee) {
			target = 2
		} else if !readsBytes.HasFunc(callee) {
			return false
		}
		if target < len(args) && memoryOf(args[target]) == memory {
			reader = args[0]
		}
		return reader != nil
	})
	return reader
}

// memoryOf returns the value that makes the array or the variable to which v points.
func memoryOf(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		v = engine.Origin(inspect.MadeFrom(v))
		switch x := v.(type) {
		case *ssa.Slice:
			v = x.X
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.Alloc, *ssa.MakeSlice:
			return v
		default:
			return nil
		}
	}
	return nil
}

// hasLimit reports whether fn possibly refuses a length that is too large.
func hasLimit(fn *ssa.Function, length ssa.Value) bool {
	var isLength func(v ssa.Value, depth int) bool
	isLength = func(v ssa.Value, depth int) bool {
		v = engine.Origin(inspect.Unconverted(v))
		if v == length || depth == inspect.MaxTextSteps {
			return true
		}
		switch x := v.(type) {
		case *ssa.UnOp:
			first, ok := length.(*ssa.UnOp)
			return ok && inspect.SameStorage(x.X, first.X)
		case *ssa.Call:
			first, ok := length.(*ssa.Call)
			return ok && decodesLength.HasFunc(engine.CalleeOf(&x.Call)) && memoryOf(x.Call.Args[len(x.Call.Args)-1]) == memoryOf(first.Call.Args[len(first.Call.Args)-1])
		case *ssa.BinOp:
			return isLength(x.X, depth+1) || isLength(x.Y, depth+1)
		case *ssa.Phi:
			return slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return isLength(edge, depth+1) })
		}
		return false
	}
	isLimit := func(v ssa.Value) bool {
		number, isConst := inspect.IntConst(v)
		return !isConst || number >= smallestLimit
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.BinOp:
			switch x.Op {
			case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
				return isLength(x.X, 0) && isLimit(x.Y) || isLength(x.Y, 0) && isLimit(x.X)
			}
		case *ssa.Call:
			if callee := engine.CalleeOf(&x.Call); decodesLength.HasFunc(callee) {
				return false
			}
			return (inspect.IsBuiltin(&x.Call, "min") || inspect.CanRefuse(x)) &&
				slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool { return isLength(arg, 0) })
		}
		return false
	})
}

// messageServer finds the connections that a server accepts.
type messageServer struct {
	callers inspect.Callers
	stores  map[*types.Var][]ssa.Value // the values that the package gives to its fields
	local   bool                       // only programs of the same computer can connect
	seen    map[ssa.Value]bool         // the results of isClient
}

// storesByField returns the values that the package stores in each field of a struct.
func storesByField(c *inspect.Checker) map[*types.Var][]ssa.Value {
	stores := make(map[*types.Var][]ssa.Value)
	c.EachInstr(func(_ *ssa.Function, instr ssa.Instruction) {
		if store, ok := instr.(*ssa.Store); ok {
			if address, ok := store.Addr.(*ssa.FieldAddr); ok {
				if field, ok := engine.FieldVar(address); ok {
					stores[field] = append(stores[field], store.Val)
				}
			}
		}
	})
	return stores
}

// hasOnlyLocalClients reports whether each address on which the package listens is a Unix socket or the local computer. An
// address that is not constant can be public.
func hasOnlyLocalClients(c *inspect.Checker) bool {
	local, public := false, false
	c.EachNamedCall(func(_ *ssa.Function, call *ssa.Call, _ string) {
		if !opensPort.HasFunc(engine.CalleeOf(&call.Call)) {
			return
		}
		texts := make([]string, 0, 2)
		for _, arg := range call.Call.Args {
			if text, ok := inspect.StringConst(arg); ok {
				texts = append(texts, text)
			}
		}
		if slices.ContainsFunc(texts, func(text string) bool {
			return strings.HasPrefix(text, "unix") || strings.HasPrefix(text, "127.") || strings.HasPrefix(text, "localhost:") || strings.HasPrefix(text, "[::1]")
		}) {
			local = true
		} else {
			public = true
		}
	})
	return local && !public
}

// isClient reports whether v reads from a connection that the server accepts.
func (m *messageServer) isClient(v ssa.Value) bool {
	if v == nil {
		return false
	}
	v = engine.Origin(inspect.MadeFrom(v))
	if result, ok := m.seen[v]; ok {
		return result
	}
	m.seen[v] = false // for a function that calls itself
	m.seen[v] = m.findClient(v)
	return m.seen[v]
}

func (m *messageServer) findClient(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && x.Index == 0 && acceptsConn.HasFunc(engine.CalleeOf(&call.Call))
	case *ssa.Call:
		return wrapsConn.HasFunc(engine.CalleeOf(&x.Call)) && m.isClient(x.Call.Args[0])
	case *ssa.TypeAssert:
		return m.isClient(x.X)
	case *ssa.Parameter:
		return slices.ContainsFunc(m.argumentsFor(x), m.isClient)
	case *ssa.UnOp:
		address, ok := x.X.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		field, ok := engine.FieldVar(address)
		return ok && slices.ContainsFunc(m.stores[field], m.isClient)
	}
	return false
}

// argumentsFor returns the values that the calls of the package give to param.
func (m *messageServer) argumentsFor(param *ssa.Parameter) (values []ssa.Value) {
	fn := param.Parent()
	index := slices.Index(fn.Params, param)
	add := func(instr ssa.Instruction) {
		if call, ok := instr.(ssa.CallInstruction); ok && call.Common().StaticCallee() == fn {
			values = append(values, call.Common().Args[index])
		}
	}
	for _, user := range m.callers[fn] {
		add(user)
		if closure, ok := user.(*ssa.MakeClosure); ok {
			for _, use := range *closure.Referrers() {
				add(use)
			}
		}
	}
	return values
}
