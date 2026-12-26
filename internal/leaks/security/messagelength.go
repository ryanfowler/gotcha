package security

import (
	"go/token"
	"go/types"
	"path"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	acceptsConn = engine.NewFuncSet(map[string]string{"(net.Listener) (*net.TCPListener)": "Accept AcceptTCP"})
	opensPort   = engine.NewFuncSet(map[string]string{"net": "Listen ListenTCP ListenUnix", "crypto/tls": "Listen", "(*net.ListenConfig)": "Listen"})
	// opensLocalPort matches the functions whose clients are the host of a virtual machine or its guests.
	opensLocalPort = engine.NewFuncSet(map[string]string{"github.com/mdlayher/vsock": "Listen ListenContextID"})
	// wrapsConn matches the functions whose result uses the connection that is the first argument.
	wrapsConn = engine.NewFuncSet(map[string]string{
		"bufio":                      "NewReader NewReaderSize NewReadWriter NewScanner NewWriter NewWriterSize",
		"crypto/tls":                 "Server",
		"encoding/json encoding/gob": "NewDecoder NewEncoder",
	})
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

// smallestLimit is the smallest number that is a limit if the effect of a comparison is not known. A comparison with a smaller
// number usually examines if the message is too short.
const smallestLimit = 32

// MessageAnalyzer finds the functions that read a length and then make a buffer of this size without a limit:
//
//	func ReadFrame(r io.Reader) ([]byte, error) {
//		...
//		frame := make([]byte, binary.BigEndian.Uint32(header))
//
// The server that accepts the connection is often in a different package, so it exports a fact for each parameter that
// is the reader, or from which a constructor makes the reader.
var MessageAnalyzer = &analysis.Analyzer{
	Name:       "gotchamessages",
	Doc:        "finds the functions that make a buffer of a size that they read, without a limit",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.UnlimitedReads)},
	ResultType: reflect.TypeFor[*messageReads](),
	Run: func(pass *analysis.Pass) (any, error) {
		c := inspect.NewChecker(pass, inspect.Config{})
		m := &messageReads{all: unlimitedReads(c)}
		if len(m.all) == 0 {
			return m, nil
		}
		m.origins = connOrigins{callers: c.FindCallers(), stores: storesByField(c)}
		known := make(map[*types.Func]*facts.UnlimitedReads)
		for _, read := range m.all {
			starts := startsOf(read.fn, m.origins.callers)
			for _, origin := range m.origins.of(read.reader) {
				param, ok := origin.(*ssa.Parameter)
				if !ok {
					continue
				}
				fn, ok := param.Parent().Object().(*types.Func)
				if !ok || !fn.Exported() {
					continue
				}
				if known[fn.Origin()] == nil {
					known[fn.Origin()] = new(facts.UnlimitedReads)
				}
				read := facts.UnlimitedRead{Param: slices.Index(param.Parent().Params, param), At: read.at}
				if !slices.Contains(starts, param.Parent()) {
					read.After = exportedNames(starts)
				}
				known[fn.Origin()].Add(read)
			}
		}
		for fn, fact := range known {
			pass.ExportObjectFact(fn, fact)
		}
		return m, nil
	},
}

// startsOf returns fn and the functions of the package that call it, also through other functions.
func startsOf(fn *ssa.Function, callers inspect.Callers) []*ssa.Function {
	starts := []*ssa.Function{fn}
	add := func(fn *ssa.Function) {
		if fn != nil && !slices.Contains(starts, fn) {
			starts = append(starts, fn)
		}
	}
	for i := 0; i < len(starts); i++ {
		add(starts[i].Parent())
		for _, user := range callers[starts[i]] {
			add(user.Parent())
		}
	}
	return starts
}

// exportedNames returns the sorted names of the exported functions and methods in funcs.
func exportedNames(funcs []*ssa.Function) (names []string) {
	for _, fn := range funcs {
		if obj, ok := fn.Object().(*types.Func); ok && obj.Exported() {
			names = append(names, obj.Name())
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// messageReads has the places in a package that make a buffer of a size from a reader, without a limit.
type messageReads struct {
	all     []unlimitedRead
	origins connOrigins
}

// unlimitedRead is a buffer whose size is a number from a reader, or a call of a function in a different package that
// makes such a buffer.
type unlimitedRead struct {
	fn     *ssa.Function
	reader ssa.Value
	length ssa.Value       // nil for a call
	use    ssa.Instruction // the buffer or the call
	at     string          // the path of the package, the file, and the line of the buffer
}

// unlimitedReads returns the buffers and the calls of the package.
func unlimitedReads(c *inspect.Checker) (reads []unlimitedRead) {
	c.EachInstr(func(fn *ssa.Function, instr ssa.Instruction) {
		switch x := instr.(type) {
		case *ssa.MakeSlice:
			length, reader := lengthFrom(x.Len, x)
			if length == nil {
				length, reader = lengthFrom(x.Cap, x)
			}
			if reader != nil && !hasLimit(c, x, length) {
				at := path.Join(c.Pass.Pkg.Path(), c.At(x.Pos()))
				reads = append(reads, unlimitedRead{fn: fn, reader: reader, length: length, use: x, at: at})
			}
		case ssa.CallInstruction:
			callee := x.Common().StaticCallee()
			if callee == nil {
				return
			}
			// A package that this package imports has the fact.
			obj, ok := callee.Object().(*types.Func)
			fact := new(facts.UnlimitedReads)
			if !ok || obj.Pkg() == c.Pass.Pkg || !c.Pass.ImportObjectFact(obj.Origin(), fact) {
				return
			}
			for _, read := range fact.Reads {
				if len(read.After) > 0 && !callsOneOf(c, obj.Pkg(), read.After) {
					continue // the package uses only the other methods of the object
				}
				reads = append(reads, unlimitedRead{fn: fn, reader: x.Common().Args[read.Param], use: x, at: read.At})
			}
		}
	})
	return reads
}

// callsOneOf reports whether the package calls a function of pkg, or a method of an interface, that has one of the names.
func callsOneOf(c *inspect.Checker, pkg *types.Package, names []string) bool {
	return slices.ContainsFunc(c.Prog.Funcs, func(fn *ssa.Function) bool {
		return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				return false
			}
			callee := engine.CalleeOf(call.Common())
			return callee != nil && slices.Contains(names, callee.Name()) && (call.Common().IsInvoke() || callee.Pkg() == pkg)
		})
	})
}

// CheckMessageLengths reports the buffers of a server whose size is a number from the client:
//
//	conn, err := listener.Accept()
//	...
//	io.ReadFull(conn, header)
//	length := binary.BigEndian.Uint32(header)
//	message := make([]byte, length) // up to 4 GB for a client that sends 4 bytes
//
// If a function of a different package makes the buffer, the finding is at the call that gives the connection to it.
func CheckMessageLengths(c *inspect.Checker) {
	messages := c.Pass.ResultOf[MessageAnalyzer].(*messageReads)
	if len(messages.all) == 0 || hasOnlyLocalClients(c) {
		return
	}
	var reported []string // the buffers of other packages
	for _, read := range messages.all {
		if !slices.ContainsFunc(messages.origins.of(read.reader), isAccepted) {
			continue
		}
		name, summary := engine.Frame(read.fn).RelString(c.Pass.Pkg), "a client controls the size of a buffer"
		const effect = ", without a limit, so a client that sends a few bytes can use up the memory of the server; compare the length with the largest correct message first"
		if read.length != nil {
			c.Emit(read.fn, report.RuleUnlimitedMessage, read.use.Pos(), name, summary,
				"this buffer has the size that the client sends at "+c.At(read.length.Pos())+effect,
				[]report.Evidence{
					{Pos: read.length.Pos(), Label: "the client sends this length"},
					{Pos: read.use.Pos(), Label: "the server makes a buffer of this size", Kind: report.StepConflict},
				})
			continue
		}
		callee := read.use.(ssa.CallInstruction).Common().StaticCallee()
		if slices.Contains(reported, read.at) || !inspect.InModule(c.Pass, callee.Object().Pkg()) {
			continue
		}
		reported = append(reported, read.at)
		at := path.Join(path.Base(path.Dir(read.at)), path.Base(read.at))
		c.Emit(read.fn, report.RuleUnlimitedMessage, read.use.Pos(), name, summary,
			"the function "+callee.Name()+" gets the connection of a client, and the buffer at "+at+" has the size that the client sends"+effect,
			[]report.Evidence{{Pos: read.use.Pos(), Label: "the code at " + at + " reads from this connection"}})
	}
}

// isAccepted reports whether v is a connection that a server accepts.
func isAccepted(v ssa.Value) bool {
	x, ok := v.(*ssa.Extract)
	if !ok || x.Index != 0 {
		return false
	}
	call, ok := x.Tuple.(*ssa.Call)
	return ok && acceptsConn.HasFunc(engine.CalleeOf(&call.Call))
}

// lengthFrom returns the value that has a length from a reader, if size is this length, optionally with a constant added, and
// the reader. at uses size.
func lengthFrom(size ssa.Value, at ssa.Instruction) (length, reader ssa.Value) {
	for range engine.MaxSteps {
		size = engine.Origin(inspect.Unconverted(size))
		switch x := size.(type) {
		case *ssa.BinOp:
			switch {
			case (x.Op == token.ADD || x.Op == token.SUB) && inspect.IsConst(x.Y):
				size = x.X
			case x.Op == token.ADD && inspect.IsConst(x.X):
				size = x.Y
			default:
				return nil, nil
			}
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
		if !ok {
			return false
		}
		callee := engine.CalleeOf(&call.Call)
		if !readsBytes.HasFunc(callee) && !readsValue.HasFunc(callee) {
			return false
		}
		// The memory is the last argument, but io.ReadAtLeast has a number after it.
		target := len(call.Call.Args) - 1
		if callee.Name() == "ReadAtLeast" {
			target--
		}
		if memoryOf(call.Call.Args[target]) == memory && inspect.CanFollow(call, at) {
			reader = inspect.ReceiverOf(&call.Call)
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

// hasLimit reports whether the code before buffer possibly refuses a length that is too large.
func hasLimit(c *inspect.Checker, buffer *ssa.MakeSlice, length ssa.Value) bool {
	header := headerOf(length)
	refuses := func(call *ssa.Call) bool {
		if !inspect.CanRefuse(call) {
			return false
		}
		// A function of the project can examine the header that contains the length.
		callee := call.Call.StaticCallee()
		ofProject := callee != nil && callee.Pkg != nil && inspect.InKnownModule(c.Pass, callee.Pkg.Pkg)
		return slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
			return containsLength(arg, length, 0) || ofProject && header != nil && headerOf(arg) == header
		})
	}
	return engine.AnyInstr(buffer.Parent(), func(instr ssa.Instruction) bool {
		limits := false
		switch x := instr.(type) {
		case *ssa.BinOp:
			limits = isUpperLimit(x, buffer, length)
		case *ssa.Lookup: // a map with the correct lengths
			limits = containsLength(x.Index, length, 0)
		case *ssa.Call:
			limits = !decodesLength.HasFunc(engine.CalleeOf(&x.Call)) &&
				(refuses(x) || inspect.IsBuiltin(&x.Call, "min") && slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool { return containsLength(arg, length, 0) }))
		}
		return limits && inspect.CanFollow(instr, buffer)
	})
}

// isUpperLimit reports whether the comparison possibly makes sure that length is not too large when the code makes buffer.
func isUpperLimit(comparison *ssa.BinOp, buffer *ssa.MakeSlice, length ssa.Value) bool {
	op, side, limit := comparison.Op, comparison.X, comparison.Y
	if !containsLength(side, length, 0) {
		op, side, limit = inspect.Mirrored(op), limit, side
		if !containsLength(side, length, 0) {
			return false
		}
	}
	if difference, ok := engine.Origin(inspect.Unconverted(side)).(*ssa.BinOp); ok && difference.Op == token.SUB && containsLength(difference.Y, length, 0) {
		return true // such as space-length < 0
	}
	known, holds := false, false
	engine.Conditions(buffer, func(branch *ssa.If, result bool) {
		if cond, result := engine.PeelNot(branch.Cond, result); cond == comparison {
			known, holds = true, result
		}
	})
	switch op {
	case token.LSS, token.LEQ, token.EQL:
		if known {
			return holds
		}
	case token.GTR, token.GEQ, token.NEQ:
		if known {
			return !holds
		}
	default:
		return false
	}
	number, isConst := inspect.IntConst(limit)
	return !isConst || number >= smallestLimit || op == token.EQL && number > 0 // a case with more than one length
}

// containsLength reports whether v is length, or the result of a calculation with it.
func containsLength(v, length ssa.Value, depth int) bool {
	v = engine.Origin(inspect.Unconverted(v))
	if v == length {
		return true
	}
	if depth == maxLengthSteps {
		return false
	}
	switch x := v.(type) {
	case *ssa.UnOp:
		first, ok := length.(*ssa.UnOp)
		return ok && inspect.SameStorage(x.X, first.X)
	case *ssa.Call:
		if _, ok := length.(*ssa.Call); !ok || !decodesLength.HasFunc(engine.CalleeOf(&x.Call)) {
			return false
		}
		header := headerOf(x)
		return header != nil && header == headerOf(length)
	case *ssa.BinOp:
		return x.Op != token.REM && (containsLength(x.X, length, depth+1) || containsLength(x.Y, length, depth+1))
	case *ssa.Phi:
		return slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return containsLength(edge, length, depth+1) })
	}
	return false
}

// maxLengthSteps is the largest number of calculations that containsLength follows.
const maxLengthSteps = 6

// headerOf returns the array or the variable from which the code gets v, or to which v points, or nil.
func headerOf(v ssa.Value) ssa.Value {
	switch x := v.(type) {
	case *ssa.Call:
		if decodesLength.HasFunc(engine.CalleeOf(&x.Call)) {
			return memoryOf(x.Call.Args[len(x.Call.Args)-1])
		}
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return memoryOf(x.X)
		}
	}
	return memoryOf(v)
}

// connOrigins finds the values from which a package makes a reader.
type connOrigins struct {
	callers inspect.Callers
	stores  map[*types.Var][]ssa.Value // the values that the package gives to its fields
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

// hasOnlyLocalClients reports whether each address on which the package listens is a Unix socket, a vsock, or the local computer. An
// address that is not constant can be public.
func hasOnlyLocalClients(c *inspect.Checker) bool {
	local, public := false, false
	c.EachNamedCall(func(_ *ssa.Function, call *ssa.Call, _ string) {
		callee := engine.CalleeOf(&call.Call)
		if opensLocalPort.HasFunc(callee) {
			local = true
		}
		if !opensPort.HasFunc(callee) {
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

// of returns reader and all the values from which it possibly comes: the connections, the parameters, and the fields.
func (o connOrigins) of(reader ssa.Value) (origins []ssa.Value) {
	seen := make(map[ssa.Value]bool)
	for work := []ssa.Value{reader}; len(work) > 0; {
		v := engine.Origin(inspect.MadeFrom(work[len(work)-1]))
		work = work[:len(work)-1]
		if seen[v] {
			continue
		}
		seen[v] = true
		origins = append(origins, v)
		switch x := v.(type) {
		case *ssa.Call:
			if wrapsConn.HasFunc(engine.CalleeOf(&x.Call)) {
				work = append(work, x.Call.Args[0])
			}
		case *ssa.TypeAssert:
			work = append(work, x.X)
		case *ssa.Parameter:
			work = append(work, o.argumentsFor(x)...)
		case *ssa.UnOp:
			if address, ok := x.X.(*ssa.FieldAddr); ok {
				if field, ok := engine.FieldVar(address); ok {
					work = append(work, o.stores[field]...)
				}
			}
		}
	}
	return origins
}

// argumentsFor returns the values that the calls of the package give to param.
func (o connOrigins) argumentsFor(param *ssa.Parameter) (values []ssa.Value) {
	fn := param.Parent()
	index := slices.Index(fn.Params, param)
	add := func(instr ssa.Instruction) {
		if call, ok := instr.(ssa.CallInstruction); ok && call.Common().StaticCallee() == fn {
			values = append(values, call.Common().Args[index])
		}
	}
	for _, user := range o.callers[fn] {
		add(user)
		if closure, ok := user.(*ssa.MakeClosure); ok {
			for _, use := range *closure.Referrers() {
				add(use)
			}
		}
	}
	return values
}
