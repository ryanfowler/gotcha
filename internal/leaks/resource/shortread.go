package resource

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A stream gives its data in parts. One call of Read can fill only the start of the buffer, and
// only its first result tells how much:
//
//	header := make([]byte, 8)
//	if _, err := conn.Read(header); err != nil {
//		return err
//	}
//	size := binary.BigEndian.Uint64(header) // possibly the end of header is still zero

// streams are the types whose method Read can give a part of the data at any time. Files, and
// readers of data in memory, give all of it in practice.
var streams = map[string]bool{
	"net.Conn":                        true,
	"net.TCPConn":                     true,
	"crypto/tls.Conn":                 true,
	"bufio.Reader":                    true,
	"bufio.ReadWriter":                true,
	"compress/gzip.Reader":            true,
	"io.Reader":                       true,
	"io.ReadCloser":                   true,
	"io.ReadWriter":                   true,
	"io.ReadWriteCloser":              true,
	"golang.org/x/crypto/ssh.Channel": true,
}

// randomSource matches the names of the sources of random data and of keys, which fill the
// buffer.
var randomSource = inspect.NameWords{Contains: inspect.Words("rand rng entropy kdf shake xof blake sha3")}

// makesKey reports whether name is that of a function that makes a key or a similar value, such as
// newSessionKey. An io.Reader that it uses is a source of random data.
func makesKey(name string) bool {
	for _, verb := range []string{"new", "gen", "make", "create", "random"} {
		made, ok := inspect.CutPrefixFold(name, verb)
		if ok && slices.ContainsFunc(keyWords, func(word string) bool { return hasWord(made, word) }) {
			return true
		}
	}
	return false
}

var keyWords = inspect.Words("Key Nonce Salt IV Secret Token ID Bytes")

// hasWord reports whether name contains word, and the word ends there: the next character is a capital letter.
func hasWord(name, word string) bool {
	for {
		_, rest, ok := strings.Cut(name, word)
		if !ok {
			return false
		}
		if rest == "" || inspect.IsUpper(rest[0]) {
			return true
		}
		name = rest
	}
}

// randomPackage matches the names of the packages that make random data. An io.Reader that
// they use is a source of random data.
var randomPackage = inspect.NameWords{MatchCase: true, Is: inspect.Words("rand crand random drbg entropy")}

// CheckShortReads reports a call of Read on a stream whose number of bytes the code ignores,
// if the code then uses the buffer.
func CheckShortReads(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if read, ok := instr.(*ssa.Call); ok && ignoresCount(c, read) {
					if use := useOfRest(read); use.IsValid() {
						reportShortRead(c, fn, read, use)
					}
				}
			}
		}
	}
}

// ignoresCount reports whether call reads from a stream, and the code does not use the number
// of bytes.
func ignoresCount(c *inspect.Checker, call *ssa.Call) bool {
	name, on := inspect.MethodCall(&call.Call)
	results := call.Call.Signature().Results()
	return name == "Read" && on != nil && results.Len() == 2 && inspect.IsError(results.At(1).Type()) &&
		!isRead(inspect.Acquired(call).Value) && isStream(c, readerOf(on), call)
}

// readerOf returns the value with the method Read that a call runs on the receiver on. *net.TCPConn has this method from a part of it.
func readerOf(on ssa.Value) ssa.Value {
	from := inspect.MadeFrom(on)
	if field, ok := from.(*ssa.FieldAddr); ok && inspect.IsEmbedded(field) && engine.PointsTo(field.X.Type(), "net.TCPConn") {
		return inspect.MadeFrom(field.X)
	}
	return from
}

// isRead reports whether the code uses a value. The value can be nil.
func isRead(v ssa.Value) bool {
	if v == nil {
		return false
	}
	for _, ref := range *v.Referrers() {
		if _, debug := ref.(*ssa.DebugRef); !debug {
			return true
		}
	}
	return false
}

// isStream reports whether a reader, which is a result of readerOf, can give a part of the data at any time.
func isStream(c *inspect.Checker, from ssa.Value, read *ssa.Call) bool {
	kind := inspect.TypeName(from.Type())
	if !streams[kind] || kind == "io.Reader" && readsRandom(read.Parent()) || randomSource.Matches(inspect.NameOf(from)) ||
		isPacketConn(c, from, read.Parent()) || isFirstRead(from, read) {
		return false
	}
	p, ok := from.(*ssa.Parameter)
	return !ok || !getsOtherReaders(c, p)
}

// getsOtherReaders reports whether the package calls the function of p, and each call gives it a
// reader that is not a stream, such as a file or data in memory. Other packages can call an
// exported function with a stream, but the calls of the package show its purpose.
func getsOtherReaders(c *inspect.Checker, p *ssa.Parameter) bool {
	i := slices.Index(p.Parent().Params, p)
	calls := 0
	for _, use := range c.FindCallers()[p.Parent()] {
		call, ok := use.(ssa.CallInstruction)
		if !ok || call.Common().Value != p.Parent() {
			return false
		}
		if i >= len(call.Common().Args) || streams[inspect.TypeName(inspect.MadeFrom(call.Common().Args[i]).Type())] {
			return false
		}
		calls++
	}
	return calls > 0
}

// readsRandom reports whether an io.Reader in fn is a source of random data, because of the
// name of fn or of its package.
func readsRandom(fn *ssa.Function) bool {
	return makesKey(fn.Name()) || fn.Pkg != nil && randomPackage.Matches(fn.Pkg.Pkg.Name())
}

// isFirstRead reports whether a bufio.Reader reads from a file or from memory, and the code
// uses it only one time. This read has no earlier data in the buffer that can make it short.
func isFirstRead(reader ssa.Value, read *ssa.Call) bool {
	made, ok := reader.(*ssa.Call)
	if !ok || len(made.Call.Args) == 0 {
		return false
	}
	callee := engine.CalleeOf(&made.Call)
	if callee == nil || !strings.HasPrefix(callee.FullName(), "bufio.NewReader") {
		return false
	}
	from, ok := engine.Origin(made.Call.Args[0]).(*ssa.MakeInterface)
	if !ok || streams[inspect.TypeName(from.X.Type())] {
		return false
	}
	uses := 0
	for _, ref := range *made.Referrers() {
		if _, debug := ref.(*ssa.DebugRef); !debug {
			uses++
		}
	}
	return uses == 1 && !engine.Reaches(read, read, func(instr ssa.Instruction) bool { return instr == made }, nil)
}

// packetName matches the names of the variables and types for connections that send packets.
var packetName = inspect.NameWords{Contains: inspect.Words("udp dtls datagram icmp")}

// isPacketConn reports whether a connection gives one packet for each call of Read. fn is the
// function that reads.
func isPacketConn(c *inspect.Checker, conn ssa.Value, fn *ssa.Function) bool {
	if packetName.Matches(inspect.NameOf(conn)) {
		return true
	}
	if recv := engine.Frame(fn).Signature.Recv(); recv != nil && packetName.Matches(inspect.TypeName(recv.Type())) {
		return true
	}
	if load, ok := conn.(*ssa.UnOp); ok {
		if addr, ok := load.X.(*ssa.FieldAddr); ok {
			field, ok := engine.FieldVar(addr)
			return ok && slices.ContainsFunc(fieldStores(c)[field], dialsPackets)
		}
	}
	return dialsPackets(conn)
}

func fieldStores(c *inspect.Checker) storedValues {
	return inspect.Memo(c, func() storedValues { return findStores(c) })
}

// storedValues holds the values that the package assigns to each field.
type storedValues map[*types.Var][]ssa.Value

func findStores(c *inspect.Checker) storedValues {
	found := make(storedValues)
	for _, fn := range c.Prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				store, ok := instr.(*ssa.Store)
				if !ok {
					continue
				}
				if addr, ok := store.Addr.(*ssa.FieldAddr); ok {
					if field, ok := engine.FieldVar(addr); ok {
						found[field] = append(found[field], inspect.MadeFrom(store.Val))
					}
				}
			}
		}
	}
	return found
}

// sendsPackets reports whether network, for net.Dial, sends packets. The name of a network such as ip4:icmp contains
// a protocol.
func sendsPackets(network string) bool {
	switch network {
	case "udp", "udp4", "udp6", "ip", "ip4", "ip6", "unixgram", "unixpacket":
		return true
	}
	version, protocol, _ := strings.Cut(network, ":")
	return (version == "ip" || version == "ip4" || version == "ip6") && inspect.MadeOf(protocol, inspect.WordBytes+"-")
}

// dialsPackets reports whether conn is the result of a call that has the name of a network with
// packets as an argument, such as net.Dial("udp", address).
func dialsPackets(conn ssa.Value) bool {
	if ext, ok := conn.(*ssa.Extract); ok {
		conn = ext.Tuple
	}
	call, ok := conn.(*ssa.Call)
	return ok && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		k, ok := arg.(*ssa.Const)
		if !ok || k.Value == nil || k.Value.Kind() != constant.String {
			return false
		}
		return sendsPackets(constant.StringVal(k.Value))
	})
}

// useOfRest returns the position where the code uses more than the first byte of the buffer of
// a read, after the read. It returns token.NoPos if there is no such use, or if other code
// made the buffer. Each successful read gives at least one byte.
func useOfRest(read *ssa.Call) token.Pos {
	args := read.Call.Args
	buffer := engine.Origin(args[len(args)-1])
	var made ssa.Value
	for made == nil {
		switch v := buffer.(type) {
		case *ssa.Slice:
			buffer = engine.Origin(v.X)
		case *ssa.Alloc, *ssa.MakeSlice:
			made = v
		default:
			return token.NoPos
		}
	}
	if atMostOne(args[len(args)-1]) || isBuffered(made, read) {
		return token.NoPos
	}
	return usedAfter(made, made.(ssa.Instruction), read, map[ssa.Value]bool{})
}

// isBuffered reports whether a buffer has the length that the method Buffered of the
// bufio.Reader of a read gives. The read gives all of this data.
func isBuffered(made ssa.Value, read *ssa.Call) bool {
	buffer, ok := made.(*ssa.MakeSlice)
	if !ok {
		return false
	}
	size, ok := buffer.Len.(*ssa.Call)
	if !ok {
		return false
	}
	callee := engine.CalleeOf(&size.Call)
	return engine.FuncIs(callee, "(*bufio.Reader).Buffered") &&
		inspect.SameOrigin(engine.Origin(inspect.ReceiverOf(&size.Call)), engine.Origin(inspect.ReceiverOf(&read.Call)))
}

// atMostOne reports whether a slice has a constant length of 0 or 1.
func atMostOne(v ssa.Value) bool {
	switch v := engine.Origin(v).(type) {
	case *ssa.MakeSlice:
		size, ok := inspect.IntConst(v.Len)
		return ok && size <= 1
	case *ssa.Slice:
		if v.High != nil {
			low := int64(0)
			if v.Low != nil {
				var ok bool
				if low, ok = inspect.IntConst(v.Low); !ok {
					return false
				}
			}
			high, ok := inspect.IntConst(v.High)
			return ok && high-low <= 1
		}
		if ptr, ok := v.X.Type().Underlying().(*types.Pointer); ok {
			if array, ok := ptr.Elem().Underlying().(*types.Array); ok {
				return array.Len() <= 1
			}
		}
		return atMostOne(v.X)
	}
	return false
}

// usedAfter returns the position of a use of the data of a buffer after a read. made is
// the instruction that makes the buffer.
func usedAfter(buffer ssa.Value, made ssa.Instruction, read *ssa.Call, seen map[ssa.Value]bool) token.Pos {
	if seen[buffer] {
		return token.NoPos
	}
	seen[buffer] = true
	for _, ref := range *buffer.Referrers() {
		pos := token.NoPos
		switch ref := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Slice:
			if !atMostOne(ref) && !isOutside(ref, read) {
				pos = usedAfter(ref, made, read, seen)
			}
		case *ssa.Phi, *ssa.ChangeType:
			pos = usedAfter(ref.(ssa.Value), made, read, seen)
		case *ssa.IndexAddr:
			if index, ok := inspect.IntConst(ref.Index); (!ok || index != 0) && isLoaded(ref) && engine.MayPrecede(read, ref, made) {
				pos = ref.Pos()
			}
		case *ssa.Store:
			if variable, ok := ref.Addr.(*ssa.Alloc); ok && ref.Val == buffer {
				for _, load := range *variable.Referrers() {
					if load, ok := load.(*ssa.UnOp); ok && !pos.IsValid() {
						pos = usedAfter(load, made, read, seen)
					}
				}
			} else if ref.Val == buffer && engine.MayPrecede(read, ref, made) {
				pos = ref.Pos()
			}
		case ssa.CallInstruction:
			if ref != read && !isFill(ref.Common(), buffer) && engine.MayPrecede(read, ref, made) {
				pos = ref.Pos()
			}
		default:
			if engine.MayPrecede(read, ref, made) {
				pos = ref.Pos()
			}
		}
		if pos.IsValid() {
			return pos
		}
	}
	return token.NoPos
}

// isOutside reports whether a slice has no byte that a successful read possibly did not fill: only the first byte, or bytes that are
// not in the part of the buffer for the read.
func isOutside(slice *ssa.Slice, read *ssa.Call) bool {
	filled, ok := partOf(read.Call.Args[len(read.Call.Args)-1])
	used, ok2 := partOf(slice)
	return ok && ok2 && !filled.hasRest(used)
}

func isLoaded(addr *ssa.IndexAddr) bool {
	for _, ref := range *addr.Referrers() {
		if load, ok := ref.(*ssa.UnOp); ok && load.Op == token.MUL {
			return true
		}
	}
	return false
}

// isFill reports whether a call does not use the data of buffer: it only reads new data into
// it, or gets its length.
func isFill(call *ssa.CallCommon, buffer ssa.Value) bool {
	if builtin, ok := call.Value.(*ssa.Builtin); ok {
		switch builtin.Name() {
		case "len", "cap", "clear":
			return true
		case "copy":
			return call.Args[0] == buffer
		}
		return false
	}
	callee := engine.CalleeOf(call)
	return callee != nil && (strings.HasPrefix(callee.Name(), "Read") || callee.Name() == "Put")
}

// tcpNetworks are the networks of net.Dial and net.Listen whose connections are streams of the type *net.TCPConn.
var tcpNetworks = []string{"tcp", "tcp4", "tcp6"}

// isTCP reports whether the code shows that conn is a TCP connection or a TLS connection. The network then decides how many bytes one
// Read gives. For a parameter, one call of the function with such a connection is sufficient.
func isTCP(c *inspect.Checker, conn ssa.Value) bool {
	if p, ok := conn.(*ssa.Parameter); ok && !isStreamConn(p.Type()) {
		i := slices.Index(p.Parent().Params, p)
		return slices.ContainsFunc(c.FindCallers()[p.Parent()], func(use ssa.Instruction) bool {
			call, ok := use.(ssa.CallInstruction)
			return ok && call.Common().Value == p.Parent() && i < len(call.Common().Args) && !c.Skip(call.Pos()) &&
				opensTCP(inspect.MadeFrom(call.Common().Args[i]))
		})
	}
	return opensTCP(conn)
}

func isStreamConn(t types.Type) bool {
	return engine.PointsTo(t, "net.TCPConn") || engine.PointsTo(t, "crypto/tls.Conn")
}

// opensTCP reports whether conn has the type of a TCP connection or a TLS connection, or a function of the standard library gives it
// such a value.
func opensTCP(conn ssa.Value) bool {
	if isStreamConn(conn.Type()) {
		return true
	}
	call, ok := firstResult(conn)
	if !ok {
		return false
	}
	callee := engine.CalleeOf(&call.Call)
	switch {
	case engine.FuncIs(callee, "net.Dial", "net.DialTimeout", "(*net.Dialer).Dial", "(*net.Dialer).DialContext"):
		return usesTCP(call) // each result is a *net.TCPConn
	case engine.FuncIs(callee, "(*crypto/tls.Dialer).Dial", "(*crypto/tls.Dialer).DialContext", "(*net.TCPListener).Accept"):
		return true
	case engine.FuncIs(callee, "(net.Listener).Accept"):
		listener := inspect.MadeFrom(inspect.ReceiverOf(&call.Call))
		if engine.PointsTo(listener.Type(), "net.TCPListener") {
			return true
		}
		listen, ok := firstResult(listener)
		return ok && engine.FuncIs(engine.CalleeOf(&listen.Call), "net.Listen", "(*net.ListenConfig).Listen", "crypto/tls.Listen") && usesTCP(listen)
	}
	return false
}

// firstResult returns the call that gives v as the first of its results.
func firstResult(v ssa.Value) (*ssa.Call, bool) {
	ext, ok := v.(*ssa.Extract)
	if !ok || ext.Index != 0 {
		return nil, false
	}
	call, ok := ext.Tuple.(*ssa.Call)
	return call, ok
}

// usesTCP reports whether the first text that a function of the package net gets, which is the name of the network, is a constant for TCP.
func usesTCP(call *ssa.Call) bool {
	for _, arg := range call.Call.Args {
		if basic, ok := arg.Type().Underlying().(*types.Basic); ok && basic.Kind() == types.String {
			k, ok := arg.(*ssa.Const)
			return ok && slices.Contains(tcpNetworks, constant.StringVal(k.Value))
		}
	}
	return false
}

// numberSizes has the number of bytes that the methods of the byte orders in encoding/binary decode.
var numberSizes = map[string]int64{"Uint16": 2, "Uint32": 4, "Uint64": 8}

// decodesRest returns a call that surely decodes a number from bytes that a successful read possibly did not fill, or nil. A number
// has no value for a missing byte, so the code cannot see that a byte is missing. The other uses of the buffer must also be such
// calls: thus no code fills the rest, and no code examines it.
func decodesRest(c *inspect.Checker, read *ssa.Call) *ssa.Call {
	filled, ok := partOf(read.Call.Args[len(read.Call.Args)-1])
	if !ok {
		return nil
	}
	decodes, ok := decodesOf(filled.array, read)
	fails, known := failureOf(read)
	if !ok || !known {
		return nil
	}
	for _, decode := range decodes {
		used, _ := partOf(decode.Call.Args[len(decode.Call.Args)-1])
		used.high = min(used.high, used.low+numberSizes[engine.CalleeOf(&decode.Call).Name()])
		if !filled.hasRest(used) || !isRead(decode) {
			continue
		}
		if open, found := c.Outcomes().WayPast(read, decode, nil, fails); found && open == nil {
			return decode
		}
	}
	return nil
}

// part is a part of an array with constant limits.
type part struct {
	array     *ssa.Alloc
	low, high int64
}

// hasRest reports whether the part used has a byte that a successful read into p possibly did not fill: one after the first byte.
func (p part) hasRest(used part) bool {
	return p.array == used.array && max(used.low, p.low+1) < min(used.high, p.high)
}

// partOf returns the part of an array that the slice v has. ok is false if a limit is not constant.
func partOf(v ssa.Value) (p part, ok bool) {
	if array, isArray := v.(*ssa.Alloc); isArray {
		of, ok := array.Type().(*types.Pointer).Elem().Underlying().(*types.Array)
		if !ok {
			return p, false
		}
		return part{array, 0, of.Len()}, true
	}
	slice, ok := v.(*ssa.Slice)
	if !ok {
		return p, false
	}
	if p, ok = partOf(slice.X); !ok {
		return p, false
	}
	start := p.low
	if slice.Low != nil {
		low, ok := inspect.IntConst(slice.Low)
		if !ok {
			return p, false
		}
		p.low = start + low
	}
	if slice.High != nil {
		high, ok := inspect.IntConst(slice.High)
		if !ok {
			return p, false
		}
		p.high = start + high
	}
	return p, true
}

// decodesOf returns the calls that decode a number from buffer, an array or a slice of it. ok is false if an instruction other than
// these calls and read uses the buffer.
func decodesOf(buffer ssa.Value, read *ssa.Call) (decodes []*ssa.Call, ok bool) {
	for _, ref := range *buffer.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Slice:
			if _, ok := partOf(x); !ok {
				return nil, false
			}
			more, ok := decodesOf(x, read)
			if !ok {
				return nil, false
			}
			decodes = append(decodes, more...)
		case *ssa.Call:
			if x == read || inspect.IsBuiltin(&x.Call, "len") {
				continue
			}
			method, _ := inspect.MethodCall(&x.Call)
			if numberSizes[method] == 0 || engine.CalleeOf(&x.Call).Pkg().Path() != "encoding/binary" {
				return nil, false
			}
			decodes = append(decodes, x)
		default:
			return nil, false
		}
	}
	return decodes, true
}

// failureOf returns a function that reports whether the function takes a step only after a failure of read. known is false if the code
// uses the error in a different way than in a comparison with nil, and not only after a failure.
func failureOf(read *ssa.Call) (fails func(from, to *ssa.BasicBlock) bool, known bool) {
	failed := make(map[*ssa.BasicBlock]*ssa.BasicBlock) // the step after a failure, by the block of the comparison
	fails = func(from, to *ssa.BasicBlock) bool { return failed[from] == to }
	err := inspect.Acquired(read).Err
	if err == nil {
		return fails, true
	}
	var others []*ssa.BasicBlock
	for _, ref := range *err.Referrers() {
		test, ok := ref.(*ssa.BinOp)
		if !ok || !engine.IsNilConst(test.Y) {
			if _, debug := ref.(*ssa.DebugRef); !debug {
				others = append(others, ref.Block())
			}
			continue
		}
		for _, use := range *test.Referrers() {
			branch, ok := use.(*ssa.If)
			if !ok {
				if _, debug := use.(*ssa.DebugRef); !debug {
					return nil, false
				}
				continue
			}
			step := branch.Block().Succs[0]
			if test.Op == token.EQL {
				step = branch.Block().Succs[1]
			}
			failed[branch.Block()] = step
		}
	}
	return fails, !slices.ContainsFunc(others, func(b *ssa.BasicBlock) bool {
		for _, step := range failed {
			if len(step.Preds) == 1 && step.Dominates(b) {
				return false
			}
		}
		return true
	})
}

func reportShortRead(c *inspect.Checker, fn *ssa.Function, read *ssa.Call, use token.Pos) {
	var decode *ssa.Call
	tcp := isTCP(c, readerOf(inspect.ReceiverOf(&read.Call)))
	if tcp {
		if decode = decodesRest(c, read); decode != nil {
			use = decode.Pos()
		}
	}
	f := c.Emit(fn, report.RuleShortRead, read.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code ignores the number of bytes that Read gives",
		"one call of Read can fill only a part of the buffer, and the code uses the buffer at "+c.At(use)+
			"; use io.ReadFull to fill the buffer, or use only the first n bytes",
		[]report.Evidence{
			{Pos: read.Pos(), Label: "the code ignores the number of bytes of this read", Kind: report.StepConflict},
			{Pos: use, Label: "the code uses the buffer"},
		})
	switch {
	case f == nil || !tcp:
	case decode != nil:
		f.Confirm()
	default:
		f.Confirm("The code needs the complete buffer.")
	}
}
