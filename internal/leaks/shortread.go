package leaks

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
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
var randomSource = nameWords{contains: words("rand rng entropy kdf shake xof blake sha3")}

// makesKey reports whether name is that of a function that makes a key or a similar value, such as
// newSessionKey. An io.Reader that it uses is a source of random data.
func makesKey(name string) bool {
	for _, verb := range []string{"new", "gen", "make", "create", "random"} {
		made, ok := cutPrefixFold(name, verb)
		if ok && slices.ContainsFunc(keyWords, func(word string) bool { return hasWord(made, word) }) {
			return true
		}
	}
	return false
}

var keyWords = words("Key Nonce Salt IV Secret Token ID Bytes")

// hasWord reports whether name contains word, and the word ends there: the next character is a capital letter.
func hasWord(name, word string) bool {
	for {
		_, rest, ok := strings.Cut(name, word)
		if !ok {
			return false
		}
		if rest == "" || isUpper(rest[0]) {
			return true
		}
		name = rest
	}
}

// randomPackage matches the names of the packages that make random data. An io.Reader that
// they use is a source of random data.
var randomPackage = nameWords{matchCase: true, is: words("rand crand random drbg entropy")}

// checkShortReads reports a call of Read on a stream whose number of bytes the code ignores,
// if the code then uses the buffer.
func (c *checker) checkShortReads() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if read, ok := instr.(*ssa.Call); ok && c.ignoresCount(read) {
					if use := useOfRest(read); use.IsValid() {
						c.reportShortRead(fn, read, use)
					}
				}
			}
		}
	}
}

// ignoresCount reports whether call reads from a stream, and the code does not use the number
// of bytes.
func (c *checker) ignoresCount(call *ssa.Call) bool {
	name, on := methodCall(&call.Call)
	results := call.Call.Signature().Results()
	return name == "Read" && on != nil && results.Len() == 2 && isError(results.At(1).Type()) &&
		!isRead(acquired(call).value) && c.isStream(on, call)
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

// isStream reports whether the reader of a read can give a part of the data at any time.
func (c *checker) isStream(reader ssa.Value, read *ssa.Call) bool {
	from := madeFrom(reader)
	kind := typeName(from.Type())
	if !streams[kind] || kind == "io.Reader" && readsRandom(read.Parent()) || randomSource.matches(nameOf(from)) ||
		c.isPacketConn(from, read.Parent()) || isFirstRead(from, read) {
		return false
	}
	p, ok := from.(*ssa.Parameter)
	return !ok || !c.getsOtherReaders(p)
}

// madeFrom follows a reader to the value from which the code makes the interface value.
func madeFrom(reader ssa.Value) ssa.Value {
	from := engine.Origin(reader)
	for {
		switch x := from.(type) {
		case *ssa.ChangeInterface:
			from = engine.Origin(x.X)
		case *ssa.MakeInterface:
			from = engine.Origin(x.X)
		default:
			return from
		}
	}
}

// getsOtherReaders reports whether the package calls the function of p, and each call gives it a
// reader that is not a stream, such as a file or data in memory. Other packages can call an
// exported function with a stream, but the calls of the package show its purpose.
func (c *checker) getsOtherReaders(p *ssa.Parameter) bool {
	i := slices.Index(p.Parent().Params, p)
	calls := 0
	for _, use := range c.findCallers()[p.Parent()] {
		call, ok := use.(ssa.CallInstruction)
		if !ok || call.Common().Value != p.Parent() {
			return false
		}
		if i >= len(call.Common().Args) || streams[typeName(madeFrom(call.Common().Args[i]).Type())] {
			return false
		}
		calls++
	}
	return calls > 0
}

// readsRandom reports whether an io.Reader in fn is a source of random data, because of the
// name of fn or of its package.
func readsRandom(fn *ssa.Function) bool {
	return makesKey(fn.Name()) || fn.Pkg != nil && randomPackage.matches(fn.Pkg.Pkg.Name())
}

// isFirstRead reports whether a bufio.Reader reads from a file or from memory, and the code
// uses it only one time. This read has no earlier data in the buffer that can make it short.
func isFirstRead(reader ssa.Value, read *ssa.Call) bool {
	made, ok := reader.(*ssa.Call)
	if !ok || len(made.Call.Args) == 0 {
		return false
	}
	callee := calleeOf(&made.Call)
	if callee == nil || !strings.HasPrefix(callee.FullName(), "bufio.NewReader") {
		return false
	}
	from, ok := engine.Origin(made.Call.Args[0]).(*ssa.MakeInterface)
	if !ok || streams[typeName(from.X.Type())] {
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

// nameOf returns the name of the variable or the function that gives a reader, or "".
func nameOf(v ssa.Value) string {
	switch v := v.(type) {
	case *ssa.Parameter:
		return v.Name()
	case *ssa.Global:
		if v.Pkg != nil && v.Pkg.Pkg.Name() == "rand" {
			return "rand." + v.Name()
		}
		return v.Name()
	case *ssa.UnOp:
		if field, ok := v.X.(*ssa.FieldAddr); ok {
			if f, ok := engine.FieldVar(field); ok {
				return f.Name()
			}
		}
		return nameOf(v.X)
	case *ssa.Extract:
		return nameOf(v.Tuple)
	case *ssa.Call:
		if callee := calleeOf(&v.Call); callee != nil {
			return callee.FullName()
		}
	}
	return ""
}

// packetName matches the names of the variables and types for connections that send packets.
var packetName = nameWords{contains: words("udp dtls datagram icmp")}

// isPacketConn reports whether a connection gives one packet for each call of Read. fn is the
// function that reads.
func (c *checker) isPacketConn(conn ssa.Value, fn *ssa.Function) bool {
	if packetName.matches(nameOf(conn)) {
		return true
	}
	if recv := engine.Frame(fn).Signature.Recv(); recv != nil && packetName.matches(typeName(recv.Type())) {
		return true
	}
	if load, ok := conn.(*ssa.UnOp); ok {
		if addr, ok := load.X.(*ssa.FieldAddr); ok {
			field, ok := engine.FieldVar(addr)
			return ok && slices.ContainsFunc(c.fieldStores()[field], dialsPackets)
		}
	}
	return dialsPackets(conn)
}

// fieldStores returns the values that the package assigns to each field.
func (c *checker) fieldStores() map[*types.Var][]ssa.Value {
	if c.stores != nil {
		return c.stores
	}
	c.stores = make(map[*types.Var][]ssa.Value)
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				store, ok := instr.(*ssa.Store)
				if !ok {
					continue
				}
				if addr, ok := store.Addr.(*ssa.FieldAddr); ok {
					if field, ok := engine.FieldVar(addr); ok {
						c.stores[field] = append(c.stores[field], madeFrom(store.Val))
					}
				}
			}
		}
	}
	return c.stores
}

// sendsPackets reports whether network, for net.Dial, sends packets. The name of a network such as ip4:icmp contains
// a protocol.
func sendsPackets(network string) bool {
	switch network {
	case "udp", "udp4", "udp6", "ip", "ip4", "ip6", "unixgram", "unixpacket":
		return true
	}
	version, protocol, _ := strings.Cut(network, ":")
	return (version == "ip" || version == "ip4" || version == "ip6") && madeOf(protocol, wordBytes+"-")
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
	callee := calleeOf(&size.Call)
	return engine.FuncIs(callee, "(*bufio.Reader).Buffered") &&
		sameOrigin(engine.Origin(receiverOf(&size.Call)), engine.Origin(receiverOf(&read.Call)))
}

// atMostOne reports whether a slice has a constant length of 0 or 1.
func atMostOne(v ssa.Value) bool {
	switch v := engine.Origin(v).(type) {
	case *ssa.MakeSlice:
		size, ok := intConst(v.Len)
		return ok && size <= 1
	case *ssa.Slice:
		if v.High != nil {
			low := int64(0)
			if v.Low != nil {
				var ok bool
				if low, ok = intConst(v.Low); !ok {
					return false
				}
			}
			high, ok := intConst(v.High)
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

// intConst returns the value of an integer constant.
func intConst(v ssa.Value) (value int64, ok bool) {
	k, isConst := v.(*ssa.Const)
	if !isConst || k.Value == nil {
		return 0, false
	}
	return constant.Int64Val(constant.ToInt(k.Value))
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
			if !atMostOne(ref) {
				pos = usedAfter(ref, made, read, seen)
			}
		case *ssa.Phi, *ssa.ChangeType:
			pos = usedAfter(ref.(ssa.Value), made, read, seen)
		case *ssa.IndexAddr:
			if index, ok := intConst(ref.Index); (!ok || index != 0) && isLoaded(ref) && engine.MayPrecede(read, ref, made) {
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
	callee := calleeOf(call)
	return callee != nil && (strings.HasPrefix(callee.Name(), "Read") || callee.Name() == "Put")
}

func (c *checker) reportShortRead(fn *ssa.Function, read *ssa.Call, use token.Pos) {
	c.emit(fn, report.RuleShortRead, read.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the code ignores the number of bytes that Read gives",
		"one call of Read can fill only a part of the buffer, and the code uses the buffer at "+c.at(use)+
			"; use io.ReadFull to fill the buffer, or use only the first n bytes",
		[]report.Evidence{
			{Pos: read.Pos(), Label: "the code ignores the number of bytes of this read", Kind: report.StepConflict},
			{Pos: use, Label: "the code uses the buffer"},
		})
}
