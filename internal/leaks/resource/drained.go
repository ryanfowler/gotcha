package resource

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A stream gives its data only one time. A second read of the same stream gets nothing:
//
//	data, err := io.ReadAll(r.Body)
//	...
//	err = json.NewDecoder(r.Body).Decode(&request) // always io.EOF
//
// This also occurs in a loop that sends the same reader again:
//
//	body := bytes.NewReader(data)
//	for range 3 {
//		resp, err := http.Post(url, "application/json", body) // the second request is empty
//	}

// stream names a stream: the body of a request or a response, or a reader of data in memory.
type stream struct {
	of   ssa.Value // the request, its context, the response, or the reader
	body bool      // the stream is the body of the value
}

// streamRead is a call that reads a stream, usually to its end.
type streamRead struct {
	call   *ssa.Call
	stream stream
	// drops is true if the code does not use the data. Such a read is correct at the end of a stream.
	drops bool
	// decoder is the decoder that reads the stream, or nil. It keeps the data that it does not use.
	decoder ssa.Value
}

// CheckDrained reports a read of a stream that the code read before.
func CheckDrained(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		var reads []streamRead
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok {
					if read, ok := streamReadOf(call); ok {
						reads = append(reads, read)
					}
				}
			}
		}
		for _, again := range reads {
			if again.drops {
				continue
			}
			i := slices.IndexFunc(reads, func(first streamRead) bool {
				return first.stream == again.stream &&
					(first.decoder == nil || first.decoder != again.decoder || first.recreatedDecoder(again)) &&
					engine.Reaches(first.call, again.call, first.stream.isNewAt, first.fails)
			})
			if i >= 0 {
				if f := reportDrained(c, fn, reads[i], again); f != nil && reads[i].surelyEnds(c) && again.needsData() {
					c.ConfirmWay(f, reads[i].call, again.call, reads[i].stream.canBeNewAt, reads[i].fails)
				}
			}
		}
	}
}

// surelyEnds reports whether the call surely reads the stream to its end, if it succeeds. The code must show where the stream comes from:
// other code can make a body that starts again after its end.
func (r streamRead) surelyEnds(c *inspect.Checker) bool {
	switch r.call.Call.StaticCallee().Name() {
	case "ReadAll", "ReadFrom", "GetRawData":
	default:
		return false // a decoder reads one value, and a copy or a request can fail
	}
	if r.stream.body {
		switch of := r.stream.of.(type) {
		case *ssa.Parameter:
			if !c.GivesOutside(of) {
				return false
			}
		case *ssa.Extract:
			call, ok := of.Tuple.(*ssa.Call)
			if !ok || call.Call.StaticCallee() == nil || call.Call.StaticCallee().Pkg == nil || call.Call.StaticCallee().Pkg.Pkg.Path() != "net/http" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// needsData reports whether the code surely needs data from this read. It does not if it only asks if there is more data. A copy of the rest is
// correct if there is no rest, and the code can give a new request a different body later.
func (r streamRead) needsData() bool {
	result := inspect.Acquired(r.call)
	switch r.call.Call.StaticCallee().Name() {
	case "ReadAll", "GetRawData":
		return needsContent(result.Value)
	case "Decode", "BindJSON", "ShouldBindJSON":
		return !inspect.AsksKind(result.Value) // the result is the error
	}
	return false
}

// needsContent reports whether the code surely needs the text or the bytes in v: it returns or stores them, or gives them to a function. It is
// false if the code only asks if there is data, as in len(v) == 0 or string(v) == "". v can be nil.
func needsContent(v ssa.Value) bool {
	return v != nil && needsContentSeen(v, make(map[ssa.Value]bool))
}

// needsContentSeen is needsContent. seen has the values that the search already followed.
func needsContentSeen(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.Return, *ssa.Send, *ssa.MapUpdate:
			return true
		case *ssa.Store:
			_, isLocal := x.Addr.(*ssa.Alloc)
			return !isLocal
		case *ssa.Convert, *ssa.ChangeType, *ssa.MakeInterface, *ssa.Slice:
			return needsContentSeen(ref.(ssa.Value), seen)
		case *ssa.BinOp:
			return x.Op == token.ADD && needsContentSeen(x, seen)
		case ssa.CallInstruction:
			if builtin, ok := x.Common().Value.(*ssa.Builtin); ok {
				return builtin.Name() == "append" || builtin.Name() == "copy"
			}
			results := x.Common().Signature().Results()
			if results.Len() != 1 {
				return true
			}
			switch kind := results.At(0).Type(); {
			case inspect.IsBasic(kind, types.IsBoolean|types.IsInteger): // bytes.Equal, or strings.Index
				return false
			case types.Identical(kind, v.Type()): // strings.TrimSpace
				return x.Value() == nil || needsContentSeen(x.Value(), seen)
			}
			return true
		}
		return false
	})
}

// canBeNewAt is isNewAt for a proof: each call of code that is not known can also store a new body, because an earlier call, a variable, or a
// function literal can keep the request.
func (s stream) canBeNewAt(instr ssa.Instruction) bool {
	call, ok := instr.(ssa.CallInstruction)
	if !ok || !s.body {
		return s.isNewAt(instr)
	}
	callee := call.Common().StaticCallee()
	_, builtin := call.Common().Value.(*ssa.Builtin)
	isKnown := builtin || callee != nil && (keepsBody(callee) || callee.Pkg != nil && engine.IsStdlibPkg(callee.Pkg.Pkg.Path()))
	return !isKnown || s.isNewAt(instr)
}

// recreatedDecoder reports whether first and again use the same decoder-creating call inside a loop,
// so each iteration constructs a fresh decoder over the same stream and drops buffered bytes.
func (r streamRead) recreatedDecoder(again streamRead) bool {
	dec, ok := r.decoder.(ssa.Instruction)
	return ok && r.call == again.call && engine.Reaches(r.call, dec, r.stream.isNewAt, r.fails)
}

// fails reports whether the function goes from one block to the next because the read of all the
// data failed, or because the code made no request. The stream then has no more useful data, or
// still has all its data. After a failure of a decoder, code often
// reads the stream again, for example to add the data to a log.
func (r streamRead) fails(from, to *ssa.BasicBlock) bool {
	switch r.call.Call.StaticCallee().Name() {
	case "ReadAll", "ReadFrom", "GetRawData", "NewRequest", "NewRequestWithContext":
	default:
		return false
	}
	err := inspect.Acquired(r.call).Err
	return err != nil && slices.Contains(inspect.NilCheckEdges(err, false), inspect.Edge{from, to})
}

// readsArgument holds the functions that read the stream in the argument with the given index. The
// receiver of a method is argument 0. A function that makes or sends a request reads its body.
var readsArgument = engine.NewFuncTable(map[string]int{
	"io.ReadAll":                                         0,
	"io/ioutil.ReadAll":                                  0,
	"io.Copy":                                            1,
	"(*bytes.Buffer).ReadFrom":                           1,
	"(*encoding/json.Decoder).Decode":                    0,
	"(*encoding/xml.Decoder).Decode":                     0,
	"net/http.NewRequest":                                2,
	"net/http.NewRequestWithContext":                     3,
	"net/http.Post":                                      2,
	"(*net/http.Client).Post":                            3,
	"(*github.com/gin-gonic/gin.Context).BindJSON":       0,
	"(*github.com/gin-gonic/gin.Context).ShouldBindJSON": 0,
	"(*github.com/gin-gonic/gin.Context).GetRawData":     0,
})

const ginContext = "github.com/gin-gonic/gin.Context"

// streamReadOf returns the read of a stream by call.
func streamReadOf(call *ssa.Call) (streamRead, bool) {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return streamRead{}, false
	}
	i, ok := readsArgument.Of(callee)
	if !ok || i >= len(call.Call.Args) {
		return streamRead{}, false
	}
	read := streamRead{call: call}
	from := inspect.MadeFrom(call.Call.Args[i])
	if made, ok := from.(*ssa.Call); ok && callee.Name() == "Decode" {
		maker := made.Call.StaticCallee()
		if maker == nil || maker.Name() != "NewDecoder" || len(made.Call.Args) != 1 {
			return streamRead{}, false
		}
		read.decoder, from = made, made.Call.Args[0]
	}
	switch callee.String() {
	case "io.ReadAll", "io/ioutil.ReadAll", "(*github.com/gin-gonic/gin.Context).GetRawData":
		read.drops = !isRead(inspect.Acquired(call).Value)
	case "io.Copy":
		read.drops = isDiscard(call.Call.Args[0])
	}
	if inspect.TypeIs(from.Type(), ginContext) {
		read.stream = stream{from, true}
		return read, true
	}
	read.stream, ok = streamOf(from)
	return read, ok
}

// isDiscard reports whether v is io.Discard.
func isDiscard(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return false
	}
	global, ok := load.X.(*ssa.Global)
	return ok && (global.String() == "io.Discard" || global.String() == "io/ioutil.Discard")
}

// streamOf returns the stream that the reader v reads.
func streamOf(v ssa.Value) (stream, bool) {
	return streamOfSeen(v, nil)
}

func streamOfSeen(v ssa.Value, seen map[ssa.Value]bool) (stream, bool) {
	v = inspect.MadeFrom(v)
	if seen[v] || len(seen) >= engine.MaxSteps {
		return stream{}, false
	}
	switch x := v.(type) {
	case *ssa.Call:
		switch callee := x.Call.StaticCallee(); {
		case callee == nil:
		case callee.String() == "io.NopCloser", callee.String() == "io/ioutil.NopCloser", callee.String() == "bufio.NewReader":
			if seen == nil {
				seen = make(map[ssa.Value]bool)
			}
			seen[v] = true
			return streamOfSeen(x.Call.Args[0], seen)
		case callee.String() == "net/http.MaxBytesReader":
			if seen == nil {
				seen = make(map[ssa.Value]bool)
			}
			seen[v] = true
			return streamOfSeen(x.Call.Args[1], seen)
		case inspect.InMemory(x) && onlyStreamReads(x):
			return stream{of: x}, true
		}
	case *ssa.Phi: // for example, nil or a reader
		for _, e := range x.Edges {
			if made, ok := inspect.MadeFrom(e).(*ssa.Call); ok && inspect.InMemory(made) {
				return stream{of: x}, onlyStreamReads(x)
			}
		}
	case *ssa.UnOp:
		if addr, ok := x.X.(*ssa.FieldAddr); ok && isBody(addr) {
			return stream{bodyOwner(addr.X), true}, true
		}
	}
	return stream{}, false
}

// onlyStreamReads reports whether the function gives the reader only to calls that read it to its
// end. Other code can fill it again, or go back to its start.
func onlyStreamReads(reader ssa.Value) bool {
	return !slices.ContainsFunc(*reader.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.MakeInterface:
			return !onlyStreamReads(x)
		case *ssa.ChangeInterface:
			return !onlyStreamReads(x)
		case *ssa.Call:
			callee := x.Call.StaticCallee()
			if callee == nil {
				return true
			}
			if i, ok := readsArgument.Of(callee); ok {
				return x.Call.Args[i] != reader
			}
			switch callee.String() {
			case "io.NopCloser", "io/ioutil.NopCloser", "bufio.NewReader", "encoding/json.NewDecoder", "encoding/xml.NewDecoder",
				"(*bytes.Reader).Len", "(*bytes.Buffer).Len", "(*strings.Reader).Len":
				return false
			}
		}
		return true
	})
}

// isBody reports whether addr is the field Body of a request or a response.
func isBody(addr *ssa.FieldAddr) bool {
	field, ok := engine.FieldVar(addr)
	if !ok || field.Name() != "Body" {
		return false
	}
	kind := inspect.TypeName(addr.X.Type())
	return kind == "net/http.Request" || kind == "net/http.Response"
}

// bodyOwner returns the value that names a request or a response. For the request of a gin.Context,
// it is the context.
func bodyOwner(v ssa.Value) ssa.Value {
	v = engine.Origin(v)
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if addr, ok := load.X.(*ssa.FieldAddr); ok && inspect.TypeIs(addr.X.Type(), ginContext) {
			return engine.Origin(addr.X)
		}
	}
	return v
}

// isNewAt reports whether the stream can have new data after instr: instr makes its value, or
// stores a new body, or is a call that can do this.
func (s stream) isNewAt(instr ssa.Instruction) bool {
	if made, ok := s.of.(ssa.Instruction); ok && made == instr {
		return true
	}
	if !s.body {
		return false
	}
	switch x := instr.(type) {
	case *ssa.Store:
		addr, ok := x.Addr.(*ssa.FieldAddr)
		return ok && (isBody(addr) && bodyOwner(addr.X) == s.of || inspect.TypeIs(addr.X.Type(), ginContext) && engine.Origin(addr.X) == s.of)
	case ssa.CallInstruction:
		call := x.Common()
		if callee := call.StaticCallee(); callee != nil && keepsBody(callee) {
			return false
		}
		return call.IsInvoke() && bodyOwner(call.Value) == s.of ||
			slices.ContainsFunc(call.Args, func(arg ssa.Value) bool { return bodyOwner(inspect.MadeFrom(arg)) == s.of })
	case *ssa.MakeClosure:
		return slices.ContainsFunc(x.Bindings, func(bound ssa.Value) bool {
			value, ok := engine.SoleValue(bound)
			return ok && bodyOwner(value) == s.of
		})
	}
	return false
}

// keepsBody reports whether fn is a function of net/http or gin that does not store a new body.
func keepsBody(fn *ssa.Function) bool {
	if fn.Pkg == nil || fn.Signature.Recv() == nil {
		return false
	}
	switch inspect.TypeName(fn.Signature.Recv().Type()) {
	case "net/http.Request", "net/http.Response":
		return true
	case ginContext:
		return fn.Name() != "Next"
	}
	return false
}

func reportDrained(c *inspect.Checker, fn *ssa.Function, first, again streamRead) *claim.Finding {
	what, fix := "the reader", "make a new reader for each use"
	if first.stream.body {
		what, fix = "the body", "keep the data of the first read, or store a new reader in Body"
	}
	when := "the code already read " + what + " at " + c.At(first.call.Pos())
	if first.call == again.call {
		when = "the previous iteration of the loop already read " + what
	}
	return c.Emit(fn, report.RuleDrainedReader, again.call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code reads a stream again after its end",
		fmt.Sprintf("%s, so this call gets no data; %s", when, fix),
		[]report.Evidence{
			{Pos: first.call.Pos(), Label: "this call reads all the data"},
			{Pos: again.call.Pos(), Label: "this call reads the same stream again", Kind: report.StepConflict},
		})
}
