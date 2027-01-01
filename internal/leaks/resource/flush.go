package resource

import (
	"fmt"
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A writer that compresses or collects data keeps the last part of the data until Close or
// Flush. A deferred Close runs after the return statement reads the buffer:
//
//	var buf bytes.Buffer
//	w := gzip.NewWriter(&buf)
//	defer w.Close()
//	w.Write(data)
//	return buf.Bytes() // without the end of the data
//
// A writer for a different target, such as a file, also loses the last part if no code ends it.

// writerPackages holds the packages whose writers keep data until Close or Flush.
var writerPackages = []string{
	"archive/tar", "archive/zip", "bufio", "compress/flate", "compress/gzip", "compress/lzw", "compress/zlib",
	"encoding/ascii85", "encoding/base32", "encoding/base64", "encoding/csv", "mime/multipart", "mime/quotedprintable", "text/tabwriter",
	"github.com/andybalholm/brotli", "github.com/klauspost/compress/flate", "github.com/klauspost/compress/gzip",
	"github.com/klauspost/compress/zlib", "github.com/klauspost/compress/zstd", "github.com/klauspost/pgzip",
	"github.com/pierrec/lz4", "github.com/ulikunitz/xz",
}

// bufferedWriter is a writer that keeps a part of the data.
type bufferedWriter struct {
	made *ssa.Call
	// buffer is the bytes.Buffer or the strings.Builder that gets the data. It is nil if the data goes to a different
	// target.
	buffer ssa.Value
	// ends holds the calls of Close and Flush, except those that are deferred.
	ends []ssa.Instruction
	// deferred is a deferred call of Close or Flush, or nil.
	deferred ssa.Instruction
	writes   []ssa.Instruction
	// boundary is true if the function writes a boundary of a multipart.Writer itself, for example
	// to send a large file between two buffers.
	boundary bool
	// unsure is true if a function gets the writer and possibly ends it, but its code does not show this.
	unsure bool
}

// CheckFlushes reports a function that reads a buffer before the writer that fills it gave
// it all the data.
func CheckFlushes(c *inspect.Checker) {
	c.EachInstr(func(fn *ssa.Function, instr ssa.Instruction) {
		w, ok := bufferedWriterOf(instr)
		if !ok || !w.follow() {
			return
		}
		if w.buffer == nil {
			if !w.isEnded() {
				if has, sure := w.writesLast(c.Outcomes()); has {
					confirmIf(c, w, sure, reportNeverEnded(c, fn, w))
				}
			}
		} else if !w.boundary || w.deferred != nil {
			if read, sure := w.earlyRead(c.Outcomes()); read != nil {
				confirmIf(c, w, sure, reportEarlyRead(c, fn, w, read))
			}
		}
	})
}

// confirmIf settles the finding f if a run surely has the defect. f can be nil. An encoder keeps nothing if the data has a fitting length, such
// as a hash of 48 bytes for base64. Thus the code must show data whose length is not constant.
func confirmIf(c *inspect.Checker, w *bufferedWriter, sure bool, f *claim.Finding) {
	if !sure || f == nil || strings.Contains(engine.CalleeOf(&w.made.Call).Name(), "Encoder") && !slices.ContainsFunc(w.writes, func(write ssa.Instruction) bool {
		call, ok := write.(ssa.CallInstruction)
		return ok && slices.ContainsFunc(call.Common().Args, func(arg ssa.Value) bool { return canHaveAnyLength(c, arg, 0) })
	}) {
		return
	}
	if w.unsure {
		f.Confirm("No function that gets the writer ends it.")
		return
	}
	f.Confirm()
}

// canHaveAnyLength reports whether the length of the text or the bytes in v surely depends on data from outside of the function.
func canHaveAnyLength(c *inspect.Checker, v ssa.Value, depth int) bool {
	switch x := engine.Origin(v).(type) {
	case *ssa.Convert:
		return canHaveAnyLength(c, x.X, depth)
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && engine.FuncIs(engine.CalleeOf(&call.Call), "io.ReadAll", "io/ioutil.ReadAll", "os.ReadFile", "io/ioutil.ReadFile")
	case *ssa.Parameter:
		if c.GivesOutside(x) {
			return true
		}
		i := slices.Index(x.Parent().Params, x)
		calls, _ := c.Prog.CallsOf(x.Parent())
		return depth < 3 && slices.ContainsFunc(calls, func(call ssa.CallInstruction) bool {
			args := call.Common().Args
			return i < len(args) && canHaveAnyLength(c, args[i], depth+1)
		})
	}
	return false
}

// bufferedWriterOf returns the writer that instr makes.
func bufferedWriterOf(instr ssa.Instruction) (*bufferedWriter, bool) {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return nil, false
	}
	callee := engine.CalleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil || !slices.Contains(writerPackages, engine.WithoutVersion(callee.Pkg().Path())) || !strings.HasPrefix(callee.Name(), "New") ||
		(!strings.Contains(callee.Name(), "Writer") && !strings.Contains(callee.Name(), "Encoder")) {
		return nil, false
	}
	for _, arg := range call.Call.Args {
		if boxed, ok := arg.(*ssa.MakeInterface); ok && inspect.IsBuffer(boxed.X.Type()) {
			return &bufferedWriter{made: call, buffer: boxed.X}, true
		}
	}
	// A multipart.Writer keeps no data. A stream of images never has an end, so the code does not close its writer.
	if callee.Pkg().Name() == "multipart" || !strings.Contains(callee.Name(), "Writer") || !types.IsInterface(call.Call.Args[0].Type()) {
		return nil, false
	}
	if target := inspect.MadeFrom(call.Call.Args[0]); engine.IsNilConst(target) || isDiscard(target) {
		return nil, false
	}
	return &bufferedWriter{made: call}, true
}

// endsWriter reports whether a method of a writer gives all the data to the buffer.
func endsWriter(name string) bool {
	return name == "Close" || name == "Flush" || name == "WriteAll" // of a csv.Writer
}

// follow finds the calls that use the writer. It returns false if code that it does not
// know can close the writer.
func (w *bufferedWriter) follow() bool {
	if w.made.Call.Signature().Results().Len() == 1 {
		return w.trace(w.made, 0)
	}
	for _, ref := range *w.made.Referrers() {
		if x, ok := ref.(*ssa.Extract); ok && x.Index == 0 {
			return w.trace(x, 0)
		}
	}
	return false
}

// trace is follow for one value that holds the writer. depth is the number of functions
// between the maker of the writer and the function of the value. After a use that is not known, trace continues, because a later use can show that
// the function ends the writer.
func (w *bufferedWriter) trace(writer ssa.Value, depth int) bool {
	values := []ssa.Value{writer}
	seen := make(map[ssa.Value]bool)
	known := true
	unknown := false // a function that has no code here gets the writer
	for len(values) > 0 {
		v := values[len(values)-1]
		values = values[:len(values)-1]
		if seen[v] || v.Referrers() == nil {
			continue
		}
		seen[v] = true
		isInterface := types.IsInterface(v.Type()) && isWriterOnly(v.Type())
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case *ssa.FieldAddr:
				known = known && onlySets(x)
			case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.UnOp:
				values = append(values, x.(ssa.Value))
			case *ssa.TypeAssert:
				switch {
				case depth == 0:
					known = false // the function expects different writers
				case w.canHaveType(x.AssertedType):
					values = append(values, x)
				}
			case *ssa.Extract: // of a type assertion
				if x.Index == 0 {
					values = append(values, x)
				}
			case *ssa.Store:
				if x.Addr == v {
					continue
				}
				cell, ok := x.Addr.(*ssa.Alloc)
				if !ok {
					known = false
					continue
				}
				values = append(values, cell)
			case *ssa.MakeClosure:
				lit := x.Fn.(*ssa.Function)
				inner, ok := w.usedIn(lit.FreeVars[slices.Index(x.Bindings, v)], depth)
				known = known && ok
				w.unsure = w.unsure || inner.unsure
				switch {
				case !inner.isEnded():
					if len(inner.writes) > 0 {
						w.writes = append(w.writes, x)
					}
				case engine.OnlyDeferred(x):
					w.deferred = x
				default:
					w.ends, known = append(w.ends, x), false
				}
			case ssa.CallInstruction:
				name, on := inspect.MethodCall(x.Common())
				_, isDefer := x.(*ssa.Defer)
				switch {
				case on == v && endsWriter(name) && isDefer:
					w.deferred = x
				case on == v && endsWriter(name):
					w.ends = append(w.ends, x)
				case on == v && name == "Reset": // the writer now fills a different buffer
					known = false
				case on == v:
					w.boundary = w.boundary || name == "Boundary" && makesBoundary(x)
					if !slices.Contains(notWrites, name) {
						w.writes = append(w.writes, x)
					}
				case isInterface && w.copiesDirectly(x.Common()):
				case isInterface && w.canFlushItself(x.Common()):
					known = false
				default:
					w.writes = append(w.writes, x)
					callee, i := x.Common().StaticCallee(), slices.Index(x.Common().Args, v)
					if callee == nil || i < 0 || i >= len(callee.Params) || len(callee.Blocks) == 0 {
						// A function of the standard library does not end a writer that it gets as an io.Writer.
						w.unsure = w.unsure || !isInterface || !isStandard(x.Common())
						unknown = unknown || !isInterface
						continue
					}
					inner, ok := w.usedIn(callee.Params[i], depth)
					switch {
					case inner.isEnded():
						w.ends, known = append(w.ends, x), false
					case ok && len(inner.writes) == 0: // for example, a function that calls io.Copy
						w.writes = w.writes[:len(w.writes)-1]
					default:
						w.unsure = w.unsure || inner.unsure || !ok
						known = known && (ok || isInterface)
					}
				}
			default:
				known = false
			}
		}
	}
	// If the function has the deferred call, it does not expect that other code ends the writer.
	return known && (!unknown || w.deferred != nil)
}

// canHaveType reports whether a type assertion of the writer to t can succeed.
func (w *bufferedWriter) canHaveType(t types.Type) bool {
	made := w.made.Type()
	if results, ok := made.(*types.Tuple); ok {
		made = results.At(0).Type()
	}
	if types.IsInterface(made) {
		return true
	}
	if methods, ok := t.Underlying().(*types.Interface); ok {
		return types.Implements(made, methods)
	}
	return types.Identical(made, t)
}

// isStandard reports whether call calls a known function of the standard library.
func isStandard(call *ssa.CallCommon) bool {
	callee := engine.CalleeOf(call)
	return call.StaticCallee() != nil && callee != nil && callee.Pkg() != nil && engine.IsStdlibPkg(callee.Pkg().Path())
}

// onlySets reports whether the code only sets the field, as in w.Comma = ';'.
func onlySets(field *ssa.FieldAddr) bool {
	return !slices.ContainsFunc(*field.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.Store:
			return x.Addr != field
		case *ssa.FieldAddr: // of an embedded struct, as in gzip.Writer
			return !onlySets(x)
		}
		return true
	})
}

// makesBoundary reports whether the code puts "--" before the boundary that call gives. This is the
// form of a boundary in the data, but not in the header Content-Type.
func makesBoundary(call ssa.CallInstruction) bool {
	return call.Value() != nil && slices.ContainsFunc(*call.Value().Referrers(), func(ref ssa.Instruction) bool {
		sum, ok := ref.(*ssa.BinOp)
		if !ok {
			return false
		}
		before, ok := sum.X.(*ssa.Const)
		return ok && before.Value != nil && strings.HasSuffix(constant.StringVal(before.Value), "--")
	})
}

// copiesDirectly reports whether a call copies data to the buffer, and keeps no data in the
// writer. An empty bufio.Writer gives the reader directly to a bytes.Buffer.
func (w *bufferedWriter) copiesDirectly(call *ssa.CallCommon) bool {
	callee := engine.CalleeOf(call)
	return engine.FuncIs(callee, "io.Copy") &&
		engine.CalleeOf(&w.made.Call).Pkg().Path() == "bufio" && (w.buffer == nil || engine.PointsTo(w.buffer.Type(), "bytes.Buffer"))
}

// neverFlushes matches the functions that write to an io.Writer, and never flush it.
var neverFlushes = engine.NewFuncSet(map[string]string{
	"fmt":             "Fprint Fprintf Fprintln",
	"io":              "WriteString Copy CopyN CopyBuffer",
	"encoding/binary": "Write",
	"encoding/json":   "NewEncoder",
	"compress/flate compress/gzip compress/zlib": "NewWriter NewWriterLevel",
	"archive/tar": "NewWriter",
	"(*text/template.Template) (*html/template.Template)": "Execute ExecuteTemplate",
})

// canFlushItself reports whether the writer is a bufio.Writer, and a function that gets it as an interface can flush it. For example,
// jpeg.Encode, csv.NewWriter, and xml.NewEncoder use the bufio.Writer itself, and flush it.
func (w *bufferedWriter) canFlushItself(call *ssa.CallCommon) bool {
	return engine.CalleeOf(&w.made.Call).Pkg().Path() == "bufio" && !neverFlushes.HasFunc(engine.CalleeOf(call))
}

// usedIn follows the writer in a function that gets it as a parameter or as a captured variable.
// ok is false if the use is not known.
func (w *bufferedWriter) usedIn(writer ssa.Value, depth int) (inner bufferedWriter, ok bool) {
	inner = bufferedWriter{made: w.made, buffer: w.buffer}
	return inner, depth < 3 && inner.trace(writer, depth+1)
}

// isEnded reports whether a call of Close or Flush ends the writer.
func (w bufferedWriter) isEnded() bool { return len(w.ends) > 0 || w.deferred != nil }

// endsAfter reports whether a deferred call of Close or Flush can run after instr. It cannot if the
// function returns before the defer statement.
func (w bufferedWriter) endsAfter(instr ssa.Instruction) bool {
	return w.deferred != nil && (engine.MayPrecede(w.deferred, instr, w.made) || engine.MayPrecede(instr, w.deferred, w.made))
}

// notWrites holds the methods of the writers that leave no data in the writer. A tar.Writer
// writes a header directly to the buffer.
var notWrites = []string{
	"Available", "AvailableBuffer", "Boundary", "Buffered", "Error", "FormDataContentType", "SetBoundary", "Size", "WriteHeader",
}

// isWriterOnly reports whether a value of the interface type t has methods, but no
// method that ends the writer. Code that gets an empty interface can convert it to an io.Closer.
func isWriterOnly(t types.Type) bool {
	methods := types.NewMethodSet(t)
	if methods.Len() == 0 {
		return false
	}
	for i := range methods.Len() {
		if endsWriter(methods.At(i).Obj().Name()) {
			return false
		}
	}
	return true
}

// earlyRead returns an instruction that reads the buffer after a write, and before each call
// that gives it the last part of the data. It returns nil if there is none. sure is true if a run surely does this.
func (w *bufferedWriter) earlyRead(outcomes *outcome.Results) (read ssa.Instruction, sure bool) {
	of := engine.Origin(w.buffer)
	stop := func(cur ssa.Instruction) bool {
		return cur == w.made || slices.Contains(w.ends, cur)
	}
	for _, b := range w.made.Parent().Blocks {
		for _, instr := range b.Instrs {
			if !w.reads(instr, of) || !engine.Dominates(w.made, instr) || w.readsRest(instr, of) {
				continue
			}
			for _, write := range w.writes {
				if !engine.Reaches(write, instr, stop, nil) {
					continue
				}
				if open, found := outcomes.WayPast(write, instr, stop, w.failed()); found && open == nil {
					return instr, true
				}
				if read == nil && outcomes.HasRun(write, []ssa.Instruction{instr}, stop, nil) {
					read = instr
				}
			}
		}
	}
	return read, false
}

// readsRest reports whether the code ends the writer after the instruction read, and then reads the buffer again. It then wants the data in
// parts, for example to send a file between them.
func (w *bufferedWriter) readsRest(read ssa.Instruction, buffer ssa.Value) bool {
	return slices.ContainsFunc(w.ends, func(end ssa.Instruction) bool {
		return engine.Dominates(read, end) && engine.AnyInstr(read.Parent(), func(again ssa.Instruction) bool {
			return w.reads(again, buffer) && engine.Dominates(end, again)
		})
	})
}

// reads reports whether an instruction reads all of the buffer, or gives it to the caller. A call whose result has no use reads nothing. The
// caller gets a pointer to the buffer, and reads it after the deferred calls.
func (w *bufferedWriter) reads(instr ssa.Instruction, buffer ssa.Value) bool {
	isBuffer := func(v ssa.Value) bool {
		if boxed, ok := v.(*ssa.MakeInterface); ok {
			v = boxed.X
		}
		return inspect.SameOrigin(engine.Origin(v), buffer)
	}
	switch x := instr.(type) {
	case *ssa.Return:
		if w.endsAfter(x) {
			return false
		}
		for i := range x.Results {
			if isBuffer(engine.ReturnedValue(x, i)) {
				return true
			}
		}
	case *ssa.Call:
		name, on := inspect.MethodCall(&x.Call)
		return on != nil && isBuffer(on) && (name == "WriteTo" || (name == "Bytes" || name == "String") && len(inspect.UsesOfObject(x)) > 0)
	}
	return false
}

// writesLast reports whether the function can return after a write, and whether a run surely does this. If the writes are in a loop without
// an end, each part of the data leaves the writer when more data comes.
func (w *bufferedWriter) writesLast(outcomes *outcome.Results) (has, sure bool) {
	for _, write := range w.writes {
		var ends []*ssa.Return
		for _, b := range write.Parent().Blocks {
			if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != write.Parent().Recover && engine.Reaches(write, ret, inspect.Never, nil) {
				ends = append(ends, ret)
				has = has || outcomes.HasRun(write, []ssa.Instruction{ret}, inspect.Never, nil)
			}
		}
		if reached, open := outcomes.WayToReturn(write, ends, inspect.Never, w.failed()); len(reached) > 0 && open == nil {
			return true, true
		}
	}
	return has, false
}

// failed returns a function that reports whether a step occurs only after a failure of a write. The function can then give an error and only a
// part of the data.
func (w *bufferedWriter) failed() func(from, to *ssa.BasicBlock) bool {
	var steps []inspect.Edge
	for _, write := range w.writes {
		if call, ok := write.(*ssa.Call); ok {
			if err := inspect.Acquired(call).Err; err != nil {
				steps = append(steps, inspect.NilCheckEdges(err, false)...)
			}
		}
	}
	return func(from, to *ssa.BasicBlock) bool { return slices.Contains(steps, inspect.Edge{from, to}) }
}

func reportNeverEnded(c *inspect.Checker, fn *ssa.Function, w *bufferedWriter) *claim.Finding {
	writer := engine.CalleeOf(&w.made.Call)
	return c.Emit(fn, report.RuleUnflushedWriter, w.made.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"no code ends a writer that keeps a part of the data",
		fmt.Sprintf("the writer of %s.%s keeps the last part of the data, and no code calls %s, so this part is lost", writer.Pkg().Name(), writer.Name(), endOf(writer)),
		[]report.Evidence{
			{Pos: w.made.Pos(), Label: "the code makes the writer here", Kind: report.StepConflict},
			{Pos: engine.PosOf(w.writes[0]), Label: "the writer can keep this data"},
		})
}

// endOf returns the name of the method that ends a writer from maker.
func endOf(maker *types.Func) string {
	switch maker.Pkg().Name() {
	case "bufio", "csv", "tabwriter":
		return "Flush"
	}
	return "Close"
}

func reportEarlyRead(c *inspect.Checker, fn *ssa.Function, w *bufferedWriter, read ssa.Instruction) *claim.Finding {
	writer := engine.CalleeOf(&w.made.Call)
	end := endOf(writer)
	when := fmt.Sprintf("the code does not call %s", end)
	evidence := []report.Evidence{{Pos: w.made.Pos(), Label: "this writer fills the buffer"}}
	if w.endsAfter(read) {
		when = fmt.Sprintf("the deferred call of %s runs later", end)
		evidence = append(evidence, report.Evidence{Pos: w.deferred.Pos(), Label: "this call runs when the function returns"})
	} else if slices.ContainsFunc(w.ends, func(e ssa.Instruction) bool { return engine.MayPrecede(e, read, w.made) }) {
		when = fmt.Sprintf("the code does not call %s after every write", end)
	}
	return c.Emit(fn, report.RuleUnflushedWriter, read.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code reads a buffer before it has all the data",
		fmt.Sprintf("the writer of %s.%s still keeps the last part of the data, because %s; call %s before this statement", writer.Pkg().Name(), writer.Name(), when, end),
		append(evidence, report.Evidence{Pos: read.Pos(), Label: "the function reads the buffer here", Kind: report.StepConflict}))
}
