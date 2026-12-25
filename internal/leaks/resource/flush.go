package resource

import (
	"fmt"
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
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
}

// CheckFlushes reports a function that reads a buffer before the writer that fills it gave
// it all the data.
func CheckFlushes(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				w, ok := bufferedWriterOf(instr)
				if !ok || !w.follow() {
					continue
				}
				if w.buffer == nil {
					if !w.isEnded() && w.writesLast() {
						reportNeverEnded(c, fn, w)
					}
				} else if !w.boundary || w.deferred != nil {
					if read := w.earlyRead(); read != nil {
						reportEarlyRead(c, fn, w, read)
					}
				}
			}
		}
	}
}

// bufferedWriterOf returns the writer that instr makes.
func bufferedWriterOf(instr ssa.Instruction) (*bufferedWriter, bool) {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return nil, false
	}
	callee := inspect.CalleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil || !slices.Contains(writerPackages, versionless(callee.Pkg().Path())) || !strings.HasPrefix(callee.Name(), "New") ||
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

// versionless returns a package path without its major version.
func versionless(path string) string {
	if i := strings.LastIndex(path, "/v"); i > 0 && strings.Trim(path[i+2:], "0123456789") == "" {
		return path[:i]
	}
	return path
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
// between the maker of the writer and the function of the value.
func (w *bufferedWriter) trace(writer ssa.Value, depth int) bool {
	values := []ssa.Value{writer}
	seen := make(map[ssa.Value]bool)
	unknown := false // a function that has no code here gets the writer
	for len(values) > 0 {
		v := values[len(values)-1]
		values = values[:len(values)-1]
		if seen[v] || v.Referrers() == nil {
			continue
		}
		seen[v] = true
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case *ssa.FieldAddr:
				if !onlySets(x) {
					return false
				}
			case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.UnOp:
				values = append(values, x.(ssa.Value))
			case *ssa.Store:
				if x.Addr == v {
					continue
				}
				cell, ok := x.Addr.(*ssa.Alloc)
				if !ok {
					return false
				}
				values = append(values, cell)
			case *ssa.MakeClosure:
				lit := x.Fn.(*ssa.Function)
				inner, ok := w.usedIn(lit.FreeVars[slices.Index(x.Bindings, v)], depth)
				switch {
				case !ok:
					return false
				case !inner.isEnded():
					if len(inner.writes) > 0 {
						w.writes = append(w.writes, x)
					}
				case inspect.OnlyDeferred(x):
					w.deferred = x
				default:
					return false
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
					return false
				case on == v:
					w.boundary = w.boundary || name == "Boundary" && makesBoundary(x)
					if !slices.Contains(notWrites, name) {
						w.writes = append(w.writes, x)
					}
				case types.IsInterface(v.Type()) && isWriterOnly(v.Type()):
					if w.copiesDirectly(x.Common()) {
						continue
					}
					if !w.canOnlyWrite(x.Common()) {
						return false
					}
					if callee, i := x.Common().StaticCallee(), slices.Index(x.Common().Args, v); callee != nil && i >= 0 && i < len(callee.Params) && len(callee.Blocks) > 0 {
						if inner, ok := w.usedIn(callee.Params[i], depth); ok && len(inner.writes) == 0 {
							continue // for example, a function that calls io.Copy
						}
					}
					w.writes = append(w.writes, x)
				default:
					callee, i := x.Common().StaticCallee(), slices.Index(x.Common().Args, v)
					if callee == nil || i < 0 || i >= len(callee.Params) || len(callee.Blocks) == 0 {
						unknown = true
					} else if inner, ok := w.usedIn(callee.Params[i], depth); inner.isEnded() || !ok {
						return false
					} else if len(inner.writes) == 0 {
						continue
					}
					w.writes = append(w.writes, x)
				}
			default:
				return false
			}
		}
	}
	// If the function has the deferred call, it does not expect that other code ends the writer.
	return !unknown || w.deferred != nil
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
	callee := inspect.CalleeOf(call)
	return engine.FuncIs(callee, "io.Copy") &&
		inspect.CalleeOf(&w.made.Call).Pkg().Path() == "bufio" && (w.buffer == nil || inspect.PointsTo(w.buffer.Type(), "bytes.Buffer"))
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

// canOnlyWrite reports whether a function that gets a bufio.Writer as an interface cannot flush it. For example,
// jpeg.Encode, csv.NewWriter, and xml.NewEncoder use the bufio.Writer itself, and flush it.
func (w *bufferedWriter) canOnlyWrite(call *ssa.CallCommon) bool {
	if inspect.CalleeOf(&w.made.Call).Pkg().Path() != "bufio" {
		return true
	}
	callee := inspect.CalleeOf(call)
	return neverFlushes.HasFunc(callee)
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
// that gives it the last part of the data. It returns nil if there is none.
func (w *bufferedWriter) earlyRead() ssa.Instruction {
	of := engine.Origin(w.buffer)
	stop := func(cur ssa.Instruction) bool {
		return cur == w.made || slices.Contains(w.ends, cur)
	}
	for _, b := range w.made.Parent().Blocks {
		for _, instr := range b.Instrs {
			if !w.reads(instr, of) || !engine.Dominates(w.made, instr) {
				continue
			}
			if slices.ContainsFunc(w.writes, func(write ssa.Instruction) bool {
				return engine.Reaches(write, instr, stop, nil)
			}) {
				return instr
			}
		}
	}
	return nil
}

// reads reports whether an instruction reads all of the buffer, or gives it to the caller. The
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
		return on != nil && isBuffer(on) && (name == "Bytes" || name == "String" || name == "WriteTo")
	}
	return false
}

// writesLast reports whether the function can return after a write. If the writes are in a loop without an end, each part
// of the data leaves the writer when more data comes.
func (w *bufferedWriter) writesLast() bool {
	return slices.ContainsFunc(w.writes, func(write ssa.Instruction) bool {
		return inspect.AnyInstr(write.Parent(), func(instr ssa.Instruction) bool {
			_, returns := instr.(*ssa.Return)
			return returns && instr.Block() != write.Parent().Recover && engine.Reaches(write, instr, inspect.Never, nil)
		})
	})
}

func reportNeverEnded(c *inspect.Checker, fn *ssa.Function, w *bufferedWriter) {
	writer := inspect.CalleeOf(&w.made.Call)
	c.Emit(fn, report.RuleUnflushedWriter, w.made.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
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

func reportEarlyRead(c *inspect.Checker, fn *ssa.Function, w *bufferedWriter, read ssa.Instruction) {
	writer := inspect.CalleeOf(&w.made.Call)
	end := endOf(writer)
	when := fmt.Sprintf("the code does not call %s", end)
	evidence := []report.Evidence{{Pos: w.made.Pos(), Label: "this writer fills the buffer"}}
	if w.endsAfter(read) {
		when = fmt.Sprintf("the deferred call of %s runs later", end)
		evidence = append(evidence, report.Evidence{Pos: w.deferred.Pos(), Label: "this call runs when the function returns"})
	} else if slices.ContainsFunc(w.ends, func(e ssa.Instruction) bool { return engine.MayPrecede(e, read, w.made) }) {
		when = fmt.Sprintf("the code does not call %s after every write", end)
	}
	c.Emit(fn, report.RuleUnflushedWriter, read.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code reads a buffer before it has all the data",
		fmt.Sprintf("the writer of %s.%s still keeps the last part of the data, because %s; call %s before this statement", writer.Pkg().Name(), writer.Name(), when, end),
		append(evidence, report.Evidence{Pos: read.Pos(), Label: "the function reads the buffer here", Kind: report.StepConflict}))
}
