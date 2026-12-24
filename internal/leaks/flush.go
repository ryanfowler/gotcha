package leaks

import (
	"fmt"
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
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

// writerPackages holds the packages whose writers keep data until Close or Flush.
var writerPackages = []string{
	"archive/tar", "archive/zip", "bufio", "compress/flate", "compress/gzip", "compress/lzw", "compress/zlib",
	"encoding/ascii85", "encoding/base32", "encoding/base64", "encoding/csv", "mime/multipart", "mime/quotedprintable", "text/tabwriter",
	"github.com/andybalholm/brotli", "github.com/klauspost/compress/flate", "github.com/klauspost/compress/gzip",
	"github.com/klauspost/compress/zlib", "github.com/klauspost/compress/zstd", "github.com/klauspost/pgzip",
	"github.com/pierrec/lz4", "github.com/ulikunitz/xz",
}

// bufferedWriter is a writer that fills a buffer in memory.
type bufferedWriter struct {
	made *ssa.Call
	// buffer is the bytes.Buffer or the strings.Builder.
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

// checkFlushes reports a function that reads a buffer before the writer that fills it gave
// it all the data.
func (c *checker) checkFlushes() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if w, ok := bufferedWriterOf(instr); ok && w.follow() && (!w.boundary || w.deferred != nil) {
					if read := w.earlyRead(); read != nil {
						c.reportEarlyRead(fn, w, read)
					}
				}
			}
		}
	}
}

// bufferedWriterOf returns the writer that instr makes, if it writes to a buffer.
func bufferedWriterOf(instr ssa.Instruction) (*bufferedWriter, bool) {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return nil, false
	}
	callee := calleeOf(&call.Call)
	if callee == nil || callee.Pkg() == nil || !slices.Contains(writerPackages, versionless(callee.Pkg().Path())) || !strings.HasPrefix(callee.Name(), "New") {
		return nil, false
	}
	for _, arg := range call.Call.Args {
		if boxed, ok := arg.(*ssa.MakeInterface); ok && isBuffer(boxed.X.Type()) {
			return &bufferedWriter{made: call, buffer: boxed.X}, true
		}
	}
	return nil, false
}

// versionless returns a package path without its major version.
func versionless(path string) string {
	if i := strings.LastIndex(path, "/v"); i > 0 && strings.Trim(path[i+2:], "0123456789") == "" {
		return path[:i]
	}
	return path
}

func isBuffer(t types.Type) bool {
	name := pointee(t)
	return name == "bytes.Buffer" || name == "strings.Builder"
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
				case onlyDeferred(x):
					w.deferred = x
				default:
					return false
				}
			case ssa.CallInstruction:
				name, on := methodCall(x.Common())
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
	callee := calleeOf(call)
	return callee != nil && callee.FullName() == "io.Copy" &&
		calleeOf(&w.made.Call).Pkg().Path() == "bufio" && pointee(w.buffer.Type()) == "bytes.Buffer"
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
	for _, b := range w.made.Parent().Blocks {
		for _, instr := range b.Instrs {
			if !w.reads(instr, of) || !engine.Dominates(w.made, instr) {
				continue
			}
			before := func(other ssa.Instruction) bool { return engine.MayPrecede(other, instr, w.made) }
			if slices.ContainsFunc(w.writes, before) && !slices.ContainsFunc(w.ends, before) {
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
		return sameOrigin(engine.Origin(v), buffer)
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
		name, on := methodCall(&x.Call)
		return on != nil && isBuffer(on) && (name == "Bytes" || name == "String" || name == "WriteTo")
	}
	return false
}

func (c *checker) reportEarlyRead(fn *ssa.Function, w *bufferedWriter, read ssa.Instruction) {
	writer := calleeOf(&w.made.Call)
	end := "Close"
	switch writer.Pkg().Name() {
	case "bufio", "csv", "tabwriter":
		end = "Flush"
	}
	when := fmt.Sprintf("the code does not call %s", end)
	evidence := []report.Evidence{{Pos: w.made.Pos(), Label: "this writer fills the buffer"}}
	if w.endsAfter(read) {
		when = fmt.Sprintf("the deferred call of %s runs later", end)
		evidence = append(evidence, report.Evidence{Pos: w.deferred.Pos(), Label: "this call runs when the function returns"})
	}
	c.emit(fn, report.RuleUnflushedWriter, read.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the code reads a buffer before it has all the data",
		fmt.Sprintf("the writer of %s.%s still keeps the last part of the data, because %s; call %s before this statement", writer.Pkg().Name(), writer.Name(), when, end),
		append(evidence, report.Evidence{Pos: read.Pos(), Label: "the function reads the buffer here", Kind: report.StepConflict}))
}
