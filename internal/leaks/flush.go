package leaks

import (
	"fmt"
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
	"archive/tar", "archive/zip", "bufio", "compress/bzip2", "compress/flate", "compress/gzip", "compress/lzw", "compress/zlib",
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
				if w, ok := bufferedWriterOf(instr); ok && w.follow() {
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

// follow finds the calls that use the writer. It returns false if other code can have the
// writer, and can close it.
func (w *bufferedWriter) follow() bool {
	values := []ssa.Value{w.made}
	if w.made.Call.Signature().Results().Len() > 1 {
		values = values[:0]
		for _, ref := range *w.made.Referrers() {
			if x, ok := ref.(*ssa.Extract); ok && x.Index == 0 {
				values = append(values, x)
			}
		}
	}
	seen := make(map[ssa.Value]bool)
	unknown := false // a call gets the writer, and possibly closes it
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
				ends := slices.ContainsFunc(x.Fn.(*ssa.Function).Blocks, func(b *ssa.BasicBlock) bool {
					return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
						call, ok := instr.(ssa.CallInstruction)
						if !ok {
							return false
						}
						name, _ := methodCall(call.Common())
						return endsWriter(name)
					})
				})
				switch {
				case !ends:
					w.writes = append(w.writes, x)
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
				case on == v:
					w.writes = append(w.writes, x)
				default:
					w.writes = append(w.writes, x)
					unknown = unknown || !types.IsInterface(v.Type()) || !isWriterOnly(v.Type())
				}
			default:
				return false
			}
		}
	}
	// If the function has the deferred call, it does not expect that other code closes the writer.
	return !unknown || w.deferred != nil
}

// isWriterOnly reports whether a value of the interface type t has no method that ends the
// writer.
func isWriterOnly(t types.Type) bool {
	methods := types.NewMethodSet(t)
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
	of := origin(w.buffer)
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

// reads reports whether an instruction reads all of the buffer, or gives it to the caller.
func (w *bufferedWriter) reads(instr ssa.Instruction, buffer ssa.Value) bool {
	isBuffer := func(v ssa.Value) bool {
		if boxed, ok := v.(*ssa.MakeInterface); ok {
			v = boxed.X
		}
		return sameOrigin(origin(v), buffer)
	}
	switch x := instr.(type) {
	case *ssa.Return:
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
	if w.deferred != nil {
		when = fmt.Sprintf("the deferred call of %s runs later", end)
		evidence = append(evidence, report.Evidence{Pos: w.deferred.Pos(), Label: "this call runs when the function returns"})
	}
	c.emit(fn, report.RuleUnflushedWriter, read.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the code reads a buffer before it has all the data",
		fmt.Sprintf("the writer of %s.%s still keeps the last part of the data, because %s; call %s before this statement", writer.Pkg().Name(), writer.Name(), when, end),
		append(evidence, report.Evidence{Pos: read.Pos(), Label: "the function reads the buffer here", Kind: report.StepConflict}))
}
