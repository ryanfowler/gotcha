package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds a pipe of io.Pipe that the writer does not close on each path:
//
//	pr, pw := io.Pipe()
//	go func() {
//		f, err := os.Open(name)
//		if err != nil {
//			return // the reader waits forever
//		}
//		defer f.Close()
//		io.Copy(pw, f)
//		pw.Close()
//	}()
//	upload(pr)
//
// A read from the pipe returns only if the writer writes data or closes the pipe.

var pipeWriter = &resource{name: "pipe writer", releases: []string{"Close", "CloseWithError"}}

// checkPipes reports the goroutines that can end without a close of the pipe to which they write.
func (c *checker) checkPipes() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok {
					if callee := calleeOf(&call.Call); engine.FuncIs(callee, "io.Pipe") {
						c.checkPipe(fn, call)
					}
				}
			}
		}
	}
}

func (c *checker) checkPipe(fn *ssa.Function, pipe *ssa.Call) {
	var reader, writer *ssa.Extract
	for _, ref := range *pipe.Referrers() {
		if x, ok := ref.(*ssa.Extract); ok && x.Index == 0 {
			reader = x
		} else if ok {
			writer = x
		}
	}
	if reader == nil || writer == nil {
		return
	}
	a := &acquisition{call: pipe, value: writer}
	c.inspectResource(fn, a, pipeWriter)
	// Only one goroutine can have the writer, and the function itself must not close it.
	if len(a.releases) > 0 || len(a.transfers) > 0 {
		return
	}
	var start *ssa.Go
	for _, use := range a.unknowns {
		g := goStatementOf(use.instr)
		if g == nil || start != nil && g != start {
			return
		}
		start = g
	}
	if start == nil || !usedOutside(reader, start) {
		return
	}
	body := start.Call.StaticCallee()
	if body == nil || len(body.Blocks) == 0 {
		return
	}
	inner := c.pipeInGoroutine(start, body, writer)
	if inner == nil {
		return
	}
	witness, _, _ := inner.searchLeak(body.Blocks[0], 0, nil, nil, inner.nothingAfter())
	if witness == nil {
		return
	}
	end := witness.pos
	if !end.IsValid() {
		end = body.Pos()
	}
	c.emit(fn, report.RuleUnclosedPipe, end, engine.Frame(fn).RelString(c.pass.Pkg),
		"a goroutine can end without closing its pipe",
		fmt.Sprintf("the goroutine can end here without a call of Close or CloseWithError on the writer of the pipe from %s; a read from the pipe then blocks forever; call CloseWithError on this path, or defer Close", c.at(pipe.Pos())),
		[]report.Evidence{
			{Pos: pipe.Pos(), Label: "the function makes the pipe here"},
			{Pos: start.Pos(), Label: "the goroutine that writes to the pipe starts here"},
			{Pos: end, Label: "the goroutine can end here", Kind: report.StepConflict},
		})
}

// usedOutside reports whether code other than the goroutine that start starts uses v. If only the
// goroutine has the reader of its pipe, nothing reads before the goroutine passes it on.
func usedOutside(v ssa.Value, start *ssa.Go) bool {
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		store, ok := ref.(*ssa.Store)
		if !ok {
			_, debug := ref.(*ssa.DebugRef)
			return !debug && ref != start
		}
		cell, ok := store.Addr.(*ssa.Alloc)
		return !ok || slices.ContainsFunc(*cell.Referrers(), func(ref ssa.Instruction) bool {
			_, debug := ref.(*ssa.DebugRef)
			return ref != store && !debug && goStatementOf(ref) != start
		})
	})
}

// goStatementOf returns the go statement that instr belongs to: the statement itself, or the
// statement that starts the function literal instr. It returns nil if there is none.
func goStatementOf(instr ssa.Instruction) *ssa.Go {
	if start, ok := instr.(*ssa.Go); ok {
		return start
	}
	literal, ok := instr.(*ssa.MakeClosure)
	if !ok || len(*literal.Referrers()) != 1 {
		return nil
	}
	start, _ := (*literal.Referrers())[0].(*ssa.Go)
	return start
}

// pipeInGoroutine returns what body, the function of the goroutine, does with the writer of a pipe.
// It returns nil if this is not known.
func (c *checker) pipeInGoroutine(start *ssa.Go, body *ssa.Function, writer ssa.Value) *acquisition {
	var own ssa.Value // the parameter that gets the writer, or the variable that holds it
	if i := slices.Index(start.Call.Args, writer); i >= 0 && i < len(body.Params) {
		own = body.Params[i]
	}
	if literal, ok := start.Call.Value.(*ssa.MakeClosure); ok && own == nil {
		for i, bound := range literal.Bindings {
			if cell, ok := bound.(*ssa.Alloc); ok {
				if store := soleAllocStore(start.Parent(), cell); store != nil && store.Val == writer {
					own = body.FreeVars[i]
				}
			}
		}
	}
	if own == nil {
		return nil
	}
	a := &acquisition{value: own, endless: c.endlessEdges(body)}
	if _, ok := own.(*ssa.Parameter); ok {
		c.inspectResource(body, a, pipeWriter)
	} else {
		for _, ref := range *own.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.UnOp:
				load := &acquisition{value: x}
				c.inspectResource(body, load, pipeWriter)
				a.releases = append(a.releases, load.releases...)
				a.unknowns = append(a.unknowns, slices.Concat(load.transfers, load.unknowns)...)
			case *ssa.MakeClosure:
				if d := soleDeferOfClosure(x); d != nil {
					if lit, ok := x.Fn.(*ssa.Function); ok {
						if i := slices.Index(x.Bindings, own); i >= 0 && i < len(lit.FreeVars) {
							c.inspectDeferredPipe(lit, lit.FreeVars[i], d, x, a)
							continue
						}
					}
				}
				a.addUnknown(x, nil)
			default:
				return nil
			}
		}
	}
	a.nothing = append(a.nothing, closedReaderEdges(body)...)
	return a
}

// inspectDeferredPipe examines what a deferred closure lit does with the captured pipe writer.
// It records a release only if the closure actually closes the pipe writer, records an unknown
// use if the closure passes it to an unknown closer, and ignores read-only/logging uses.
func (c *checker) inspectDeferredPipe(lit *ssa.Function, captured ssa.Value, d *ssa.Defer, mc *ssa.MakeClosure, a *acquisition) {
	if captured.Referrers() == nil {
		return
	}
	var released, unknown bool
	for _, ref := range *captured.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if x.Op != token.MUL {
				unknown = true
				continue
			}
			load := &acquisition{value: x}
			c.inspectResource(lit, load, pipeWriter)
			if len(load.releases) > 0 {
				released = true
			}
			if len(load.transfers) > 0 || len(load.unknowns) > 0 {
				unknown = true
			}
		default:
			unknown = true
		}
	}
	switch {
	case released:
		a.addRelease(d, nil)
	case unknown:
		a.addUnknown(mc, nil)
	}
}

// closedReaderEdges returns the edges that fn takes only after a failure of a write. A write to a
// pipe fails only if the reader is already closed, and then nothing waits.
func closedReaderEdges(fn *ssa.Function) []edge {
	var edges []edge
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || !failsWithReader(&call.Call) {
				continue
			}
			if isError(call.Type()) {
				edges = append(edges, failedEdges(call)...)
			} else if err := acquired(call).err; err != nil {
				edges = append(edges, failedEdges(err)...)
			}
		}
	}
	return edges
}

// failsWithReader reports whether a call fails only if a write to its destination fails. An encoder can
// also fail because of a value that it cannot encode, but the types of most values prevent this.
func failsWithReader(call *ssa.CallCommon) bool {
	callee := calleeOf(call)
	if callee == nil || len(call.Args) > 0 && !call.IsInvoke() && isOtherWriter(call.Args[0]) {
		return false
	}
	switch callee.Name() {
	case "Write", "WriteString", "WriteByte", "WriteRune", "WriteField", "WriteHeader", "WriteAll",
		"CreateFormFile", "CreateFormField", "CreatePart", "CreateHeader", "Encode", "EncodeToken",
		"EncodeElement", "Execute", "ExecuteTemplate", "Flush", "Close", "Fprint", "Fprintf", "Fprintln":
		return true
	}
	return false
}

// isOtherWriter reports whether v is a file or a buffer, and thus not a writer to a pipe.
func isOtherWriter(v ssa.Value) bool {
	switch typeName(madeFrom(v).Type()) {
	case "os.File", "bytes.Buffer", "strings.Builder":
		return true
	}
	return false
}

// canClose reports whether an interface has the method Close.
func canClose(t types.Type) bool {
	obj, _, _ := types.LookupFieldOrMethod(t, false, nil, "Close")
	return obj != nil
}
