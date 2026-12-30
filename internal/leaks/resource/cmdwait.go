package resource

import (
	"fmt"
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// The method Wait of an exec.Cmd closes the pipes of StdoutPipe and StderrPipe when the
// command ends. Output that a goroutine did not read yet is then lost:
//
//	out, _ := cmd.StdoutPipe()
//	cmd.Start()
//	go io.Copy(log, out)
//	cmd.Wait()
//
// The same occurs if a goroutine calls Wait while the function reads the pipe.

// outputPipe is a pipe that a command writes to.
type outputPipe struct {
	made *ssa.Call // the call of StdoutPipe or StderrPipe
	cmd  ssa.Value
	// values holds the read end of the pipe, and the readers that wrap it. It also holds
	// the variables with these values.
	values map[ssa.Value]bool
}

// CheckPipeReads reports a function that waits for a command while a different goroutine
// can still read the output of the command.
func CheckPipeReads(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, p := range outputPipes(fn) {
			if checkPipeRead(c, fn, p) {
				break // the other pipe has the same cause
			}
		}
	}
}

func outputPipes(fn *ssa.Function) []outputPipe {
	var pipes []outputPipe
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || !inspect.IsCmdMethod(&call.Call, "StdoutPipe", "StderrPipe") {
				continue
			}
			p := outputPipe{call, engine.Origin(call.Call.Args[0]), make(map[ssa.Value]bool)}
			for _, ref := range *call.Referrers() {
				if result, ok := ref.(*ssa.Extract); ok && result.Index == 0 {
					p.follow(result)
				}
			}
			pipes = append(pipes, p)
		}
	}
	return pipes
}

// follow adds v, and the values that read through v, to the values of the pipe.
func (p *outputPipe) follow(v ssa.Value) {
	if p.values[v] || v.Referrers() == nil {
		return
	}
	p.values[v] = true
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.MakeInterface:
			p.follow(x)
		case *ssa.ChangeInterface:
			p.follow(x)
		case *ssa.UnOp:
			if x.Op == token.MUL { // a load of the variable
				p.follow(x)
			}
		case *ssa.Store:
			if cell, ok := x.Addr.(*ssa.Alloc); ok && x.Val == v {
				p.follow(cell)
			}
		case *ssa.Call:
			// bufio.NewReader, bufio.NewScanner, io.TeeReader, and similar functions
			callee := engine.CalleeOf(&x.Call)
			if callee != nil && callee.Signature().Recv() == nil && callee.Pkg() != nil && slices.Contains([]string{"bufio", "io"}, callee.Pkg().Path()) &&
				(callee.Name() == "TeeReader" || callee.Name() == "LimitReader" || strings.HasPrefix(callee.Name(), "New")) {
				p.follow(x)
			}
		}
	}
}

// checkPipeRead reports whether it found a wait that can come before the end of the reads.
func checkPipeRead(c *inspect.Checker, fn *ssa.Function, p outputPipe) bool {
	other := p.waitInGoroutine(fn)
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if !engine.MayPrecede(p.made, instr, nil) {
				continue
			}
			switch x := instr.(type) {
			case *ssa.Go:
				if !p.usedBy(&x.Call) {
					continue
				}
				wait := p.waitAfter(fn, x)
				if wait == nil && other != nil && other.start != x && !stopsAnyProcess(fn) && !p.waitsBetween(x, other.start) && p.drainedBy(&x.Call, 0) {
					wait = other.call
				}
				if wait != nil {
					f := reportPipeRead(c, fn, p, wait, x)
					after, _ := wait.(ssa.Instruction)
					if other != nil && wait == other.call {
						after = other.start
					}
					if f != nil && p.drainedBy(&x.Call, 0) && !usesOnlyWithout(after, x) {
						c.ConfirmWay(f, x, after, func(instr ssa.Instruction) bool { return meets(instr, &x.Call) }, p.notStarted(fn))
					}
					return true
				}
			case *ssa.Call:
				if other != nil && engine.MayPrecede(other.start, x, p.made) && p.readsAll(x) {
					if f := reportPipeRead(c, fn, p, other.call, x); f != nil {
						c.ConfirmWay(f, other.start, x, func(instr ssa.Instruction) bool { return meets(instr, &other.start.Call) }, p.notStarted(fn))
					}
					return true
				}
			}
		}
	}
	return false
}

// waitsBetween reports whether the function can wait for a goroutine after it starts the
// goroutine first, and before it starts the goroutine second.
func (p *outputPipe) waitsBetween(first, second *ssa.Go) bool {
	return engine.AnyInstr(first.Parent(), func(instr ssa.Instruction) bool {
		_, deferred := instr.(*ssa.Defer)
		return !deferred && inspect.WaitsHere(instr, 0) && engine.MayPrecede(first, instr, p.made) && engine.MayPrecede(instr, second, p.made)
	})
}

// goroutineWait is a call in a goroutine that waits for a command.
type goroutineWait struct {
	start *ssa.Go
	call  ssa.CallInstruction
}

// waitInGoroutine returns a goroutine of fn that waits for the command, and that does not
// wait for something else first. It returns nil if there is none.
func (p *outputPipe) waitInGoroutine(fn *ssa.Function) *goroutineWait {
	waits := func(call *ssa.CallCommon) bool {
		return inspect.IsCmdMethod(call, "Wait") && inspect.SameOrigin(engine.Origin(call.Args[0]), p.cmd)
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			start, ok := instr.(*ssa.Go)
			if !ok || !engine.MayPrecede(p.made, start, nil) {
				continue
			}
			if waits(&start.Call) {
				return &goroutineWait{start, start}
			}
			lit, ok := start.Call.Value.(*ssa.MakeClosure)
			if !ok {
				continue
			}
			if call := firstWait(lit.Fn.(*ssa.Function), waits); call != nil {
				return &goroutineWait{start, call}
			}
		}
	}
	return nil
}

// firstWait returns a call in fn that waits, as the function waits tells. It returns nil if
// fn can wait for a different goroutine first, or read something.
func firstWait(fn *ssa.Function, waits func(*ssa.CallCommon) bool) *ssa.Call {
	var found *ssa.Call
	var others []ssa.Instruction
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.Defer); ok {
				continue
			}
			call, ok := instr.(*ssa.Call)
			switch {
			case ok && waits(&call.Call):
				if found == nil {
					found = call
				}
			case ok || inspect.WaitsHere(instr, 0):
				others = append(others, instr)
			}
		}
	}
	if found == nil || slices.ContainsFunc(others, func(instr ssa.Instruction) bool { return engine.MayPrecede(instr, found, nil) }) {
		return nil
	}
	return found
}

// maxDrainCalls is the largest number of calls that drainedBy follows.
const maxDrainCalls = 3

// meets reports whether instr is a call of a function without known code that gets an object of the goroutine that start runs. It can wait for
// the goroutine.
func meets(instr ssa.Instruction, start *ssa.CallCommon) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	if callee := call.Call.StaticCallee(); callee != nil && (len(callee.Blocks) > 0 || callee.Pkg != nil && engine.IsStdlibPkg(callee.Pkg.Pkg.Path())) {
		return false // see waitAfter
	}
	objects := objectsOf(start)
	return slices.ContainsFunc(append(slices.Clone(call.Call.Args), call.Call.Value), func(v ssa.Value) bool {
		return slices.ContainsFunc(objects, func(object ssa.Value) bool {
			load, ok := v.(*ssa.UnOp)
			return v == object || ok && load.X == object || inspect.SameOrigin(engine.Origin(v), engine.Origin(object))
		})
	})
}

// objectsOf returns the arguments and the captured variables of the function that call runs.
func objectsOf(call *ssa.CallCommon) []ssa.Value {
	objects := slices.Clone(call.Args)
	if lit, ok := call.Value.(*ssa.MakeClosure); ok {
		objects = append(objects, lit.Bindings...)
	}
	return objects
}

// usesOnlyWithout reports whether the function uses an object of the goroutine that start runs, but not in a run through wait. The program
// possibly does not need the output in this run:
//
//	go func() { data, _ = io.ReadAll(out); close(done) }()
//	if failed {
//		return nil, cmd.Wait()
//	}
//	<-done
//	return data, nil
func usesOnlyWithout(wait ssa.Instruction, start *ssa.Go) bool {
	objects := objectsOf(&start.Call)
	for i := 0; i < len(objects); i++ {
		object := engine.Origin(objects[i])
		value := object
		if sole, ok := engine.SoleValue(object); ok && sole.Parent() == start.Parent() { // the goroutine does not set the variable
			value = sole
		}
		switch value := value.(type) {
		case *ssa.MakeClosure: // the goroutine can call the literal
			for _, bound := range value.Bindings {
				if !slices.Contains(objects, bound) {
					objects = append(objects, bound)
				}
			}
		case *ssa.Alloc, *ssa.MakeChan, *ssa.MakeMap, *ssa.MakeSlice:
			if usesAfter(start, object) && !usesAfter(wait, object) {
				return true
			}
		}
	}
	return false
}

// usesAfter reports whether the function of instr can use the object after instr, before it makes the object again.
func usesAfter(instr ssa.Instruction, object ssa.Value) bool {
	made, _ := object.(ssa.Instruction)
	return engine.AnyInstr(instr.Parent(), func(use ssa.Instruction) bool {
		return slices.ContainsFunc(use.Operands(nil), func(v *ssa.Value) bool { return *v != nil && engine.Origin(*v) == object }) &&
			engine.Reaches(instr, use, func(next ssa.Instruction) bool { return next == made }, nil)
	})
}

// notStarted returns a function that reports whether the code goes from one block to the next because the command did not start. Wait then
// returns at once.
func (p *outputPipe) notStarted(fn *ssa.Function) func(from, to *ssa.BasicBlock) bool {
	var failed []inspect.Edge
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && inspect.IsCmdMethod(&call.Call, "Start") && inspect.SameOrigin(engine.Origin(call.Call.Args[0]), p.cmd) {
				failed = append(failed, inspect.NilCheckEdges(call, false)...)
			}
		}
	}
	return func(from, to *ssa.BasicBlock) bool { return slices.Contains(failed, inspect.Edge{from, to}) }
}

// drainedBy reports whether the function that call runs reads the pipe to its end. Code that
// reads only the first message of a command does not need the rest.
func (p *outputPipe) drainedBy(call *ssa.CallCommon, depth int) bool {
	callee := call.StaticCallee()
	if callee == nil || depth > maxDrainCalls {
		return false
	}
	inner := outputPipe{values: make(map[ssa.Value]bool)}
	for i, arg := range call.Args {
		if p.values[arg] && i < len(callee.Params) {
			inner.follow(callee.Params[i])
		}
	}
	if lit, ok := call.Value.(*ssa.MakeClosure); ok {
		for i, bound := range lit.Bindings {
			if p.values[bound] {
				inner.follow(callee.FreeVars[i])
			}
		}
	}
	return len(inner.values) > 0 && engine.AnyInstr(callee, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && (inner.readsAll(call) || inner.drainedBy(&call.Call, depth+1))
	})
}

// readsAll reports whether a call reads the pipe to its end and keeps the data, or is the condition of a loop
// that does so.
func (p *outputPipe) readsAll(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil {
		return false
	}
	switch callee.FullName() {
	case "io.Copy":
		return p.values[call.Call.Args[1]] && !isDiscard(call.Call.Args[0])
	case "io.ReadAll", "io/ioutil.ReadAll":
		return p.values[call.Call.Args[0]] && isRead(inspect.Acquired(call).Value)
	case "(*bufio.Scanner).Scan":
		return p.values[call.Call.Args[0]] && isOnlyExit(call.Block()) && engine.AnyInstr(call.Parent(), p.givesLine)
	}
	return false
}

// givesLine reports whether instr gets the line of a scanner that reads the pipe.
func (p *outputPipe) givesLine(instr ssa.Instruction) bool {
	call, ok := instr.(*ssa.Call)
	return ok && engine.FuncIs(engine.CalleeOf(&call.Call), "(*bufio.Scanner).Text", "(*bufio.Scanner).Bytes") && p.values[call.Call.Args[0]]
}

// isOnlyExit reports whether b is in a loop, and the innermost loop with b ends only in b.
func isOnlyExit(b *ssa.BasicBlock) bool {
	for header := b; header != nil; header = header.Idom() {
		body, back := engine.NaturalLoop(header)
		if len(back) == 0 || !body[b] {
			continue
		}
		for in := range body {
			if in != b && slices.ContainsFunc(in.Succs, func(succ *ssa.BasicBlock) bool { return !body[succ] }) {
				return false
			}
		}
		return true
	}
	return false
}

// usedBy reports whether a call gets the pipe, as an argument or in a closure.
func (p *outputPipe) usedBy(call *ssa.CallCommon) bool {
	isPipe := func(v ssa.Value) bool { return p.values[v] }
	if lit, ok := call.Value.(*ssa.MakeClosure); ok && slices.ContainsFunc(lit.Bindings, isPipe) {
		return true
	}
	return p.values[call.Value] || slices.ContainsFunc(call.Args, isPipe)
}

// waitAfter returns a call that waits for the command after the start of a goroutine. It
// returns nil if fn can wait for the goroutine first, or if it stops the command.
func (p *outputPipe) waitAfter(fn *ssa.Function, start *ssa.Go) ssa.CallInstruction {
	var waits []*ssa.Call
	var others []ssa.Instruction
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if !engine.MayPrecede(start, instr, p.made) {
				continue
			}
			if _, ok := instr.(*ssa.Defer); ok {
				continue // it runs after a wait in the body
			}
			call, ok := instr.(*ssa.Call)
			switch {
			case ok && inspect.IsCmdMethod(&call.Call, "Wait", "Run"):
				if inspect.SameOrigin(engine.Origin(call.Call.Args[0]), p.cmd) {
					waits = append(waits, call)
				}
			case ok && stopsProcess(&call.Call) || inspect.WaitsHere(instr, 0):
				others = append(others, instr)
			}
		}
	}
	for _, wait := range waits {
		if !slices.ContainsFunc(others, func(instr ssa.Instruction) bool { return engine.MayPrecede(instr, wait, p.made) }) {
			return wait
		}
	}
	return nil
}

// stopsProcess reports whether a call kills a process, or sends it a signal. The code then
// possibly does not need the rest of the output.
func stopsProcess(call *ssa.CallCommon) bool {
	callee := engine.CalleeOf(call)
	return engine.FuncIs(callee, "(*os.Process).Kill", "(*os.Process).Signal")
}

func stopsAnyProcess(fn *ssa.Function) bool {
	return anyCall(fn, func(call ssa.CallInstruction) bool { return stopsProcess(call.Common()) })
}

// reportPipeRead reports a wait for a command. reader is the go statement of the goroutine
// that reads the output, or a call of fn that reads it.
func reportPipeRead(c *inspect.Checker, fn *ssa.Function, p outputPipe, wait ssa.CallInstruction, reader ssa.Instruction) *claim.Finding {
	pipe, name := engine.CalleeOf(&p.made.Call).Name(), engine.CalleeOf(wait.Common()).Name()
	who, first, label := "the goroutine that starts at "+c.At(reader.Pos()), "wait for the goroutine", "this goroutine reads the output"
	if _, ok := reader.(*ssa.Call); ok {
		who, first, label = "the function that reads it at "+c.At(reader.Pos()), "read all the output", "the function reads the output here"
	}
	return c.Emit(fn, report.RuleWaitBeforeRead, wait.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the function waits for a command before it has all the output",
		fmt.Sprintf("%s closes the pipe of %s when the command ends, but %s possibly did not read all the output yet; %s before the call of %s",
			name, pipe, who, first, name),
		[]report.Evidence{
			{Pos: p.made.Pos(), Label: "the function gets the pipe here"},
			{Pos: reader.Pos(), Label: label},
			{Pos: wait.Pos(), Label: name + " closes the pipe", Kind: report.StepConflict},
		})
}
