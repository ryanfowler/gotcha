package leaks

import (
	"fmt"
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// The method Wait of an exec.Cmd closes the pipes of StdoutPipe and StderrPipe when the
// command ends. Output that a goroutine did not read yet is then lost:
//
//	out, _ := cmd.StdoutPipe()
//	cmd.Start()
//	go io.Copy(log, out)
//	cmd.Wait()

// outputPipe is a pipe that a command writes to.
type outputPipe struct {
	made *ssa.Call // the call of StdoutPipe or StderrPipe
	cmd  ssa.Value
	// values holds the read end of the pipe, and the readers that wrap it. It also holds
	// the variables with these values.
	values map[ssa.Value]bool
}

// checkPipeReads reports a function that waits for a command while a different goroutine
// can still read the output of the command.
func (c *checker) checkPipeReads() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, p := range outputPipes(fn) {
			if c.checkPipeRead(fn, p) {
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
			if !ok || !isCmdMethod(&call.Call, "StdoutPipe", "StderrPipe") {
				continue
			}
			p := outputPipe{call, origin(call.Call.Args[0]), make(map[ssa.Value]bool)}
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

// isCmdMethod reports whether a call runs one of the named methods of an exec.Cmd.
func isCmdMethod(call *ssa.CallCommon, names ...string) bool {
	callee := calleeOf(call)
	return callee != nil && slices.Contains(names, callee.Name()) && callee.FullName() == "(*os/exec.Cmd)."+callee.Name()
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
			callee := calleeOf(&x.Call)
			if callee != nil && callee.Signature().Recv() == nil && callee.Pkg() != nil && slices.Contains([]string{"bufio", "io"}, callee.Pkg().Path()) &&
				(callee.Name() == "TeeReader" || callee.Name() == "LimitReader" || strings.HasPrefix(callee.Name(), "New")) {
				p.follow(x)
			}
		}
	}
}

// checkPipeRead reports whether it found a wait that can come before the end of the reads.
func (c *checker) checkPipeRead(fn *ssa.Function, p outputPipe) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			start, ok := instr.(*ssa.Go)
			if !ok || !engine.MayPrecede(p.made, start, nil) {
				continue
			}
			if p.usedBy(&start.Call) {
				if wait := p.waitAfter(fn, start); wait != nil {
					c.reportPipeRead(fn, p, wait, start)
					return true
				}
			}
		}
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
func (p *outputPipe) waitAfter(fn *ssa.Function, start *ssa.Go) *ssa.Call {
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
			case ok && isCmdMethod(&call.Call, "Wait", "Run"):
				if sameOrigin(origin(call.Call.Args[0]), p.cmd) {
					waits = append(waits, call)
				}
			case ok && stopsProcess(&call.Call) || waitsHere(instr, 0):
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
	callee := calleeOf(call)
	return callee != nil && (callee.FullName() == "(*os.Process).Kill" || callee.FullName() == "(*os.Process).Signal")
}

func (c *checker) reportPipeRead(fn *ssa.Function, p outputPipe, wait *ssa.Call, start *ssa.Go) {
	pipe, name := calleeOf(&p.made.Call).Name(), calleeOf(&wait.Call).Name()
	c.emit(fn, report.RuleWaitBeforeRead, wait.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the function waits for a command before it has all the output",
		fmt.Sprintf("%s closes the pipe of %s when the command ends, but the goroutine that starts at %s possibly did not read all the output yet; wait for the goroutine before the call of %s",
			name, pipe, c.at(start.Pos()), name),
		[]report.Evidence{
			{Pos: p.made.Pos(), Label: "the function gets the pipe here"},
			{Pos: start.Pos(), Label: "this goroutine reads the output"},
			{Pos: wait.Pos(), Label: name + " closes the pipe", Kind: report.StepConflict},
		})
}
