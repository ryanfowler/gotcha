package inspect

import (
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// An exec.Cmd closes the pipes of StdoutPipe and StderrPipe itself: Wait closes them after the end of the process, and Start closes them if
// it fails. Thus the caller of a function that only gives such a pipe does not need Close:
//
//	out, err := run.Output(cmd) // return cmd.StdoutPipe()
//	...
//	if err := cmd.Start(); err != nil {
//		return err
//	}
//	defer cmd.Wait()
//
// This file finds these calls, also in functions that get the command.

// CommandAnalyzer finds what the functions do with the commands that they get, and exports the fact facts.CommandUse for them.
var CommandAnalyzer = &analysis.Analyzer{
	Name:       "gotchacommands",
	Doc:        "finds the functions that start a command of their caller, wait for it, or give its pipe",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.CommandUse)},
	ResultType: reflect.TypeFor[*commandUses](),
	Run: func(pass *analysis.Pass) (any, error) {
		u := &commandUses{pass: pass, known: make(map[*types.Func]*facts.CommandUse)}
		for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
			if obj, ok := fn.Object().(*types.Func); ok && u.of(fn) != nil && obj.Origin() == obj {
				pass.ExportObjectFact(obj, u.of(fn))
			}
		}
		return u, nil
	},
}

// commandUses tells what functions do with the commands that they get.
type commandUses struct {
	pass *analysis.Pass
	// known has the functions of this package. The value is nil for a function that gets no command, and during the search for a function
	// that calls itself.
	known map[*types.Func]*facts.CommandUse
}

func isCommand(v ssa.Value) bool { return engine.PointsTo(v.Type(), "os/exec.Cmd") }

// of returns what fn does with the commands that it gets, or nil if this is not known.
func (u *commandUses) of(fn *ssa.Function) *facts.CommandUse {
	if fn.Parent() != nil {
		return u.examine(fn)
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return nil
	}
	obj = obj.Origin()
	if obj.Pkg() != u.pass.Pkg {
		if use := new(facts.CommandUse); u.pass.ImportObjectFact(obj, use) {
			return use
		}
		return nil
	}
	use, ok := u.known[obj]
	if !ok {
		u.known[obj] = nil
		use = u.examine(fn)
		u.known[obj] = use
	}
	return use
}

// examine is of for a function whose code is known. It returns nil if fn gets no command.
func (u *commandUses) examine(fn *ssa.Function) *facts.CommandUse {
	if len(fn.Blocks) == 0 || !slices.ContainsFunc(fn.Params, func(p *ssa.Parameter) bool { return isCommand(p) }) {
		return nil
	}
	use := new(facts.CommandUse)
	pipe := u.returnedPipe(fn)
	for i, param := range fn.Params {
		if !isCommand(param) {
			continue
		}
		steps := u.stepsOf(param, fn)
		if pipe == param {
			use.Pipes = append(use.Pipes, i)
		}
		if len(steps.starts) > 0 {
			use.Starts = append(use.Starts, i)
		}
		if steps.alwaysWaits(fn) {
			use.Waits = append(use.Waits, i)
		}
		if steps.failsClosed(fn) {
			use.FailsClosed = append(use.FailsClosed, i)
		}
	}
	return use
}

// pipeOf returns the command whose output pipe is the first result of call, or nil. started is true if the called function possibly also
// starts the command.
func (u *commandUses) pipeOf(call *ssa.CallCommon) (cmd ssa.Value, started bool) {
	if IsCmdMethod(call, "StdoutPipe", "StderrPipe") && !call.IsInvoke() {
		return engine.Origin(call.Args[0]), false
	}
	if callee := call.StaticCallee(); callee != nil {
		if use := u.of(callee); use != nil && len(use.Pipes) > 0 {
			i := use.Pipes[0]
			return engine.Origin(call.Args[i]), slices.Contains(use.Starts, i)
		}
	}
	return nil, false
}

// returnedPipe returns the command whose output pipe is the first result of fn, or nil. The result can also be nil at some returns.
func (u *commandUses) returnedPipe(fn *ssa.Function) ssa.Value {
	if fn.Signature.Results().Len() < 2 {
		return nil
	}
	calls, ok := returnedCalls(fn)
	if !ok {
		return nil
	}
	var from ssa.Value
	for _, call := range calls {
		cmd, _ := u.pipeOf(&call.Call)
		if cmd == nil || from != nil && from != cmd {
			return nil
		}
		from = cmd
	}
	return from
}

// commandSteps has what a function does with one command.
type commandSteps struct {
	// starts has the instructions that possibly start the command, or that give it to code that is not known.
	starts []ssa.Instruction
	waits  []commandWait
	// failed has the edges after which the pipes are closed because the start failed, and errs has the errors that tell this.
	failed []Edge
	errs   []ssa.Value
	// notStarted has the edges after which the command has no process.
	notStarted []Edge
}

// commandWait is an instruction after which the command surely gets a call of Wait, if it started.
type commandWait struct {
	instr ssa.Instruction
	// later is true if the call comes after the instruction, as for a defer statement.
	later bool
}

// stepsOf returns what fn, or a function literal in the function of cmd, does with the command cmd.
func (u *commandUses) stepsOf(cmd ssa.Value, fn *ssa.Function) *commandSteps {
	s := new(commandSteps)
	is := func(v ssa.Value) bool { return isCommand(v) && engine.Origin(v) == cmd }
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case ssa.CallInstruction:
				if i := slices.IndexFunc(x.Common().Args, is); i >= 0 {
					u.addCall(s, x, i)
				}
			case *ssa.MakeClosure:
				u.addClosure(s, x, cmd)
			case *ssa.FieldAddr:
				if field, ok := engine.FieldVar(x); ok && field.Name() == "Process" && is(x.X) {
					for _, ref := range *x.Referrers() {
						if load, ok := ref.(*ssa.UnOp); ok {
							s.notStarted = append(s.notStarted, NilCheckEdges(load, true)...)
						}
					}
				}
			case *ssa.Store:
				if _, local := x.Addr.(*ssa.Alloc); !local && is(x.Val) {
					s.starts = append(s.starts, x)
				}
			case *ssa.MakeInterface:
				if is(x.X) {
					s.starts = append(s.starts, x)
				}
			}
		}
	}
	return s
}

// addCall adds what call does with the command in its argument i.
func (u *commandUses) addCall(s *commandSteps, call ssa.CallInstruction, i int) {
	_, now := call.(*ssa.Call)
	starts, waits, failsClosed := true, false, false
	switch {
	case IsCmdMethod(call.Common(), "Wait"):
		starts, waits = false, true
	case IsCmdMethod(call.Common(), "Run"):
		waits, failsClosed = true, true
	case IsCmdMethod(call.Common(), "Start"):
		failsClosed = true
	case IsCmdMethod(call.Common(), "StdoutPipe", "StderrPipe", "StdinPipe", "String", "Environ"):
		starts = false
	default:
		if callee := call.Common().StaticCallee(); callee != nil {
			if use := u.of(callee); use != nil {
				starts, waits, failsClosed = slices.Contains(use.Starts, i), slices.Contains(use.Waits, i), slices.Contains(use.FailsClosed, i)
			}
		}
	}
	if starts {
		s.starts = append(s.starts, call)
	}
	if waits {
		s.waits = append(s.waits, commandWait{call, !now})
	}
	if value, ok := call.(*ssa.Call); ok && failsClosed {
		if err := errorResult(value); err != nil {
			s.errs = append(s.errs, err)
			s.failed = append(s.failed, FailedEdges(err)...)
		}
	}
}

// addClosure adds what the function literal or the method value of closure does with cmd, at each place that calls it or gives it away.
func (u *commandUses) addClosure(s *commandSteps, closure *ssa.MakeClosure, cmd ssa.Value) {
	lit := closure.Fn.(*ssa.Function)
	var starts, waits bool
	if method, ok := lit.Object().(*types.Func); ok && len(closure.Bindings) == 1 && isCommand(closure.Bindings[0]) {
		if engine.Origin(closure.Bindings[0]) != cmd {
			return
		}
		waits = method.Name() == "Wait" || method.Name() == "Run"
		starts = method.Name() != "Wait"
	} else {
		inner := u.stepsOf(cmd, lit)
		starts, waits = len(inner.starts) > 0, inner.alwaysWaits(lit)
	}
	if !starts && !waits {
		return
	}
	for _, place := range placesOf(closure) {
		if starts {
			s.starts = append(s.starts, place)
		}
		if waits {
			call, ok := place.(*ssa.Call)
			s.waits = append(s.waits, commandWait{place, !ok || call.Call.IsInvoke() || slices.Contains(call.Call.Args, ssa.Value(closure))})
		}
	}
}

// placesOf returns the instructions that call the function value v, or give it away. It follows a variable of the function.
func placesOf(v ssa.Value) (places []ssa.Instruction) {
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			cell, local := x.Addr.(*ssa.Alloc)
			if !local {
				places = append(places, x)
				continue
			}
			for _, use := range *cell.Referrers() {
				if load, ok := use.(*ssa.UnOp); ok {
					places = append(places, placesOf(load)...)
				}
			}
		default:
			places = append(places, ref)
		}
	}
	return places
}

// alwaysWaits reports whether fn waits for the command before each return, if the command started.
func (s *commandSteps) alwaysWaits(fn *ssa.Function) bool {
	a := Acquisition{Nothing: slices.Concat(s.failed, s.notStarted)}
	for _, wait := range s.waits {
		a.AddRelease(wait.instr, nil)
	}
	return len(s.waits) > 0 && !a.leakingReturnFromEntry(fn)
}

// failsClosed reports whether each error that fn gives tells that the pipes of the command are closed.
func (s *commandSteps) failsClosed(fn *ssa.Function) bool {
	results := fn.Signature.Results()
	if len(s.errs) == 0 || results.Len() == 0 || !IsError(results.At(results.Len()-1).Type()) {
		return false
	}
	seen := make(map[ssa.Value]bool)
	var onlyStart func(err ssa.Value) bool
	onlyStart = func(err ssa.Value) bool {
		err = engine.Origin(err)
		if phi, ok := err.(*ssa.Phi); ok {
			if seen[phi] {
				return true
			}
			seen[phi] = true
			return !slices.ContainsFunc(phi.Edges, func(e ssa.Value) bool { return !onlyStart(e) })
		}
		return engine.IsNilConst(err) || slices.Contains(s.errs, err)
	}
	waits := func(instr ssa.Instruction) bool {
		return slices.ContainsFunc(s.waits, func(w commandWait) bool { return w.instr == instr })
	}
	closed := func(from, to *ssa.BasicBlock) bool { return slices.Contains(s.failed, Edge{from, to}) }
	first := fn.Blocks[0].Instrs[0]
	return !slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover || onlyStart(engine.ReturnedValue(ret, results.Len()-1)) {
			return false
		}
		return ret == first || !waits(first) && engine.Reaches(first, ret, waits, closed)
	})
}

// InspectCommand adds to a, a call in fn that gives a reader, each call that closes the reader because it is the pipe of a command.
func (c *Checker) InspectCommand(fn *ssa.Function, a *Acquisition) {
	uses := c.Pass.ResultOf[CommandAnalyzer].(*commandUses)
	cmd, started := uses.pipeOf(&a.Call.Call)
	if cmd == nil {
		return
	}
	steps := uses.stepsOf(cmd, fn)
	a.Nothing = append(a.Nothing, steps.failed...)
	for _, wait := range steps.waits {
		// Wait of a command that did not start only gives an error, and does not close the pipe.
		if started || slices.Contains(steps.starts, wait.instr) || slices.ContainsFunc(steps.starts, func(start ssa.Instruction) bool {
			return engine.MayPrecede(start, wait.instr, a.Call)
		}) {
			a.AddRelease(wait.instr, nil)
			continue
		}
		for _, start := range steps.starts {
			if wait.later && engine.Dominates(wait.instr, start) {
				a.AddRelease(start, nil) // the failure of the start closes the pipe, and the wait closes it after a success
			}
		}
	}
}
