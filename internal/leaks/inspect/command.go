package inspect

import (
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/outcome"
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
// The sequence is important: Wait of a command that did not start gives only an error, and the pipe stays open. Thus each search follows the
// paths with a commandState. A wait counts only after code that surely starts the command. Code that possibly starts it is also important:
// the failure of a later start then does not show that the pipe is closed.

// CommandAnalyzer finds what the functions do with the commands that they get, and exports the fact facts.CommandUse for them.
var CommandAnalyzer = &analysis.Analyzer{
	Name:       "gotchacommands",
	Doc:        "finds the functions that start a command of their caller, wait for it, or give its pipe",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.CommandUse)},
	ResultType: reflect.TypeFor[*commandUses](),
	Run: func(pass *analysis.Pass) (any, error) {
		u := &commandUses{pass: pass, effects: make(map[commandHolder]commandEffect)}
		funcs := pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs
		for _, fn := range funcs {
			for _, param := range fn.Params {
				if isCommand(param) {
					u.effectOf(commandHolder{fn, param})
				}
			}
		}
		u.settle()
		for _, fn := range funcs {
			if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj {
				if use := u.factOf(fn); use != nil {
					pass.ExportObjectFact(obj, use)
				}
			}
		}
		return u, nil
	},
}

// commandUses tells what functions do with the commands that they have.
type commandUses struct {
	pass *analysis.Pass
	// effects has the functions of this package. open has the keys whose effect is not final; see settle.
	effects map[commandHolder]commandEffect
	open    []commandHolder
}

// commandHolder is a function with a command: cmd is its parameter, or a value of a function around it that it captures.
type commandHolder struct {
	fn  *ssa.Function
	cmd ssa.Value
}

// commandEffect is what a call does with one command. See facts.CommandUse.
type commandEffect struct {
	pipe, starts, startsIfNil, mayStart, waits, runs, failsClosed bool
}

func isCommand(v ssa.Value) bool { return engine.PointsTo(v.Type(), "os/exec.Cmd") }

// effectOf returns the effect of a function whose code is known. For a new one, it is empty until the next call of settle.
func (u *commandUses) effectOf(h commandHolder) commandEffect {
	effect, ok := u.effects[h]
	if !ok {
		u.effects[h] = effect
		u.open = append(u.open, h)
	}
	return effect
}

// settle finds the effects of the open functions. Functions can call each other, thus each round uses only the results of the round
// before, until nothing changes. The result then does not depend on the order of the functions.
func (u *commandUses) settle() {
	for round := 0; len(u.open) > 0; round++ {
		open := u.open
		found := make([]commandEffect, len(open))
		for i, h := range open {
			engine.Work(h.fn, 1+len(h.fn.Blocks))
			found[i] = u.examine(h)
		}
		var changed []commandHolder
		for i, h := range open {
			if found[i] != u.effects[h] {
				u.effects[h] = found[i]
				changed = append(changed, h)
			}
		}
		switch {
		case len(u.open) > len(open):
			round = 0 // the round found new functions
		case len(changed) == 0:
			u.open = nil
		case round > 2*len(open):
			// A result that does not become stable proves only that the function possibly starts the command.
			for _, h := range changed {
				u.effects[h] = commandEffect{mayStart: true}
			}
			u.open = slices.DeleteFunc(u.open, func(h commandHolder) bool { return slices.Contains(changed, h) })
			round = 0
		}
	}
}

// examine finds the effect of h with the known effects of the functions that it calls.
func (u *commandUses) examine(h commandHolder) commandEffect {
	effect := u.stepsOf(h.cmd, h.fn).effectOf(h.fn)
	effect.pipe = u.givesPipe(h)
	return effect
}

// factOf returns the fact about the commands that fn gets, or nil if there is nothing to tell.
func (u *commandUses) factOf(fn *ssa.Function) *facts.CommandUse {
	use, found := new(facts.CommandUse), false
	for i, param := range fn.Params {
		if !isCommand(param) {
			continue
		}
		add := func(list *[]int, holds bool) {
			if holds {
				*list, found = append(*list, i), true
			}
		}
		effect := u.effects[commandHolder{fn, param}]
		add(&use.Pipes, effect.pipe)
		add(&use.Starts, effect.starts)
		add(&use.StartsIfNil, effect.startsIfNil)
		add(&use.MayStart, effect.mayStart)
		add(&use.Waits, effect.waits)
		add(&use.Runs, effect.runs)
		add(&use.FailsClosed, effect.failsClosed)
	}
	if !found {
		return nil
	}
	return use
}

// effectOfArgument returns what fn does with the command in its parameter i. It is empty if the code is not known.
func (u *commandUses) effectOfArgument(fn *ssa.Function, i int) commandEffect {
	obj, _ := fn.Object().(*types.Func)
	if obj != nil && obj.Pkg() != nil && obj.Pkg() != u.pass.Pkg {
		use := new(facts.CommandUse)
		if !u.pass.ImportObjectFact(obj.Origin(), use) {
			return commandEffect{}
		}
		return commandEffect{
			pipe:        slices.Contains(use.Pipes, i),
			starts:      slices.Contains(use.Starts, i),
			startsIfNil: slices.Contains(use.StartsIfNil, i),
			mayStart:    slices.Contains(use.MayStart, i),
			waits:       slices.Contains(use.Waits, i),
			runs:        slices.Contains(use.Runs, i),
			failsClosed: slices.Contains(use.FailsClosed, i),
		}
	}
	if generic := fn.Origin(); generic != nil && len(fn.Blocks) == 0 {
		fn = generic
	}
	if len(fn.Blocks) == 0 || i >= len(fn.Params) {
		return commandEffect{}
	}
	return u.effectOf(commandHolder{fn, fn.Params[i]})
}

// pipeOf returns the command whose output pipe is the first result of call, or nil. start tells if the called function also
// starts the command when it gives the pipe.
func (u *commandUses) pipeOf(call *ssa.CallCommon) (cmd ssa.Value, start startState) {
	if IsCmdMethod(call, "StdoutPipe", "StderrPipe") {
		return engine.Origin(call.Args[0]), notStarted
	}
	callee := call.StaticCallee()
	if callee == nil {
		return nil, notStarted
	}
	for i, arg := range call.Args {
		if !isCommand(arg) || !u.effectOfArgument(callee, i).pipe {
			continue
		}
		cmd = engine.Origin(arg)
		switch effect := u.effectOfCall(call, cmd); {
		case effect.startsIfNil:
			return cmd, surelyStarted
		case effect.mayStart:
			return cmd, possiblyStarted
		}
		return cmd, notStarted
	}
	return nil, notStarted
}

// givesPipe reports whether the first result of the function is an output pipe of its command. The result can also be nil at some returns.
func (u *commandUses) givesPipe(h commandHolder) bool {
	if h.fn.Signature.Results().Len() < 2 {
		return false
	}
	calls, ok := returnedCalls(h.fn)
	return ok && len(calls) > 0 && !slices.ContainsFunc(calls, func(call *ssa.Call) bool {
		cmd, _ := u.pipeOf(&call.Call)
		return cmd != h.cmd
	}) && !slices.ContainsFunc(h.fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && b != h.fn.Recover && engine.ChangesAfterReturn(ret, 0)
	})
}

// startState tells if a path started a command. Code that is not known starts nothing.
type startState int

const (
	notStarted startState = iota
	possiblyStarted
	surelyStarted
)

// commandState is what a path did with a command whose pipe is open.
type commandState struct {
	start   startState
	pending bool // a deferred call waits for the command at the end of the function
	// starter is the last call that surely got the command before it started, and that closes the pipes if it fails. The failure of
	// a later call, such as a second Start, possibly leaves the pipes open.
	starter ssa.Instruction
	// lost is true if the code made a new command, as in the next iteration of a loop. No later step is about the old one.
	lost bool
}

// commandSteps has the steps of a function that change the state of one command.
type commandSteps struct {
	cmd     ssa.Value
	effects map[ssa.Instruction]commandEffect
	// failed has the edges after which a call failed that then closes the pipes, and errs has the errors of these calls. See
	// commandState.starter.
	failed map[Edge]ssa.Instruction
	errs   map[ssa.Value]ssa.Instruction
	// started and unstarted have the edges that only a command that started, or that did not start, takes.
	started, unstarted []Edge
}

// stepsOf returns the steps of fn for the command cmd. fn is the function of cmd, or a function literal in it.
func (u *commandUses) stepsOf(cmd ssa.Value, fn *ssa.Function) *commandSteps {
	s := &commandSteps{
		cmd:     cmd,
		effects: make(map[ssa.Instruction]commandEffect),
		failed:  make(map[Edge]ssa.Instruction),
		errs:    make(map[ssa.Value]ssa.Instruction),
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case ssa.CallInstruction:
				if effect := u.effectOfCall(x.Common(), cmd); effect != (commandEffect{}) {
					s.addCall(x, effect)
				}
			case *ssa.FieldAddr:
				if field, ok := engine.FieldVar(x); ok && field.Name() == "Process" && isCommand(x.X) && engine.Origin(x.X) == cmd {
					for _, ref := range *x.Referrers() {
						if load, ok := ref.(*ssa.UnOp); ok {
							s.started = append(s.started, NilCheckEdges(load, false)...)
							s.unstarted = append(s.unstarted, NilCheckEdges(load, true)...)
						}
					}
				}
			}
		}
	}
	return s
}

func (s *commandSteps) addCall(call ssa.CallInstruction, effect commandEffect) {
	s.effects[call] = effect
	value, ok := call.(*ssa.Call)
	if !ok {
		return
	}
	err := lastError(value)
	if err == nil {
		return
	}
	if effect.failsClosed {
		s.errs[err] = value
		for _, edge := range FailedEdges(err) {
			s.failed[edge] = value
		}
	}
	if effect.startsIfNil {
		s.started = append(s.started, NilCheckEdges(err, true)...)
	}
}

// lastError returns the last result of call if it is an error that the code uses, or nil. A function can give more than one error, and
// facts.CommandUse is about the last one.
func lastError(call *ssa.Call) ssa.Value {
	results, several := call.Type().(*types.Tuple)
	if !several {
		if IsError(call.Type()) {
			return call
		}
		return nil
	}
	for _, ref := range *call.Referrers() {
		if result, ok := ref.(*ssa.Extract); ok && result.Index == results.Len()-1 && IsError(result.Type()) {
			return result
		}
	}
	return nil
}

// effectOfCall returns what call does with cmd: it calls a method of cmd, gets cmd as an argument, or calls a function literal or a method
// value that has cmd. Code that only stores, prints, or compares one of these does nothing.
func (u *commandUses) effectOfCall(call *ssa.CallCommon, cmd ssa.Value) commandEffect {
	if call.IsInvoke() && !runsArgument(call) {
		return commandEffect{}
	}
	callee := call.StaticCallee()
	if callee != nil && len(call.Args) > 0 && engine.Origin(call.Args[0]) == cmd {
		if method, ok := callee.Object().(*types.Func); ok && IsCmdMethod(call, method.Name()) {
			return effectOfMethod(method.Name())
		}
	}
	var effects []commandEffect
	for i, arg := range call.Args {
		if callee != nil && isCommand(arg) && engine.Origin(arg) == cmd {
			effects = append(effects, u.effectOfArgument(callee, i))
		}
	}
	if len(effects) > 0 {
		if captured := u.effectOfFunc(call.Value, cmd); captured != (commandEffect{}) {
			effects = append(effects, captured)
		}
	}
	switch len(effects) {
	case 0:
	case 1:
		return effects[0]
	default:
		// Each effect is only correct if the function has no other name for the command. But a start through one name stays possible.
		return commandEffect{mayStart: slices.ContainsFunc(effects, func(e commandEffect) bool { return e.mayStart || e.runs })}
	}
	fn := call.Value
	if runsArgument(call) {
		fn = call.Args[len(call.Args)-1]
	}
	return u.effectOfFunc(fn, cmd)
}

// runsArgument reports whether call surely calls its last argument later, in a different goroutine or at the end of a test.
func runsArgument(call *ssa.CallCommon) bool {
	return len(call.Args) > 0 && engine.FuncIs(engine.CalleeOf(call), "(*sync.WaitGroup).Go", "(*golang.org/x/sync/errgroup.Group).Go",
		"(*testing.common).Cleanup", "(testing.TB).Cleanup")
}

func effectOfMethod(name string) commandEffect {
	switch name {
	case "Start":
		return commandEffect{starts: true, startsIfNil: true, mayStart: true, failsClosed: true}
	case "Wait":
		return commandEffect{waits: true}
	case "Run":
		return commandEffect{runs: true, failsClosed: true}
	}
	return commandEffect{}
}

// effectOfFunc returns what a call of fn does with cmd, if fn is surely one function literal or method value that has cmd.
func (u *commandUses) effectOfFunc(fn, cmd ssa.Value) commandEffect {
	closure, ok := engine.Origin(fn).(*ssa.MakeClosure)
	if !ok {
		return commandEffect{}
	}
	lit := closure.Fn.(*ssa.Function)
	if method, ok := lit.Object().(*types.Func); ok {
		if len(closure.Bindings) == 1 && isCommand(closure.Bindings[0]) && engine.Origin(closure.Bindings[0]) == cmd {
			return effectOfMethod(method.Name())
		}
		return commandEffect{}
	}
	return u.effectOf(commandHolder{lit, cmd})
}

// after returns the state after instr. closed is true if the pipes are then closed, or surely get closed later.
func (s *commandSteps) after(instr ssa.Instruction, state commandState) (next commandState, closed bool) {
	if value, ok := instr.(ssa.Value); ok && value == s.cmd {
		return commandState{lost: true}, false
	}
	effect, ok := s.effects[instr]
	if !ok || state.lost {
		return state, false
	}
	switch timeOf(instr) {
	case atEnd:
		// The function can start the command before the call.
		state.pending = state.pending || effect.waits
		return state, state.start == surelyStarted && state.pending
	case concurrent:
		// The function can continue before the other goroutine starts the command.
		effect.starts, effect.failsClosed = false, false
	}
	if state.start == surelyStarted && effect.waits || state.start == notStarted && effect.runs {
		return state, true
	}
	if state.start == notStarted && effect.failsClosed {
		state.starter = instr
	} else if state.starter == instr {
		state.starter = nil // a loop makes the same call again
	}
	switch {
	case effect.starts:
		state.start = surelyStarted
	case effect.mayStart:
		state.start = max(state.start, possiblyStarted)
	}
	return state, state.start == surelyStarted && state.pending
}

// callTime tells when the function that an instruction calls runs.
type callTime int

const (
	now callTime = iota
	concurrent
	atEnd
)

func timeOf(instr ssa.Instruction) callTime {
	switch x := instr.(type) {
	case *ssa.Defer:
		return atEnd
	case *ssa.Go:
		return concurrent
	case *ssa.Call:
		switch {
		case !runsArgument(&x.Call):
		case engine.CalleeOf(&x.Call).Name() == "Cleanup":
			return atEnd
		default:
			return concurrent
		}
	}
	return now
}

// step returns the state after a step from one block to the next. open is false if the pipes are closed after the step, or if no run
// takes it.
func (s *commandSteps) step(from, to *ssa.BasicBlock, state commandState) (next commandState, open bool) {
	if state.lost {
		return state, true
	}
	edge := Edge{from, to}
	if call, ok := s.failed[edge]; ok && call == state.starter || state.start == surelyStarted && slices.Contains(s.unstarted, edge) {
		return state, false
	}
	if slices.Contains(s.started, edge) {
		state.start = surelyStarted
	} else if slices.Contains(s.unstarted, edge) {
		state.start = notStarted
	}
	return state, state.start != surelyStarted || !state.pending
}

// openReturn is a return that fn reaches with an open pipe.
type openReturn struct {
	ret   *ssa.Return
	state commandState
}

// openReturns returns the returns of fn that a path reaches with an open pipe. start tells if the command started before the call of fn.
func (s *commandSteps) openReturns(fn *ssa.Function, start startState) (returns []openReturn) {
	type place struct {
		block *ssa.BasicBlock
		state commandState
	}
	work := []place{{fn.Blocks[0], commandState{start: start}}}
	seen := map[place]bool{work[0]: true}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		state, closed := at.state, false
		for _, instr := range at.block.Instrs {
			if state, closed = s.after(instr, state); closed {
				break
			}
			if ret, ok := instr.(*ssa.Return); ok {
				returns = append(returns, openReturn{ret, state})
			}
		}
		if closed {
			continue
		}
		for _, to := range at.block.Succs {
			if next, open := s.step(at.block, to, state); open && !seen[place{to, next}] {
				seen[place{to, next}] = true
				work = append(work, place{to, next})
			}
		}
	}
	return returns
}

// effectOf returns what a call of fn does with the command. A function that recovers from a panic can return from any place, so the code
// only tells that it possibly starts the command.
func (s *commandSteps) effectOf(fn *ssa.Function) commandEffect {
	if len(fn.Blocks) == 0 || len(s.effects) == 0 {
		return commandEffect{}
	}
	if outcome.Recovers(fn) {
		for _, effect := range s.effects {
			if effect.mayStart || effect.runs {
				return commandEffect{mayStart: true}
			}
		}
		return commandEffect{}
	}
	last := fn.Signature.Results().Len() - 1
	givesError := last >= 0 && IsError(fn.Signature.Results().At(last).Type())
	open := s.openReturns(fn, notStarted)
	effect := commandEffect{waits: len(s.openReturns(fn, surelyStarted)) == 0, runs: len(open) == 0, starts: true, startsIfNil: true, failsClosed: givesError}
	for _, at := range open {
		// A deferred function can remove the error, or make a new one.
		known := givesError && !engine.ChangesAfterReturn(at.ret, last)
		effect.mayStart = effect.mayStart || at.state.start != notStarted
		if at.state.start != surelyStarted {
			effect.starts = false
			effect.startsIfNil = effect.startsIfNil && known && surelyFails(engine.ReturnedValue(at.ret, last), at.ret)
		}
		effect.failsClosed = effect.failsClosed && known && s.onlyFailedStart(engine.ReturnedValue(at.ret, last), at.state.starter, make(map[ssa.Value]bool))
	}
	return effect
}

// surelyFails reports whether err is not nil at ret, because the code makes it or compared it with nil.
func surelyFails(err ssa.Value, ret *ssa.Return) bool {
	return engine.NeverNil(err, ret) || slices.ContainsFunc(NilCheckEdges(err, false), func(e Edge) bool {
		return len(e[1].Preds) == 1 && e[1].Dominates(ret.Block())
	})
}

// onlyFailedStart reports whether err is nil, or is the error of starter.
func (s *commandSteps) onlyFailedStart(err ssa.Value, starter ssa.Instruction, seen map[ssa.Value]bool) bool {
	err = engine.Origin(err)
	if phi, ok := err.(*ssa.Phi); ok && !seen[phi] {
		seen[phi] = true
		return !slices.ContainsFunc(phi.Edges, func(e ssa.Value) bool { return !s.onlyFailedStart(e, starter, seen) })
	}
	call, ok := s.errs[err]
	return seen[err] || engine.IsNilConst(err) || ok && call == starter
}

// InspectCommand adds to a, a call in fn that gives a reader, the steps that close the reader because it is the pipe of a command.
func (c *Checker) InspectCommand(fn *ssa.Function, a *Acquisition) {
	uses := c.Pass.ResultOf[CommandAnalyzer].(*commandUses)
	cmd, _ := uses.pipeOf(&a.Call.Call)
	if cmd == nil {
		return
	}
	uses.callerSteps(cmd, fn) // finds the function literals that have the command
	uses.settle()
	_, start := uses.pipeOf(&a.Call.Call)
	a.command, a.commandAtCall = uses.callerSteps(cmd, fn), commandState{start: start}
	for instr, effect := range a.command.effects {
		if timeOf(instr) == atEnd && effect.waits && engine.Dominates(instr, a.Call) {
			a.commandAtCall.pending = true
		}
	}
}

// callerSteps is stepsOf for the function that gets the pipe. A return that gives a function that waits is then also a wait: the caller must
// call this function, as it must close a file that it gets.
func (u *commandUses) callerSteps(cmd ssa.Value, fn *ssa.Function) *commandSteps {
	steps := u.stepsOf(cmd, fn)
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			for _, result := range ret.Results {
				if u.effectOfFunc(result, cmd).waits {
					steps.effects[ret] = commandEffect{waits: true}
				}
			}
		}
	}
	return steps
}
