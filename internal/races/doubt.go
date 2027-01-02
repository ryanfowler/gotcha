package races

import (
	"cmp"
	"fmt"
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// doubt is a reason why possibly no run makes an access: the access needs the step open. See
// package outcome. If open is nil, a function of another package makes the access under a condition.
type doubt struct{ open *outcome.Open }

// accessStep is an instruction that makes an access or starts a goroutine, or a call that leads to it. Only the few accesses of a finding
// need a doubt, thus the search for races keeps the steps, and doubtOf examines them.
type accessStep struct {
	at    ssa.Instruction // nil for a function of another package that makes the access under a condition
	loc   engine.Location // the memory, as the function of at names it, or no location
	inner *accessStep     // the step in the called function, or nil
	// starts is true for the start of a goroutine. A wait before it has no effect on a race.
	starts bool
	// given is an argument of the call to that must not be nil, or nil. The function of another package then makes the access.
	given ssa.Value
	to    ssa.CallInstruction
}

// doubtOf returns the doubt that the steps of an access run, or nil. The innermost one counts, but dead code comes first. around has the steps
// that lead to step, from the outermost one.
func (c *checker) doubtOf(step *accessStep, around ...ssa.Instruction) *doubt {
	if step == nil {
		return nil
	}
	if c.neverGiven(step, around) {
		return neverRuns
	}
	inner := c.doubtOf(step.inner, append(slices.Clip(around), step.at)...)
	switch {
	case inner == neverRuns:
		return inner
	case step.given != nil && c.outcomes.CanBeNonNil(step.given, step.to):
		return inner
	case step.at == nil:
		return cmp.Or(inner, &doubt{})
	case step.at.Block() == nil:
		return inner
	case c.needsClose(step.at), c.needsSet(step.at), c.excludes(around, step.at):
		return neverRuns
	}
	var d *doubt
	var found bool
	if free := c.testsFirstUse(step.loc); step.starts {
		var open *outcome.Open
		if open, _, found = c.outcomes.WayInto(nil, step.at, nil, free); open != nil {
			d = &doubt{open}
		}
	} else {
		d, found = c.doubtOfWay(nil, step.at, free)
	}
	if !found {
		return neverRuns
	}
	if called := c.doubtOfCallback(step, around); called != nil {
		return called
	}
	return cmp.Or(inner, d)
}

// doubtOfCallback returns the doubt that the call of the step gets to its inner step, or nil, if a callback that the call gives decides this:
//
//	go run(func() bool { return false }, func() { n++ })
//
//	func run(check func() bool, fn func()) {
//		if check() {
//			go fn()
//		}
//	}
//
// A different call of run can have a callback that permits the start, so the conditions in run alone do not tell it. One of the steps around
// the call can give the callback.
func (c *checker) doubtOfCallback(step *accessStep, around []ssa.Instruction) *doubt {
	call, ok := step.at.(ssa.CallInstruction)
	if !ok || step.inner == nil || step.inner.at == nil {
		return nil
	}
	fn := step.inner.at.Parent()
	if !callsStatic(call, fn) {
		return nil
	}
	needs, _ := c.callbackNeeds(fn, func(ssa.Value) bool { return false }, step.inner.at)
	needs = slices.DeleteFunc(needs, func(need facts.RaceNeed) bool { return !need.Called })
	if i := slices.IndexFunc(around, func(at ssa.Instruction) bool { return at.Parent() == call.Parent() }); i >= 0 {
		around = around[:i] // the steps of an access can repeat those to the start of its goroutine
	}
	args, first := slices.Clone(call.Common().Args), len(around)
	for _, need := range needs {
		arg, from := argumentFrom(args[need.Param], around)
		args[need.Param], first = arg, min(first, from)
	}
	if asked, _ := c.asksFor(needs, args, call); asked == asksNot {
		return neverRuns
	}
	if step.inner.at.Block().Index != 0 {
		if _, possible := c.outcomes.WayThrough(append(slices.Clone(around), call, step.inner.at)...); !possible {
			return neverRuns
		}
	}
	needs = slices.DeleteFunc(needs, func(need facts.RaceNeed) bool { return isContext(args[need.Param].Type()) })
	if len(needs) == 0 {
		return nil
	}
	// The search takes it that a function that gives an error can succeed.
	if slices.ContainsFunc(needs, func(need facts.RaceNeed) bool { return engine.FuncValue(engine.Origin(args[need.Param])) == nil }) {
		return &doubt{}
	}
	switch open, possible := c.outcomes.WayThrough(append(slices.Clone(around[first:]), call, step.inner.at)...); {
	case !possible:
		return neverRuns
	case open != nil:
		return &doubt{open}
	}
	return nil
}

// neverGiven reports whether no call gives the function of step to the last instruction of around, which runs a parameter, and then also gets
// to this instruction:
//
//	run(nil, func() { n++ })
//
//	func run(list []int, fn func()) {
//		for range list {
//			go fn()
//		}
//	}
//
// A call with a different function can have a list with elements. Such a call does not count, but gotcha must know both functions. If it does
// not know which function a call gives, the call can give this one.
func (c *checker) neverGiven(step *accessStep, around []ssa.Instruction) bool {
	if step.at == nil || len(around) == 0 {
		return false
	}
	start, ok := around[len(around)-1].(ssa.CallInstruction)
	if !ok {
		return false
	}
	param, ok := engine.Origin(start.Common().Value).(*ssa.Parameter)
	if !ok || param.Parent() != start.Parent() || step.at.Parent() == start.Parent() {
		return false
	}
	calls, known := c.prog.CallsOf(param.Parent())
	if !known {
		return false
	}
	fn, isGiven := engine.DeclaredMethod(step.at.Parent()), false
	for _, call := range calls {
		if !callsStatic(call, param.Parent()) {
			return false
		}
		value := engine.FuncValue(engine.Origin(call.Common().Args[slices.Index(param.Parent().Params, param)]))
		if value == nil {
			return false
		}
		given := engine.DeclaredMethod(value)
		if given.Synthetic != "" {
			return false // such as the value of a method of an interface
		}
		if given != fn {
			continue
		}
		if _, possible := c.outcomes.WayThrough(call, start); possible {
			return false
		}
		isGiven = true
	}
	return isGiven // if not, a step between the start and this one is missing
}

// argumentFrom follows v, if it is a parameter, through the calls in around to the argument for it. first is the index of the call that gives
// this argument, or the length of around.
func argumentFrom(v ssa.Value, around []ssa.Instruction) (arg ssa.Value, first int) {
	first = len(around)
	for i := len(around) - 1; i >= 0; i-- {
		param, ok := engine.Origin(v).(*ssa.Parameter)
		if !ok {
			break
		}
		if call, isCall := around[i].(ssa.CallInstruction); isCall && callsStatic(call, param.Parent()) {
			v, first = call.Common().Args[slices.Index(param.Parent().Params, param)], i
		}
	}
	return v, first
}

// callsStatic reports whether call runs fn, or an instance of the generic function fn.
func callsStatic(call ssa.CallInstruction, fn *ssa.Function) bool {
	callee := call.Common().StaticCallee()
	return callee != nil && (callee == fn || callee.Origin() == fn)
}

// needsSet reports whether instr runs only after a receive from, or a send to, a channel that no code sets. This operation never ends:
//
//	type server struct{ stop chan struct{} } // no code makes the channel
//
//	<-s.stop
//	n++
func (c *checker) needsSet(instr ssa.Instruction) bool {
	return engine.AnyInstr(instr.Parent(), func(wait ssa.Instruction) bool {
		var channel ssa.Value
		switch x := wait.(type) {
		case *ssa.UnOp:
			if x.Op == token.ARROW {
				channel = x.X
			}
		case *ssa.Send:
			channel = x.Chan
		}
		return channel != nil && wait != instr && engine.Dominates(wait, instr) && c.outcomes.IsNeverSet(channel)
	})
}

// needsClose reports whether instr runs only after the close of a channel that no code closes:
//
//	for v := range ch {
//		use(v)
//	}
//	n++
func (c *checker) needsClose(instr ssa.Instruction) (never bool) {
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		ok, isExtract := branch.Cond.(*ssa.Extract)
		if !isExtract || holds || ok.Index != 1 {
			return
		}
		if receive, isReceive := ok.Tuple.(*ssa.UnOp); isReceive && receive.Op == token.ARROW {
			if made := channelObject(receive.X); made != nil {
				senders, known := c.senders(made)
				never = never || known && !slices.ContainsFunc(senders, isCloseCall)
			}
		}
	})
	return never
}

// steps returns the steps to the start of g, a goroutine that makes an access of the memory at loc. g can be nil.
func (g *spawn) steps(loc engine.Location) *accessStep {
	if g == nil {
		return nil
	}
	at := g.at
	if g.deferred != nil {
		at = g.deferred
	}
	return &accessStep{at: at, loc: loc, inner: g.inner, starts: true}
}

// doubtOfWay returns the doubt that a run gets from the instruction from, or from the start of the function, to the instruction
// to, and does not wait before that under a condition:
//
//	if several {
//		<-done
//	}
//	n++
//
// The search for races knows that a wait that always runs does not order the accesses. It finds a race if one path has no wait, but
// possibly no run takes this path. from can be nil. found is false if there is no way.
func (c *checker) doubtOfWay(from, to ssa.Instruction, free func(branch *ssa.If, holds bool) bool) (d *doubt, found bool) {
	open, _, found := c.outcomes.WayInto(from, to, nil, free)
	if open == nil && found && len(to.Parent().Blocks) > 1 {
		waits := func(instr ssa.Instruction) bool {
			return c.orders.of(instr).acquire != 0 && !alwaysBetween(from, instr, to)
		}
		if !engine.AnyInstr(to.Parent(), waits) {
			return nil, true
		}
		if open, _, found = c.outcomes.WayInto(from, to, waits, free); !found {
			return waitsFirst, true
		}
	}
	if open == nil {
		return nil, found
	}
	return &doubt{open}, true
}

// alwaysBetween reports whether each path from the instruction from, or from the start of the function, to the instruction to goes
// through instr.
func alwaysBetween(from, instr, to ssa.Instruction) bool {
	return engine.Dominates(instr, to) ||
		from != nil && !engine.Reaches(from, to, func(other ssa.Instruction) bool { return other == instr }, nil)
}

// noRun is the doubt about two steps that no run of the function does together. Two runs with the same object can do them.
var noRun = &doubt{}

// neverRuns is the doubt about dead code: the code of the package gives a condition around it always the other result.
var neverRuns = &doubt{}

// waitsFirst is the doubt about code in which each path has a wait, but not the same one.
var waitsFirst = &doubt{}

// otherState is the doubt about two accesses that need different values of one field, or a value that the code stores only later.
var otherState = &doubt{}

// doubtOfState returns otherState or nil for the steps of two accesses in a run of fn. The way to one of them can need a value that the
// program does not have at this time:
//
//	go func() {
//		s.count++
//		s.done.Store(true)
//	}()
//	if s.done.Load() { // the count is complete
//		print(s.count)
//	}
//
// repeats is true for the handlers of requests: an earlier request can store the value.
func (c *checker) doubtOfState(fn *ssa.Function, repeats bool, sides ...*accessStep) *doubt {
	var steps []*accessStep
	var known []engine.FieldTests
	// Two goroutines of a loop have different values for a variable of the iteration.
	again := len(sides) == 2 && sides[0] != nil && sides[1] != nil && sides[0].at == sides[1].at
	isChanging := func(v ssa.Value) bool {
		instr, ok := v.(ssa.Instruction)
		return ok && again && c.prog.InLoop(instr)
	}
	isShared := func(variable ssa.Value) bool {
		if of := variable.Parent(); of != nil && of != fn {
			return false // each call of a different function has its own variables
		}
		return !isChanging(variable)
	}
	for i, step := range sides {
		for _, other := range sides[:i] {
			if !repeats && c.outcomes.Exclude(wayOf(step), wayOf(other), isShared) {
				return otherState
			}
		}
		arguments := make(map[*ssa.Parameter]ssa.Value)
		for ; step != nil; step = step.inner {
			if step.at == nil || step.at.Block() == nil {
				continue
			}
			if call, ok := step.at.(ssa.CallInstruction); ok && step.inner != nil && step.inner.at != nil {
				if callee := call.Common().StaticCallee(); callee != nil && len(callee.Params) == len(call.Common().Args) {
					for i, param := range callee.Params {
						arguments[param] = call.Common().Args[i]
					}
				}
			}
			tests := c.prog.TestsBefore(step.at)
			if !repeats {
				tests = tests.With(engine.VariableTests(step.at, arguments, isChanging))
			}
			if slices.ContainsFunc(known, tests.Differ) {
				return otherState
			}
			steps, known = append(steps, step), append(known, tests)
		}
	}
	if repeats {
		return nil
	}
	calls, _ := c.prog.CallsOf(fn)
	for _, call := range calls {
		steps = append(steps, &accessStep{at: call, starts: true}) // the goroutines of fn run after its end
	}
	for _, step := range steps {
		for _, source := range c.outcomes.NeedsAt(step.at) {
			store, ok := source.At.(ssa.Instruction)
			if ok && source.IsStore && slices.ContainsFunc(steps, func(first *accessStep) bool { return c.runsAfter(store, first) }) {
				return otherState
			}
		}
	}
	return nil
}

// wayOf returns the instructions of the step and of its inner steps.
func wayOf(step *accessStep) (way []ssa.Instruction) {
	for ; step != nil; step = step.inner {
		if step.at != nil && step.at.Block() != nil {
			way = append(way, step.at)
		}
	}
	return way
}

// maxStoreCalls is the number of calls through which runsAfter looks for a store.
const maxStoreCalls = 3

// runsAfter reports whether the function of the step possibly runs store only after the step. The code after the start of a goroutine runs
// at the same time as the goroutine, if it does not wait.
func (c *checker) runsAfter(store ssa.Instruction, step *accessStep) bool {
	fn := step.at.Parent()
	start := []ssa.Instruction{step.at}
	if step.starts {
		start = nil
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if c.orders.of(instr).acquire != 0 && follows(step.at, instr) {
				start = append(start, instr)
			}
			return false
		})
	}
	return slices.ContainsFunc(start, func(first ssa.Instruction) bool {
		return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			return (instr == store || runs(instr, store, maxStoreCalls)) && follows(first, instr)
		})
	})
}

func follows(first, then ssa.Instruction) bool {
	return engine.Reaches(first, then, func(ssa.Instruction) bool { return false }, nil)
}

// runs reports whether the call instr possibly runs the instruction store of the package.
func runs(instr, store ssa.Instruction, depth int) bool {
	call, ok := instr.(*ssa.Call)
	if !ok || depth == 0 {
		return false
	}
	callee := call.Call.StaticCallee()
	return callee != nil && callee.Package() == store.Parent().Package() &&
		(callee == store.Parent() || engine.AnyInstr(callee, func(instr ssa.Instruction) bool { return runs(instr, store, depth-1) }))
}

// doubtOfSteps returns the doubt that a run of the function does start and then other, or nil. If anyOrder is true, or if
// other is a defer statement, other can also be the first step. other leads to an access of the memory at loc.
func (c *checker) doubtOfSteps(start, other ssa.Instruction, anyOrder bool, loc engine.Location) *doubt {
	if c.needsSet(other) || c.excludes(nil, other) {
		return neverRuns
	}
	free := c.testsFirstUse(loc)
	if start == other {
		if c.prog.AtMostOnce(start) {
			return noRun
		}
		// The number of iterations of for range n is not a doubt, as for i := 0; i < n; i++.
		free = func(branch *ssa.If, holds bool) bool {
			return holds && branch.Block().Succs[0].Comment == "rangeint.body"
		}
	}
	d, found := c.doubtOfWay(start, other, free)
	if _, isDefer := other.(*ssa.Defer); !found && (anyOrder || isDefer) {
		d, found = c.doubtOfWay(other, start, free)
	}
	if !found {
		return noRun
	}
	if d == nil && start == other {
		return doubtOfRepeat(start)
	}
	return d
}

// doubtOfRepeat returns the doubt that the statement start runs again in a later iteration, or nil. The iteration that runs it can change
// the condition around it:
//
//	for _, item := range items {
//		if !s.started {
//			s.started = true
//			go s.run()
//		}
//	}
func doubtOfRepeat(start ssa.Instruction) (d *doubt) {
	reads := func(v, variable ssa.Value) bool {
		return engine.AnyInstr(start.Parent(), func(instr ssa.Instruction) bool {
			load, ok := instr.(*ssa.UnOp)
			return ok && isLoad(load) && sameCell(load.X, variable) && dependsOn(v, load)
		})
	}
	engine.Conditions(start, func(branch *ssa.If, holds bool) {
		if d == nil && engine.AnyInstr(start.Parent(), func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			return ok && (engine.Dominates(start, store) || engine.Dominates(branch, store) && engine.Dominates(store, start)) &&
				reads(branch.Cond, store.Addr) && !reads(store.Val, store.Addr) // a counter gives the condition different values
		}) {
			d = &doubt{&outcome.Open{Branch: branch, Holds: holds}}
		}
	})
	return d
}

// doubtOfClaim returns the assumption with which a run makes the access instr of a claim, or "".
func (c *checker) doubtOfClaim(instr ssa.Instruction) string {
	text, _ := c.outcomes.DoubtAt(instr)
	return text
}

// isDead reports whether no run makes the access instr.
func (c *checker) isDead(instr ssa.Instruction) bool {
	_, found := c.outcomes.DoubtAt(instr)
	return !found
}

// inVariable reports whether the memory at loc is a part of a variable of fn, or a channel that fn makes. Memory behind a pointer or in a
// slice is not: it can be from outside.
func inVariable(loc engine.Location, fn *ssa.Function) bool {
	switch loc.Root.(type) {
	case *ssa.Alloc, *ssa.MakeChan:
		return loc.Root.Parent() == fn && !strings.ContainsAny(loc.Path, "*[")
	}
	return false
}

// step returns the instruction of the function that decides if the access runs: a defer statement for an access at the end
// of the function.
func (a *access) step() ssa.Instruction {
	if _, atEnd := a.at.(*ssa.RunDefers); atEnd && a.deferred != nil {
		return a.deferred
	}
	return a.at
}

// testsFirstUse returns a function that reports whether a condition asks if the memory at loc is still nil, as in the first
// use of a value. The memory has this value at first, if no other code of the package gives the field a value:
//
//	srv := &server{token: newToken()}
//	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
//		if srv.token == nil { // possibly never true
//			srv.token = newToken()
//		}
//	})
func (c *checker) testsFirstUse(loc engine.Location) func(branch *ssa.If, holds bool) bool {
	return func(branch *ssa.If, holds bool) bool {
		field, ok := engine.NilField(branch.Cond, holds)
		if !ok || c.setElsewhere(field) {
			return false
		}
		// The caller can know a longer path to the same memory.
		tested, ok := c.locator().Locate(field)
		return ok && strings.HasSuffix(loc.Path, tested.Path)
	}
}

// setElsewhere reports whether a function of the package possibly gives a field a value. The function of the address field does
// not count.
func (c *checker) setElsewhere(field *ssa.FieldAddr) bool {
	key, ok := engine.ResolveFieldKey(field)
	if !ok {
		return true // possibly
	}
	if c.setters == nil {
		c.setters = make(map[engine.FieldKey][]*ssa.Function)
		for _, fn := range collectAllPkgFuncs(c.prog) {
			set := func(addr ssa.Value) {
				if field, ok := addr.(*ssa.FieldAddr); ok {
					if key, ok := engine.ResolveFieldKey(field); ok {
						c.setters[key] = append(c.setters[key], fn)
					}
				}
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if store, ok := instr.(*ssa.Store); ok && !engine.IsNilConst(store.Val) {
						set(store.Addr)
					}
					engine.TakenAddresses(instr, set)
				}
			}
		}
	}
	return slices.ContainsFunc(c.setters[key], func(fn *ssa.Function) bool { return fn != field.Parent() })
}

// text returns the assumption of a finding that needs the access.
func (d *doubt) text(c *checker) string {
	switch d {
	case noRun:
		return "Two calls of the function work with the same object at the same time."
	case otherState:
		return "The fields that the conditions examine have the necessary values at the same time."
	case samePointer:
		return "The field that leads to the memory has the same pointer at both accesses."
	case waitsFirst:
		return "The code does not wait for the other access before this one."
	}
	if d.open == nil {
		return "The called function makes the access, which has a condition."
	}
	if d.open.Call != nil {
		return outcome.Doubt(c.pass.Fset, d.open)
	}
	if field, ok := engine.NilField(d.open.Branch.Cond, d.open.Holds); ok {
		if key, ok := engine.ResolveFieldKey(field); ok {
			return fmt.Sprintf("The field %s can be nil when the goroutine runs.", key)
		}
	}
	return outcome.Doubt(c.pass.Fset, d.open)
}
