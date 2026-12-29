package reach

import (
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/callbacks"
	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// This file records the runs of the functions that the package gives to other code. Package callbacks tells how this code runs
// them.

// callback is a function value: a declared function, the method of an object, or a function literal.
type callback struct {
	fn *ssa.Function // the literal or the declared function
	id string
	// same is true if the literal belongs to the function that uses the value. It then has the frame of this function.
	same bool
	// args holds the values that give the frame of another function: the object of the method, or the arguments of the
	// call that makes the literal.
	args []ssa.Value
}

// callbackOf returns the function that v names.
func (s *summarizer) callbackOf(v ssa.Value) (callback, bool) {
	switch v = engine.Origin(v); x := v.(type) {
	case *ssa.Function:
		return callback{fn: x, id: claim.FuncID(x), same: x.Parent() != nil}, !isWrapper(x)
	case *ssa.MakeClosure:
		fn := x.Fn.(*ssa.Function)
		if !isWrapper(fn) {
			return callback{fn: fn, id: claim.FuncID(fn), same: true}, true
		}
		if method, ok := fn.Object().(*types.Func); ok && len(x.Bindings) == 1 && !types.IsInterface(method.Signature().Recv().Type()) {
			return callback{fn: fn, id: s.methodID(method), args: x.Bindings}, true
		}
	case *ssa.Call:
		maker := x.Call.StaticCallee()
		if lit := returnedLiteral(maker); lit != nil && maker.Parent() == nil {
			return callback{fn: lit, id: claim.FuncID(lit), args: x.Call.Args}, true
		}
	}
	return callback{}, false
}

// returnedLiteral returns the function literal that is the only result of fn, as in
//
//	func (s *server) handler() dns.HandlerFunc { return func(w dns.ResponseWriter, m *dns.Msg) { ... } }
//
// It returns nil if fn has other results.
func returnedLiteral(fn *ssa.Function) *ssa.Function {
	if fn == nil || fn.Signature.Results().Len() != 1 {
		return nil
	}
	var lit *ssa.Function
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		next := engine.FunctionOf(engine.Origin(ret.Results[0]))
		if next == nil || next.Parent() != fn || lit != nil && lit != next {
			return nil
		}
		lit = next
	}
	return lit
}

// frame returns the objects of a run that starts because of the instruction at.
func (c callback) frame(n names, at ssa.Instruction) []root {
	starter := at.Parent()
	if c.same {
		return n.frame(starter, c.fn, nil, at)
	}
	return n.roots(starter, c.args, at)
}

// arguments records the runs of the functions that the call at from passes. site has the properties of the call.
func (s *summarizer) arguments(site call, fi *lockset.FuncInfo, from *lockset.CallSite, called map[*ssa.Function]bool) {
	at := from.Instr
	for _, arg := range at.Common().Args {
		target, ok := s.callbackOf(arg)
		if !ok {
			continue
		}
		run := s.runs.Use(arg, at)
		if !run.Has(facts.RunKnown) {
			continue
		}
		if target.same {
			called[target.fn] = true
		}
		c := site
		if run.Has(facts.RunInGoroutine) {
			c = call{Caller: site.Caller, Sides: site.Sides, Locked: site.Locked, Tests: site.Tests, Joined: engine.Joins(at), After: s.startsAfter(fi.Fn, from), Single: s.firsts.flags.single(fi, at, target.fn)}
		}
		if once := s.firsts.once(at); once != nil {
			c.First = once
		}
		c.Often = s.prog.InLoop(at) || !engine.StartsOnce(at)
		s.launch(c, target, run, at, []int{s.note(at)})
	}
}

// launches reports whether the summary has all the runs of the function v because of its use in the instruction at. The uses of a
// closure follow the instruction that makes it.
func (s *summarizer) launches(at ssa.Instruction, v ssa.Value) bool {
	switch x := at.(type) {
	case *ssa.MakeClosure:
		return x.Fn == v && !isWrapper(x.Fn.(*ssa.Function))
	case ssa.CallInstruction:
		_, ok := s.callbackOf(v)
		return ok && s.runs.Use(v, x).Has(facts.RunKnown)
	}
	return false
}

// stored records the runs of the function v that the instruction at puts into a slot of a library; see package callbacks.
func (s *summarizer) stored(in string, v ssa.Value, at ssa.Instruction) {
	if _, isCall := at.(ssa.CallInstruction); isCall {
		return // see arguments
	}
	run := s.runs.Use(v, at)
	if !run.Has(facts.RunInGoroutine) {
		return
	}
	if target, ok := s.callbackOf(v); ok && !isRequest(target.fn.Signature) {
		s.launch(call{Caller: in, Sides: s.sidesOf(at), Tests: s.prog.TestsBefore(at), Often: true}, target, run, at, s.noteGift(v, at))
	}
}

// boxed records the runs of the methods of a value that the package converts to an interface of a library. The program knows
// the calls through its own interfaces.
func (s *summarizer) boxed(in string, box *ssa.MakeInterface) {
	iface, ok := box.Type().Underlying().(*types.Interface)
	if !ok {
		return
	}
	for method := range iface.Methods() {
		run := s.runs.Method(method)
		if !run.Has(facts.RunInGoroutine) || isRequest(method.Signature()) || callbacks.InRepository(callbacks.SlotOfMethod(method), s.Package) {
			continue
		}
		sel := s.pkg.Prog.MethodSets.MethodSet(box.X.Type()).Lookup(method.Pkg(), method.Name())
		if sel == nil || len(sel.Index()) != 1 {
			continue
		}
		target := callback{id: s.methodID(sel.Obj().(*types.Func)), args: []ssa.Value{box.X}}
		s.launch(call{Caller: in, Sides: s.sidesOf(box), Tests: s.prog.TestsBefore(box), Often: true}, target, run, box, s.noteGift(box.X, box))
	}
}

// launch records that code runs target because of the instruction at. places has the numbers of the instructions that give target to the
// code; see noteGift. c has the properties of the call.
func (s *summarizer) launch(c call, target callback, run facts.CallbackRun, at ssa.Instruction, places []int) {
	ofLoop := run.Has(facts.RunInGoroutine) && !run.Has(facts.RunForEvents)
	locked := run.Has(facts.RunLocked) || run.Has(facts.RunInTurn) && !ofLoop
	if run.Has(facts.RunForEvents) {
		s.enter(entry{Func: target.id, Frame: target.frame(s.names, at), In: c.Caller, Sides: c.Sides, Tests: c.Tests, Event: true, Locked: locked, at: places})
		return
	}
	c.Callee, c.Same = target.id, target.same
	if locked {
		c.Locked, c.Holds = true, ""
	}
	c.Args = make([]*claim.Object, len(target.args))
	for i, value := range target.args {
		if object, ok := claim.ObjectOf(value, at.Parent()); ok && claim.Refers(value.Type()) {
			c.Args[i] = &object
		}
	}
	if run.Has(facts.RunInGoroutine) {
		c.Async, c.Frame = true, target.frame(s.names, at)
		c.Kept = run.Has(facts.RunLocked) // the goroutine of the library takes the lock
		if run.Has(facts.RunInTurn) {
			c.After = max(c.After, engine.MayWait)
		}
	}
	for _, c.at = range places {
		s.Calls = append(s.Calls, c)
	}
	if run.Has(facts.RunInGoroutine | facts.RunAgain) {
		s.enter(entry{Func: target.id, Frame: c.Frame, In: c.Caller, Sides: c.Sides, Tests: c.Tests, Loop: true, Again: true, InTurn: run.Has(facts.RunInTurn), Locked: locked, at: places})
	}
}
