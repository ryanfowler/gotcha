package outcome

import (
	"go/constant"
	"go/token"
	"iter"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file compares the conditions on a way with those around the calls of its function. If other code cannot call the function, one of
// the known calls must permit the way:
//
//	func Run(c *config) {
//		if c.enabled {
//			open(c)
//		}
//	}
//
//	func open(c *config) {
//		f, err := os.Open(c.name)
//		...
//		if !c.enabled {
//			return // no run gets here
//		}

// callFact is what a run knows at a call: the result of a condition, or the value that the caller stores in a field of an argument.
type callFact struct {
	value   ssa.Value // that the tests are about, or nil if the search does not know what the condition tells
	tests   []test
	origins []any
}

// given is the origin of a value that a caller examines and then gives to the function that it calls. The value itself can have no place: it
// is a pointer, or the result of a call.
type given struct{ v ssa.Value }

// chain has the calls that lead to a function, the last one first, and what a run then knows.
type chain struct {
	calls []ssa.CallInstruction
	in    []*ssa.Function // that each of the calls runs
	facts []callFact
}

const (
	maxChains    = 64   // that the search examines first for one function
	maxAllChains = 1024 // that it examines if none of the first ones permits the way
	maxChain     = 6    // calls
)

// chainsOf is a question for the chains of calls to fn. The answer has not more than limit chains.
type chainsOf struct {
	fn    *ssa.Function
	limit int
}

// chainsTo returns the first chains of calls to a function, or nil if other code can call it, or if no run gets to it.
func (r *Results) chainsTo(of chainsOf) []chain {
	if known, ok := r.chains.Load(of); ok {
		return known.([]chain)
	}
	var chains []chain
	var add func(fn *ssa.Function, c chain) bool
	add = func(fn *ssa.Function, c chain) bool {
		calls, known := r.prog.CallsOf(fn)
		if !known || len(c.calls) == maxChain {
			if !r.prog.IsUnused(fn) {
				chains = append(chains, c)
			}
			return len(chains) < of.limit
		}
		for _, call := range calls {
			caller := call.Parent()
			if caller == fn || slices.Contains(c.in, caller) {
				continue // a different call starts the recursion
			}
			next := chain{append(slices.Clip(c.calls), call), append(slices.Clip(c.in), fn), nil}
			next.facts = slices.Concat(c.facts, r.factsAt(call, next))
			if !add(caller, next) {
				return false
			}
		}
		return true
	}
	if _, known := r.prog.CallsOf(of.fn); known {
		add(of.fn, chain{})
	}
	r.chains.Store(of, chains)
	return chains
}

// runsOf gives the chains of calls to fn, or a chain without calls if there is none: the function itself then tells about its runs. If fn has
// more than maxAllChains, the rest is missing. A user must thus not take the list as complete for a proof.
func (r *Results) runsOf(fn *ssa.Function) iter.Seq[chain] {
	return func(yield func(chain) bool) {
		chains := r.chainsTo(chainsOf{fn, maxChains})
		if len(chains) == 0 {
			yield(chain{})
			return
		}
		for i := 0; i < len(chains); i++ {
			if !yield(chains[i]) {
				return
			}
			if i == maxChains-1 {
				chains = r.chainsTo(chainsOf{fn, maxAllChains}) // it starts with the same ones
			}
		}
	}
}

// factsAt returns what a run knows at the call, the last one of the chain c.
func (r *Results) factsAt(call ssa.CallInstruction, c chain) []callFact {
	var facts []callFact
	stored := make(map[any]*ssa.Store) // the last store before the call
	for b := call.Block(); b != nil; b = b.Idom() {
		for _, instr := range slices.Backward(b.Instrs) {
			store, ok := instr.(*ssa.Store)
			if !ok || !engine.Dominates(store, call) {
				continue
			}
			field, ok := store.Addr.(*ssa.FieldAddr)
			if place := placeAt(store.Addr); ok && place != nil && stored[place] == nil && slices.Contains(call.Common().Args, field.X) {
				stored[place] = store
				k, ok := store.Val.(*ssa.Const)
				if !ok || k.Value == nil && !k.IsNil() {
					continue
				}
				switch r.changedBetween(store, call, place) {
				case Impossible:
					facts = append(facts, callFact{nil, []test{{op: token.EQL, value: k.Value}}, []any{place}})
				case Unclear:
					facts = append(facts, callFact{origins: []any{place}})
				}
			}
		}
	}
	conditionsAt(call, func(branch *ssa.If, holds bool) {
		origins := r.outerOrigins(c, call.Parent(), branch.Cond)
		originsOf(branch.Cond, func(part ssa.Value) bool {
			if !isConst(part) && slices.Contains(call.Common().Args, part) {
				origins = append(origins, given{part})
			}
			call, isCall := part.(*ssa.Call)
			// The condition is about a result, and not about the object.
			return isCall && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool { return engine.Deref(arg.Type()) != arg.Type() })
		})
		if len(origins) == 0 || slices.ContainsFunc(origins, func(origin any) bool {
			store := stored[origin]
			return store != nil && (!engine.Dominates(store, branch) || r.changedBetween(store, call, origin) == Impossible)
		}) {
			return
		}
		known := callFact{origins: origins}
		if step, list := iterationOf(branch.Cond); list != nil {
			if holds != (step == 0) {
				return // the end of a loop tells nothing
			}
			known.value, known.tests = list, []test{{op: token.GTR, value: constant.MakeInt64(0)}}
		} else if v, tests, ok := testOf(branch.Cond, holds); ok {
			known.value, known.tests = v, tests
		}
		facts = append(facts, known)
	})
	return facts
}

// changedBetween tells if a run can give the field at place a different value after the store and before the call. An object that the function
// makes is a different one than each other object of the function. The answer is Unclear if the conditions of the change and those of the call
// possibly exclude each other.
func (r *Results) changedBetween(store *ssa.Store, call ssa.CallInstruction, place any) Possibility {
	object := store.Addr.(*ssa.FieldAddr).X
	isOther := func(v ssa.Value) bool {
		_, isMade := object.(*ssa.Alloc)
		_, isNew := v.(*ssa.Alloc)
		return isMade && isNew && v != object
	}
	changes := func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Store:
			if field, ok := x.Addr.(*ssa.FieldAddr); ok && placeAt(field) == place {
				return !isOther(field.X) && !sameConstant(x.Val, store.Val) && !(engine.IsNilConst(x.Val) && engine.IsNilConst(store.Val))
			}
			return x.Addr == object // the complete object
		case *ssa.Call:
			return r.possiblyRuns(&x.Call, r.changersOf(place)) || r.decodes(x, object, place)
		case *ssa.Go:
			return r.possiblyRuns(&x.Call, r.changersOf(place))
		}
		return false
	}
	// stateAt returns the state that decides if a run after the store gets to the instruction.
	stateAt := func(at ssa.Instruction) (state []any) {
		engine.Conditions(at, func(branch *ssa.If, _ bool) {
			if engine.Dominates(store, branch) {
				state = append(state, r.originsOf(branch.Cond)...)
				originsOf(branch.Cond, func(part ssa.Value) bool {
					state = append(state, given{part})
					return false
				})
			}
		})
		return state
	}
	can := Impossible
	engine.AnyInstr(store.Parent(), func(instr ssa.Instruction) bool {
		if instr != ssa.Instruction(store) && instr != ssa.Instruction(call) && changes(instr) && comesBefore(store, instr) && comesBefore(instr, call) {
			needed := stateAt(instr)
			if v, ok := instr.(ssa.Value); ok {
				needed = append(needed, given{v}) // the result possibly tells if the call made the change
			}
			if can = Possible; share(needed, stateAt(call)) {
				can = Unclear
			}
		}
		return can == Possible
	})
	return can
}

// decodes reports whether the call gives the object to a function of a different package that sets its fields, as json.Unmarshal does.
func (r *Results) decodes(call *ssa.Call, object ssa.Value, place any) bool {
	key, ok := place.(engine.FieldKey)
	return ok && r.uses().isDecoded(key) && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		boxed, ok := arg.(*ssa.MakeInterface)
		return ok && boxed.X == object
	})
}

// conditionsAt is engine.Conditions, but also knows a condition directly before a loop around the call.
func conditionsAt(call ssa.Instruction, visit func(branch *ssa.If, holds bool)) {
	engine.Conditions(call, visit)
	for b := call.Block(); b != nil; b = b.Idom() {
		var before []*ssa.BasicBlock
		for _, pred := range b.Preds {
			if !b.Dominates(pred) {
				before = append(before, pred)
			}
		}
		if len(b.Preds) == 1 || len(before) != 1 {
			continue
		}
		if branch, ok := before[0].Instrs[len(before[0].Instrs)-1].(*ssa.If); ok && branch.Block().Succs[0] != branch.Block().Succs[1] {
			visit(branch, branch.Block().Succs[0] == b)
		}
	}
}

// outerOrigins returns the state that decides v, a value of the function fn: the fields and the variables, and the parameters of the first
// function of the chain. The result of a call has no place, because a different call can give a different one. The arguments do not decide
// the data that a file or a server gives.
func (r *Results) outerOrigins(c chain, fn *ssa.Function, v ssa.Value) []any {
	return r.outerOf(c, fn, originsOf(v, r.givesOutsideData))
}

// givesOutsideData reports whether v is a call that gives data from outside of the program, as os.ReadFile does.
func (r *Results) givesOutsideData(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	named := engine.CalleeOf(&call.Call)
	return named != nil && named.Pkg() != nil && engine.IsStdlibPkg(named.Pkg().Path()) && r.failures.canFail(&call.Call)
}

// outerOf returns the places of outerOrigins for the origins of a value.
func (r *Results) outerOf(c chain, fn *ssa.Function, all []any) []any {
	var origins []any
	for _, origin := range all {
		switch x := origin.(type) {
		case engine.FieldKey, *ssa.Global:
			origins = append(origins, x)
		case *ssa.Parameter:
			if x.Parent() != fn {
				continue // of a function that v calls
			}
			if arg := c.argument(x); arg != nil {
				origins = append(origins, r.outerOrigins(c, arg.Parent(), arg)...)
			} else {
				origins = append(origins, x)
			}
		}
	}
	return origins
}

// given returns the value that the calls of the chain give to the parameter x, and the call that does, or nil.
func (c chain) given(x *ssa.Parameter) (ssa.Value, ssa.CallInstruction) {
	i := slices.Index(c.in, x.Parent())
	if i < 0 {
		return nil, nil
	}
	args, at := c.calls[i].Common().Args, slices.Index(x.Parent().Params, x)
	if c.calls[i].Common().IsInvoke() || at >= len(args) {
		return nil, nil
	}
	return args[at], c.calls[i]
}

// argument is given for a value that is not a constant.
func (c chain) argument(x *ssa.Parameter) ssa.Value {
	arg, _ := c.given(x)
	if _, isConst := arg.(*ssa.Const); isConst {
		return nil
	}
	return arg
}

// permits tells if the branch of the called function can have the result holds in a run with the facts of the chain.
func (r *Results) permits(c chain, branch *ssa.If, holds bool) Possibility {
	if can := r.permitsCall(c, branch.Cond, holds); can != Possible {
		return can
	}
	if len(c.facts) == 0 {
		return Possible
	}
	var origins []any
	switch free, isError := r.isFreeError(c, branch, holds); {
	case free, !isError && r.outside(branch.Cond, branch.Block()):
		return Possible
	case isError:
		origins = r.outerOf(c, branch.Parent(), r.originsOf(branch.Cond))
	default:
		origins = r.outerOrigins(c, branch.Parent(), branch.Cond)
	}
	originsOf(branch.Cond, func(part ssa.Value) bool {
		for p, ok := part.(*ssa.Parameter); ok; p, ok = part.(*ssa.Parameter) {
			part = c.argument(p)
			origins = append(origins, given{part})
		}
		return false
	})
	var needed []test
	v, tests, isTest := testOf(branch.Cond, holds)
	if step, list := iterationOf(branch.Cond); list != nil {
		if holds != (step == 0) {
			return Possible
		}
		v, tests, isTest = list, []test{{op: token.GTR, value: constant.MakeInt64(0)}}, true
	}
	for _, known := range c.facts {
		if !share(known.origins, origins) {
			if r.possiblyReads(c, branch.Cond, known.origins) {
				return Unclear
			}
			continue
		}
		if !isTest || known.value != nil && !r.sameInChain(c, known.value, v) || known.value == nil && (len(known.tests) == 0 || !slices.Contains(known.origins, loadedPlace(v))) {
			return Unclear // the search does not know what the one condition tells about the other
		}
		needed = append(needed, known.tests...)
	}
	if len(needed) == 0 || !slices.ContainsFunc(tests, func(t test) bool { return !containsTest(needed, t) }) {
		return Possible
	}
	all := append(needed, tests...)
	if r.newSources().value(v, all).can == Possible {
		return Possible
	}
	excluded := isInteger(v.Type()) && !hasNumberFor(v.Type(), all) ||
		slices.ContainsFunc(all, func(t test) bool { return t.typ == nil && t.op == token.EQL && fits(t.value, all) == Impossible })
	if excluded && every(r.originsOf(v), isParameter) {
		return Impossible // no value fulfills both conditions, and no other code can change it between them
	}
	return Unclear
}

// possiblyReads reports whether a call in cond that originsOf does not follow can read one of the origins: a caller gives it, or a function
// that is not in the chain uses it.
func (r *Results) possiblyReads(c chain, cond ssa.Value, origins []any) bool {
	return slices.ContainsFunc(r.originsOf(cond), func(origin any) bool { _, ok := origin.(unfollowed); return ok }) && !every(origins, func(origin any) bool {
		_, isGiven := origin.(given)
		return !isGiven && every(r.uses().users[origin], func(fn *ssa.Function) bool {
			return slices.Contains(c.in, fn) || slices.ContainsFunc(c.calls, func(call ssa.CallInstruction) bool { return call.Parent() == fn })
		})
	})
}

// isFreeError reports whether the test of an error in the branch can have the result holds for each argument that the facts of the chain
// permit. A file can always be missing. The caller can exclude a success only if it knows more about the arguments than which value they do
// not have. isError is false if the branch tests no error.
func (r *Results) isFreeError(c chain, branch *ssa.If, holds bool) (free, isError bool) {
	fails, other, otherStep, isError := r.errorSides(nil, branch, question{})
	if !isError || holds != (otherStep == 0) {
		return fails, isError
	}
	cond, _ := engine.PeelNot(branch.Cond, true)
	test, _ := errorTestOf(cond)
	call := callOf(engine.LastValue(test.err))
	if !other || call == nil || !r.givesOutsideData(call) {
		return false, true
	}
	origins := r.outerOf(c, branch.Parent(), r.originsOf(cond))
	return !slices.ContainsFunc(c.facts, func(known callFact) bool { return share(known.origins, origins) && !known.permitsSuccess() }), true
}

// permitsSuccess reports whether the fact only excludes some values, or tells that a call succeeded.
func (f callFact) permitsSuccess() bool {
	if f.value == nil || len(f.tests) == 0 {
		return false
	}
	succeeded := isError(f.value.Type())
	return every(f.tests, func(t test) bool { return (t.op == token.EQL) == succeeded })
}

func isParameter(origin any) bool {
	_, ok := origin.(*ssa.Parameter)
	return ok
}

func containsTest(tests []test, t test) bool {
	return slices.ContainsFunc(tests, func(other test) bool {
		return other.op == t.op && other.typ == t.typ && (other.value == t.value ||
			other.value != nil && t.value != nil && other.value.Kind() == t.value.Kind() && constant.Compare(other.value, token.EQL, t.value))
	})
}

// sameInChain is sameExpression for values of two functions of the chain.
func (r *Results) sameInChain(c chain, a, b ssa.Value) bool {
	resolve := func(v ssa.Value) ssa.Value {
		for range maxChain {
			p, ok := v.(*ssa.Parameter)
			if !ok {
				break
			}
			arg := c.argument(p)
			if arg == nil {
				break
			}
			v = arg
		}
		return v
	}
	return sameExpression(resolve(a), resolve(b))
}

// excludes returns the first condition of a run to the instruction to that no call of its function permits, or nil.
func (r *Results) excludes(to ssa.Instruction) *Open { return r.neverAbove(to, Unclear) }

// neverAbove returns a condition around to if each chain of calls has one for which the answer of permits is at most most, or nil.
func (r *Results) neverAbove(to ssa.Instruction, most Possibility) *Open {
	var open *Open
	for c := range r.runsOf(to.Parent()) {
		excluded := r.excludedAt(c, to, most)
		if excluded == nil {
			return nil
		}
		open = excluded
	}
	return open
}

// excludedAt is neverAbove for one chain.
func (r *Results) excludedAt(c chain, to ssa.Instruction, most Possibility) *Open {
	var open *Open
	engine.Conditions(to, func(branch *ssa.If, holds bool) {
		if r.permits(c, branch, holds) <= most {
			open = &Open{Branch: branch, Holds: holds}
		}
	})
	return open
}

// underCallers returns found, a run of the way w, if one of the calls of its function permits it. Otherwise it adds an open step.
func (r *Results) underCallers(w Way, found *Found) *Found {
	var open *Open
	b := w.Start.Block
	path := w.pathOf(found)
	for c := range r.runsOf(b.Parent()) {
		if excluded := r.excludedAt(c, b.Instrs[0], Unclear); excluded != nil {
			open = excluded
			continue
		}
		var blocked *Open
		for i := 1; i < len(path) && blocked == nil; i++ {
			from, to := path[i-1], path[i]
			branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
			if ok && from.Succs[0] != from.Succs[1] && slices.Contains(from.Succs, to) && r.permits(c, branch, from.Succs[0] == to) != Possible {
				blocked = &Open{Branch: branch, Holds: from.Succs[0] == to}
			}
		}
		if blocked == nil {
			return found
		}
		open = blocked
	}
	if open != nil {
		found.Open = open
	}
	return found
}
