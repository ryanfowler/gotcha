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
	value   ssa.Value // that the tests are about; nil for a store, and if the search does not know what the condition tells
	tests   []test
	origins []any
	since   ssa.Instruction // the condition or the store
	at      ssa.CallInstruction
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
				if k, ok := store.Val.(*ssa.Const); ok && (k.Value != nil || k.IsNil()) {
					facts = append(facts, callFact{nil, []test{{op: token.EQL, value: k.Value}}, []any{place}, store, call})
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
			return store != nil && (!engine.Dominates(store, branch) || !r.newSources().changesBetween(store, origin, call))
		}) {
			return
		}
		known := callFact{origins: origins, since: branch, at: call}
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
	var stored [][]ssa.Value // the values of each field that a caller stores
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
		if !isTest || !known.isAbout(c, v) || r.changesSince(c, known, branch, v) {
			return Unclear // the search does not know what the one condition tells about the other
		}
		if _, isStore := known.since.(*ssa.Store); isStore {
			values, shown := r.storedValues(c, known)
			if !shown {
				return Unclear
			}
			stored = append(stored, values)
			continue
		}
		needed = append(needed, known.tests...)
	}
	for _, values := range stored {
		if k, ok := values[0].(*ssa.Const); ok && every(values, func(v ssa.Value) bool { return v == values[0] || sameConstant(v, k) }) {
			needed = append(needed, test{op: token.EQL, value: k.Value})
		} else if all := append(slices.Clip(needed), tests...); !slices.ContainsFunc(values, func(v ssa.Value) bool { return r.newSources().value(v, all).can == Possible }) {
			return Unclear
		}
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

// changesSince reports whether a run possibly changes the value v of the last function of the chain after the fact, and before the
// instruction to. The pointers that lead to the object count too. For a store, storedValues knows the changes before the call.
func (r *Results) changesSince(c chain, known callFact, to ssa.Instruction, v ssa.Value) bool {
	s := r.newSources()
	places := append(placesIn(v), known.origins...)
	if known.value != nil {
		places = append(places, placesIn(known.value)...)
	}
	store, _ := known.since.(*ssa.Store)
	return slices.ContainsFunc(places, func(place any) bool {
		to := to
		for _, call := range c.calls {
			if to.Parent() == known.since.Parent() {
				break
			}
			if s.changesBefore(place, to) {
				return true
			}
			to = call
		}
		return (store == nil || placeAt(store.Addr) != place) && s.changesBetween(known.since, place, to)
	})
}

// placesIn returns the places that the code loads to get v.
func placesIn(v ssa.Value) []any {
	var places []any
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		instr, ok := v.(ssa.Instruction)
		if !ok || seen[v] {
			return
		}
		seen[v] = true
		if place := loadedPlace(v); place != nil {
			places = append(places, place)
		}
		if _, isJoin := v.(*ssa.Phi); isJoin {
			return
		}
		for _, operand := range instr.Operands(nil) {
			visit(*operand)
		}
	}
	visit(v)
	return places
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

// isAbout reports whether the tests of the fact are about v, a value of the last function of the chain c.
func (f callFact) isAbout(c chain, v ssa.Value) bool {
	// A parameter is the argument of the call, also as the object of a field.
	inChain := &comparer{argument: c.argument}
	if f.value != nil {
		return inChain.same(f.value, v)
	}
	store, isStore := f.since.(*ssa.Store)
	load, isLoad := v.(*ssa.UnOp)
	return isStore && isLoad && load.Op == token.MUL && inChain.sameObject(store.Addr, load.X)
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
