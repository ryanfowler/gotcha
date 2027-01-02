package outcome

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the values that a field can have at a call, if the caller stores a constant in it before:
//
//	c := &config{on: false}
//	if flag {
//		c.enable()
//	}
//	open(c) // false, or the value from enable

// storedValues returns the values that the field of the fact, a store, can have at the call of the fact. shown is false if the code does not show
// them, or if the conditions of a later store and those of the call possibly exclude each other.
func (r *Results) storedValues(c chain, known callFact) (values []ssa.Value, shown bool) {
	first := known.since.(*ssa.Store)
	field := first.Addr.(*ssa.FieldAddr)
	changes := slices.Collect(r.newSources().changesIn(first, placeAt(field), known.at))
	stores, complete := storesTo(field.X, []int{field.Field}, 0)
	if _, isNew := field.X.(*ssa.Alloc); !complete || !isNew {
		// Other code can have a pointer to the object.
		if slices.ContainsFunc(changes, func(change ssa.Instruction) bool {
			return !complete || !slices.ContainsFunc(stores, func(s storeTo) bool { return s.at == change })
		}) {
			return nil, false
		}
	}
	if !complete {
		return []ssa.Value{first.Val}, true
	}
	outer := c.above(known.at)
	isLater := func(s storeTo, than ssa.Instruction) bool {
		return s.at != than && comesBefore(than, s.at) && comesBefore(s.at, known.at)
	}
	state := r.stateAfter(first, known.at)
	for _, s := range stores {
		if isLater(s, first) && share(r.stateAfter(first, s.at), state) {
			return nil, false
		}
	}
	for _, s := range lastBefore(stores, known.at) {
		if s.at != first && !r.does(outer, s) || slices.ContainsFunc(stores, func(later storeTo) bool { return isLater(later, s.at) && !r.canSkip(outer, later, known.at) }) {
			continue
		}
		var in *frame
		for _, call := range s.calls {
			if in = in.enter(call); in == nil {
				return nil, false
			}
		}
		found := partValues(part{v: s.value, path: s.path, in: in}, outer.givenTo)
		if len(found) == 0 {
			return nil, false
		}
		for _, p := range found {
			values = append(values, p.v)
		}
	}
	return values, len(values) > 0
}

// stateAfter returns the state that decides if a run after the instruction first gets to the instruction at. The result of a call at this place
// is part of it: it possibly tells if the call made a change.
func (r *Results) stateAfter(first, at ssa.Instruction) []any {
	var state []any
	if v, ok := at.(ssa.Value); ok {
		state = append(state, given{v})
	}
	engine.Conditions(at, func(branch *ssa.If, _ bool) {
		if engine.Dominates(first, branch) {
			state = append(state, r.originsOf(branch.Cond)...)
			originsOf(branch.Cond, func(part ssa.Value) bool {
				state = append(state, given{part})
				return false
			})
		}
	})
	return state
}

// does reports whether a run with the calls of the chain surely can do the store.
func (r *Results) does(c chain, s storeTo) bool {
	passes := func(c chain, at ssa.Instruction) bool {
		passes := true
		engine.Conditions(at, func(branch *ssa.If, holds bool) { passes = passes && r.surelyPermits(c, branch, holds) })
		return passes
	}
	for _, call := range s.calls {
		if !passes(c, call) {
			return false
		}
		c = c.into(call)
	}
	return passes(c, s.store)
}

// surelyPermits reports whether the branch surely can have the result holds in a run with the calls of the chain: permits tells it for the facts
// of the callers, and the argument for a parameter has such a value.
func (r *Results) surelyPermits(c chain, branch *ssa.If, holds bool) bool {
	if r.permits(c, branch, holds) != Possible {
		return false
	}
	v, tests, ok := testOf(branch.Cond, holds)
	p, isParam := v.(*ssa.Parameter)
	if !ok || !isParam {
		return true
	}
	values := partValues(part{v: p}, c.givenTo)
	return slices.ContainsFunc(values, func(value part) bool { return r.newSources().value(value.v, tests).can == Possible })
}

// canSkip reports whether a run with the calls of the chain surely can get to the instruction to without the store.
func (r *Results) canSkip(c chain, s storeTo, to ssa.Instruction) bool {
	always := make(map[*ssa.If]bool)
	engine.Conditions(to, func(branch *ssa.If, _ bool) { always[branch] = true })
	skips := func(c chain, at ssa.Instruction) bool {
		found := false
		engine.Conditions(at, func(branch *ssa.If, holds bool) {
			found = found || !always[branch] && r.surelyPermits(c, branch, !holds)
		})
		return found
	}
	for _, call := range s.calls {
		if skips(c, call) {
			return true
		}
		c = c.into(call)
	}
	return skips(c, s.store)
}

// above returns the part of the chain that leads to the function with the call.
func (c chain) above(call ssa.CallInstruction) chain {
	i := slices.Index(c.calls, call) + 1
	outer := chain{calls: c.calls[i:], in: c.in[i:]}
	for _, known := range c.facts {
		if slices.Contains(outer.calls, known.at) {
			outer.facts = append(outer.facts, known)
		}
	}
	return outer
}

// givenTo is given without the call.
func (c chain) givenTo(p *ssa.Parameter) ssa.Value {
	arg, _ := c.given(p)
	return arg
}

// into returns the chain with one more call. It has no new facts.
func (c chain) into(call *ssa.Call) chain {
	return chain{slices.Insert(slices.Clone(c.calls), 0, ssa.CallInstruction(call)), slices.Insert(slices.Clone(c.in), 0, engine.FuncValue(call.Call.Value)), c.facts}
}
