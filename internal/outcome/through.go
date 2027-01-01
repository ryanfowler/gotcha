package outcome

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file answers one question: does a run that goes through certain calls get to an instruction? The code of a function has a use, but
// possibly only for a different call:
//
//	s.flush(true) // stops at the panic
//
//	func (s *store) flush(locked bool) {
//		if locked {
//			panic("the lock is held")
//		}
//		s.mu.Lock()

// Through tells if a run that does the first step of way also gets to the last one. Each step before the last one is a call, and it runs the
// function of the step after it, possibly through a function that gets this function, as sync.Once.Do does. The caller must know that a run gets to
// the first step. The results are the same as for Together.
func (r *Results) Through(way ...ssa.Instruction) (assumptions []string, possible bool) {
	open, possible := r.through(way, 0)
	return r.assumptionsFor(open), possible
}

// maxThroughCallers is the number of calls before the first step of Through for which the search looks.
const maxThroughCallers = 2

// through is Through for a way with the number callers of calls that the search added.
func (r *Results) through(way []ssa.Instruction, callers int) (open *Open, possible bool) {
	calls := r.startOf(way[0].Parent())
	for i, step := range way[1:] {
		fn := step.Parent()
		// The state can change between a defer statement and its call, so a deferred call tells nothing about the values.
		if call, ok := way[i].(*ssa.Call); ok {
			calls = r.stackOf(stack{call, fn, calls})
		} else {
			calls = nil
		}
		s := r.sourcesFor(fn)
		s.calls, s.now = calls, calls
		needed, found := s.wayInto(nil, step, nil, nil)
		if found && needed == nil {
			needed, found = s.passesStops(step)
		}
		if !found {
			if needed = r.otherBuild(step); needed == nil {
				return nil, false
			}
		}
		if open == nil {
			open = needed
		}
	}
	if open == nil || callers == maxThroughCallers {
		return open, true
	}
	// The values can be right for only some calls of the first function. One such call is sufficient.
	before, _ := r.prog.CallsOf(way[0].Parent())
	for _, call := range before {
		if _, ok := call.(*ssa.Call); !ok || slices.Contains(way, ssa.Instruction(call)) {
			continue
		}
		if conflict, runs := r.runTo(call); !runs || conflict != nil || r.noRunTo(call) != nil {
			continue
		}
		if needed, found := r.through(append([]ssa.Instruction{call}, way...), callers+1); found && needed == nil {
			return nil, true
		}
	}
	return open, true
}

// passesStops tells if a run with the calls of s gets past each condition before to that else stops it, as WayTo does. A walk does not ask this: a
// function that always stops has no use, so some run of it gets past the condition. It is possibly a run with different calls.
func (s *sources) passesStops(to ssa.Instruction) (open *Open, possible bool) {
	for b := to.Block().Idom(); b != nil; b = b.Idom() {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		info := s.r.fullBranchOf(branch)
		if info.stopsAt < 0 || !info.alwaysAsked {
			continue
		}
		cond, _ := engine.PeelNot(branch.Cond, true)
		if test, isTest := errorTestOf(cond); isTest {
			if call := callOf(engine.LastValue(test.err)); call != nil && !s.isOwnCall(call) {
				continue // the walk knows if a function of another package can succeed
			}
		}
		passes := info.stopsAt == 1
		switch s.condition(&relations{}, branch.Cond, passes, "").can {
		case Impossible:
			return nil, false
		case Unclear:
			open = &Open{Branch: branch, Holds: passes}
		}
	}
	return open, true
}

// storedInRun tells if the load can give such a value, for an object that is older than the run, if the run itself always stores a value in the
// place before the load:
//
//	s.closed = true
//	s.flush() // s.closed is true here, if no other goroutine changes it
//
// The answer is Impossible only if no store of the package gives such a value.
func (s *sources) storedInRun(load *ssa.UnOp, want []test) source {
	place := placeAt(load.X)
	if place == nil || s.isCopied(place) || !s.r.prog.KnowsValues(load) {
		return give(Unclear)
	}
	root, path := rootOf(load.X)
	at, calls := ssa.Instruction(load), s.calls
	for !s.changesBefore(place, at) {
		if calls == nil || calls.call == nil {
			return give(Unclear)
		}
		var given ssa.Value
		switch x := root.(type) {
		case *ssa.Global:
			given = x
		case *ssa.Parameter:
			if given = x; calls.fn == x.Parent() { // and not a function literal that uses x
				given = argumentOf(calls.call, x)
			}
		case *ssa.FreeVar:
			if calls.up != nil && calls.up.fn == x.Parent().Parent() || calls.call.Parent() == x.Parent().Parent() {
				given, _ = engine.CapturedValue(x)
			}
		}
		if given == nil {
			return give(Unclear)
		}
		outer, above := rootOf(given)
		root, path = outer, append(slices.Clip(above), path...)
		at, calls = calls.call, calls.up
	}
	stores := s.r.uses().stores[place]
	last := slices.IndexFunc(stores, func(store *ssa.Store) bool {
		if store.Parent() != at.Parent() || !engine.Dominates(store, at) {
			return false
		}
		object, field := rootOf(store.Addr)
		return object == root && slices.Equal(field, path) && !s.changesAfter(place, store, at)
	})
	if last < 0 {
		return give(Unclear)
	}
	found := s.valueOfHeld(held{stores[last].Val, stores[last], calls}, want)
	if found.can == Impossible && slices.ContainsFunc(stores, func(store *ssa.Store) bool {
		return store != stores[last] && s.given(held{store.Val, store, s.startOf(store.Parent())}, want).can != Impossible
	}) {
		return give(Unclear) // a different goroutine can do this store at this time
	}
	return found
}

// rootOf returns the value from which addr selects a part, and the path of the fields to this part.
func rootOf(addr ssa.Value) (root ssa.Value, path []int) {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr, path = x.X, append([]int{x.Field}, path...)
			continue
		case *ssa.UnOp: // a variable that has only one value, such as a parameter that a function literal uses
			if only, ok := engine.SoleValue(x.X); ok && x.Op == token.MUL {
				addr = only
				continue
			}
		}
		return addr, path
	}
}
