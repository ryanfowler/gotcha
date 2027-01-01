package locks

import (
	"fmt"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// This file answers one question for the rule self-deadlock: does the name of a lock still refer to a locked mutex? The lock state does not
// know all the code that changes this:
//
//	sync.Locker(s).Unlock() // releases s.Mutex, which s embeds
//	*s.mu = sync.Mutex{}    // the mutex is new, and nobody holds it
//	*s = Store{mu: new(sync.Mutex)}
//
// The same code for a different object changes nothing. If only some runs execute the code, the others still hold the lock.

// lockChange is what an instruction does to a lock.
type lockChange uint8

const (
	changesNothing  lockChange = iota
	takesLock                  // the lock is held after the instruction
	releasesLock               // a release that the lock state knows
	freesLock                  // a release that the lock state possibly does not know
	replacesLock               // the name refers to a new mutex
	givesLockBack              // the name refers to the same mutex as before a replacement, or the mutex is a copy of its earlier state
	possiblyChanges            // the instruction changes the lock in some runs, or this search does not know
	possiblyTakes              // the instruction takes the lock in some runs, or this search does not know. This is important only after freesLock
)

// lockEffect is what one instruction does to a lock.
type lockEffect struct {
	change lockChange
	// For givesLockBack: isCopy tells that the lock is a copy, and not a pointer to the same mutex. isOther tells that the value can also be
	// a different lock.
	isCopy, isOther bool
	// For possiblyChanges: some runs take a lock that is free.
	canTake bool
	// For possiblyTakes: the call is TryLock, and its result tells if it takes the lock.
	isTry bool
}

// lockEffects has the effects of a function on a lock.
type lockEffects struct {
	of     map[ssa.Instruction]lockEffect
	copies map[ssa.Instruction]bool // the instructions that read a copy of the lock for givesLockBack
	// givesBack tells that an effect is givesLockBack.
	givesBack bool
	// tries has the branches that examine the result of TryLock. The lock is then taken only on one side.
	tries map[ssa.Instruction]*tryBranch
}

// tryBranch is a branch directly after a call of TryLock. The successor number taken is for a call that took the lock.
type tryBranch struct {
	block *ssa.BasicBlock
	taken int
}

// tryBranchOf returns the branch for the result of call, or nil. No other instruction with an effect is between them.
func (e *lockEffects) tryBranchOf(call ssa.Instruction) *tryBranch {
	b := call.Block()
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok {
		return nil
	}
	if result, holds := engine.PeelNot(branch.Cond, true); result == call.(ssa.Value) {
		for _, later := range b.Instrs[slices.Index(b.Instrs, call)+1:] {
			if _, changes := e.of[later]; changes || e.copies[later] {
				return nil
			}
			if _, isCall := later.(ssa.CallInstruction); isCall {
				return nil // it can take the lock itself
			}
		}
		if holds {
			return &tryBranch{b, 0}
		}
		return &tryBranch{b, 1}
	}
	return nil
}

// runState is the state of a lock in a run.
type runState struct {
	held     bool
	saved    bool // the earlier mutex is locked, or the copy of the mutex is
	replaced bool // the name refers to a different mutex than before
	waited   bool // the run took the lock when it already had it. A write lock then waits without end
}

// then returns the states after an instruction with the effect e. keepsCopy tells that saved is about a copy, which a later change of the lock
// does not change.
func (s runState) then(e lockEffect, keepsCopy bool) []runState {
	switch e.change {
	case takesLock:
		s.held, s.waited = true, s.waited || s.held
	case releasesLock, freesLock:
		s.held, s.saved = false, s.saved && keepsCopy
	case replacesLock:
		if !s.replaced && !keepsCopy {
			s.saved = s.held
		}
		s.replaced = true
		s.held = false
	case possiblyTakes:
		if !s.held {
			return []runState{s, {held: true, saved: s.saved, replaced: s.replaced, waited: s.waited}}
		}
	case possiblyChanges:
		states := []runState{s}
		states = append(states, s.then(lockEffect{change: freesLock}, keepsCopy)...)
		states = append(states, s.then(lockEffect{change: replacesLock}, keepsCopy)...)
		if e.canTake && !s.held {
			states = append(states, s.then(lockEffect{change: takesLock}, keepsCopy)...)
		}
		return states
	case givesLockBack:
		other := runState{saved: s.saved, replaced: true, waited: s.waited}
		if e.isCopy || s.replaced {
			s.held, s.replaced = s.saved, false
		}
		if e.isOther {
			return []runState{s, other}
		}
	}
	return []runState{s}
}

// maxFreeHelpers is the number of functions that call each other in the search for a change of a lock.
const maxFreeHelpers = 4

// lockSearch keeps the results of the search, because several findings and calls ask about the same function.
type lockSearch struct {
	plans map[lockQuestion]*lockPlan
	calls map[lockQuestion]lockEffect
}

// lockQuestion asks about the lock with these names in fn. Two parameters can have the same lock, so it can have more than one name.
type lockQuestion struct {
	fn      *ssa.Function
	name    engine.LockKey
	others  string // the other names
	depth   int
	onEntry bool
}

// questionOf returns the question for the names keys, which are in a fixed order.
func questionOf(fn *ssa.Function, keys []engine.LockKey, depth int, onEntry bool) lockQuestion {
	question := lockQuestion{fn: fn, name: keys[0], depth: depth, onEntry: onEntry}
	if len(keys) > 1 {
		question.others = fmt.Sprintf("%#v", keys[1:])
	}
	return question
}

// lockPlan tells where the runs of a function start and stop to hold a lock.
type lockPlan struct {
	starts, unsure []ssa.Instruction
	tries          map[ssa.Instruction]*tryBranch // the calls of TryLock in starts whose result a branch examines
	stops          map[ssa.Instruction]bool
	isNew          bool // the lock state possibly does not know one of the stops
}

// heldUntil tells if a run gets to the instruction at of fn with the lock key. The lock state shows that fn takes this lock, or, if onEntry is
// true, that its callers hold it. assumptions has the condition that such a run possibly needs.
func (ds *deadlockState) heldUntil(fn *ssa.Function, key engine.LockKey, at ssa.Instruction, onEntry bool) (assumptions []string, held bool) {
	plan := ds.planOf(fn, key, onEntry)
	if !onEntry && len(plan.starts) == 0 {
		return nil, true // the lock comes from code that this search does not know
	}
	if slices.ContainsFunc(plan.unsure, func(instr ssa.Instruction) bool { return engine.MayPrecede(instr, at, nil) }) {
		assumptions = []string{assumesHeld}
	}
	if !plan.isNew {
		return assumptions, true // the lock state is correct
	}
	stop := func(instr ssa.Instruction) bool { return plan.stops[instr] }
	var open *outcome.Open
	if onEntry {
		if open, held = ds.r.outcomes.WayTo(nil, at, stop, nil); held && open == nil {
			return assumptions, true
		}
	}
	for _, start := range plan.starts {
		if start != at && !engine.MayPrecede(start, at, nil) {
			continue
		}
		var blocked func(from, to *ssa.BasicBlock) bool
		if try := plan.tries[start]; try != nil {
			blocked = func(from, to *ssa.BasicBlock) bool { return from == try.block && to != try.block.Succs[try.taken] }
		}
		next, found := ds.r.outcomes.WayPast(start, at, stop, blocked)
		if found && next == nil {
			return assumptions, true
		}
		if found && !held {
			open, held = next, true
		}
	}
	if open != nil {
		assumptions = []string{outcome.Doubt(ds.r.pass.Fset, open)}
	}
	return assumptions, held
}

func (ds *deadlockState) planOf(fn *ssa.Function, key engine.LockKey, onEntry bool) *lockPlan {
	keys := []engine.LockKey{key}
	question := questionOf(fn, keys, 0, onEntry)
	if plan := ds.search.plans[question]; plan != nil {
		return plan
	}
	effects := ds.effectsOf(fn, keys, 0)
	plan := &lockPlan{stops: make(map[ssa.Instruction]bool), tries: effects.tries}
	ds.search.plans[question] = plan
	back := make(map[ssa.Instruction][2]bool) // whether the lock is free, and whether it is held, after givesLockBack
	if effects.givesBack {
		effects.walk(fn, runState{held: onEntry}, func(instr ssa.Instruction, s runState) bool {
			if effects.of[instr].change == givesLockBack {
				is := back[instr]
				is[0], is[1] = is[0] || !s.held, is[1] || s.held
				back[instr] = is
			}
			return true
		})
	}
	var again []ssa.Instruction // the calls that possibly take the lock
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, isDefer := instr.(*ssa.Defer); isDefer {
				continue
			}
			switch effects.of[instr].change {
			case takesLock:
				plan.starts = append(plan.starts, instr)
			case releasesLock:
				plan.stops[instr] = true
			case freesLock, replacesLock:
				plan.stops[instr], plan.isNew = true, true
			case possiblyChanges:
				plan.unsure = append(plan.unsure, instr)
				if effects.of[instr].canTake {
					again = append(again, instr)
				}
			case possiblyTakes:
				again = append(again, instr)
			case givesLockBack:
				is := back[instr]
				if is[1] {
					plan.starts = append(plan.starts, instr)
				}
				if is[0] && is[1] {
					plan.unsure = append(plan.unsure, instr)
				} else if is[0] {
					plan.stops[instr], plan.isNew = true, true
				}
			}
		}
	}
	if plan.isNew { // only a sure release hides the finding
		plan.starts, plan.unsure = append(plan.starts, again...), append(plan.unsure, again...)
	}
	return plan
}

// walk follows each run of fn from its start, where the lock has the state start. It calls visit with each instruction that changes the lock and
// each return statement, and with the state after it. It stops a run if visit returns false. There are only 16 states, so the cost is linear.
func (e *lockEffects) walk(fn *ssa.Function, start runState, visit func(instr ssa.Instruction, s runState) bool) {
	type point struct {
		block *ssa.BasicBlock
		state runState
	}
	work := []point{{fn.Blocks[0], start}}
	seen := map[point]bool{work[0]: true}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		states := []runState{at.state}
		var try *tryBranch
		for _, instr := range at.block.Instrs {
			_, isReturn := instr.(*ssa.Return)
			effect, changes := e.of[instr]
			effects := []lockEffect{effect}
			if branch := e.tries[instr]; branch != nil {
				try = branch
				continue
			}
			switch instr.(type) {
			case *ssa.Defer:
				continue
			case *ssa.RunDefers:
				effects = e.deferredAt(instr)
				changes = len(effects) > 0
			}
			if !changes && !isReturn && !e.copies[instr] {
				continue
			}
			var next []runState
			for _, s := range states {
				if e.copies[instr] {
					s.saved = s.held
				}
				after := []runState{s}
				for _, effect := range effects {
					var all []runState
					for _, s := range after {
						all = append(all, s.then(effect, len(e.copies) > 0)...)
					}
					after = all
				}
				for _, s := range after {
					if (!changes && !isReturn || visit(instr, s)) && !slices.Contains(next, s) {
						next = append(next, s)
					}
				}
			}
			states = next
		}
		for i, b := range at.block.Succs {
			if engine.NeverTaken(at.block, i) {
				continue
			}
			for _, s := range states {
				if try != nil && i == try.taken {
					if s.held {
						continue // TryLock fails for a locked mutex
					}
					s.held = true
				}
				if to := (point{b, s}); !seen[to] {
					seen[to] = true
					work = append(work, to)
				}
			}
		}
	}
}

// deferredAt returns the effects of the deferred calls that run at the instruction at, in the order of the run. If only some runs defer one of
// them, or if a loop defers it, the effect is possiblyChanges.
func (e *lockEffects) deferredAt(at ssa.Instruction) []lockEffect {
	var calls []ssa.Instruction
	for instr := range e.of {
		if _, ok := instr.(*ssa.Defer); ok && engine.MayPrecede(instr, at, nil) {
			block := instr.Block()
			if !engine.Dominates(instr, at) || engine.BlockReaches(block, func(b *ssa.BasicBlock) bool { return b == block }) {
				return e.possiblyDeferred()
			}
			calls = append(calls, instr)
		}
	}
	slices.SortFunc(calls, func(a, b ssa.Instruction) int {
		if a == b {
			return 0
		}
		if engine.Dominates(a, b) {
			return 1 // the last deferred call runs first
		}
		return -1
	})
	effects := make([]lockEffect, len(calls))
	for i, call := range calls {
		effects[i] = e.of[call]
	}
	return effects
}

// possiblyDeferred returns the effect of deferred calls of which the number or the order is not known.
func (e *lockEffects) possiblyDeferred() []lockEffect {
	effect := lockEffect{change: possiblyChanges}
	for instr, deferred := range e.of {
		if _, ok := instr.(*ssa.Defer); ok {
			effect.canTake = effect.canTake || deferred.takes()
		}
	}
	return []lockEffect{effect}
}

// takes reports whether some runs of the instruction take a lock that is free.
func (e lockEffect) takes() bool {
	return e.change == takesLock || e.change == possiblyTakes || e.canTake
}

// effectsOf returns the effects of the instructions of fn on the lock with the names keys.
func (ds *deadlockState) effectsOf(fn *ssa.Function, keys []engine.LockKey, depth int) *lockEffects {
	effects := &lockEffects{of: make(map[ssa.Instruction]lockEffect), copies: make(map[ssa.Instruction]bool), tries: make(map[ssa.Instruction]*tryBranch)}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			var effect lockEffect
			switch x := instr.(type) {
			case *ssa.Store:
				effect = effects.ofStore(keys, x)
			case *ssa.Call:
				effect = ds.effectOfCall(fn, keys, &x.Call, depth)
			case *ssa.Defer:
				effect = ds.effectOfCall(fn, keys, &x.Call, depth)
			}
			if effect.change != changesNothing {
				effects.of[instr] = effect
				effects.givesBack = effects.givesBack || effect.change == givesLockBack
			}
		}
	}
	for instr, effect := range effects.of {
		if _, isCall := instr.(*ssa.Call); isCall && effect.isTry {
			if branch := effects.tryBranchOf(instr); branch != nil {
				effects.tries[instr] = branch
			}
		}
	}
	return effects
}

// ofStore returns what a store does to the lock. A store to an object that contains the lock, or the pointer to it, also changes it.
func (e *lockEffects) ofStore(keys []engine.LockKey, store *ssa.Store) lockEffect {
	place, ok := engine.ResolveLockKey(store.Addr, store.Parent())
	if !ok {
		return lockEffect{}
	}
	for _, key := range keys {
		path, ok := key.Under(place)
		if !ok {
			continue
		}
		from := lockSources{keys: keys, seen: make(map[partValue]bool)}
		from.add(partValue{v: store.Val, path: path})
		if from.isUnknown {
			return lockEffect{change: possiblyChanges}
		}
		if !from.isSame {
			return lockEffect{change: replacesLock}
		}
		isCopy := isPartOfValue(store.Val.Type(), path)
		if isCopy {
			for _, read := range from.reads {
				if read.Parent() != store.Parent() {
					return lockEffect{change: possiblyChanges} // a function literal stores a copy of its declared function
				}
				e.copies[read] = true
			}
		}
		return lockEffect{change: givesLockBack, isCopy: isCopy, isOther: from.isOther}
	}
	return lockEffect{}
}

// isPartOfValue reports whether a copy of a value of the type t also copies the lock with this field path, because there is no pointer to it.
func isPartOfValue(t types.Type, path string) bool {
	for path != "" {
		owner, ok := t.Underlying().(*types.Struct)
		if !ok {
			return false
		}
		var name string
		name, path, _ = strings.Cut(path, ".")
		field := engine.FieldNamed(owner, name)
		if field == nil {
			return false
		}
		t = field.Type()
	}
	return isMutexValue(t)
}

// lockSources tells which locks a value can have.
type lockSources struct {
	keys            []engine.LockKey
	isSame, isOther bool              // the lock with the names keys, or a different one
	isUnknown       bool              // other code can store a lock in the value
	reads           []ssa.Instruction // the instructions that read the lock with the names keys
	seen            map[partValue]bool
}

func (s *lockSources) add(val partValue) {
	if s.seen[val] {
		return
	}
	s.seen[val] = true
	same := func(from engine.LockKey) {
		if !slices.Contains(s.keys, from.Append(val.path)) {
			s.isOther = true
			return
		}
		s.isSame = true
		if read, ok := val.v.(ssa.Instruction); ok {
			s.reads = append(s.reads, read)
		}
	}
	if from, ok := engine.ResolveLockKey(val.v, val.v.Parent()); ok {
		same(from)
		return
	}
	switch x := val.v.(type) {
	case *ssa.Phi:
		for _, edge := range x.Edges {
			s.add(partValue{v: edge, path: val.path})
		}
		return
	case *ssa.Call: // s.with(name) can return a copy of its receiver
		if slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool {
			from, ok := engine.ResolveLockKey(loadedFrom(arg), x.Parent())
			return ok && slices.ContainsFunc(s.keys, func(key engine.LockKey) bool {
				_, ok := key.Under(from)
				return ok
			})
		}) {
			s.isSame, s.isOther, s.reads = true, true, append(s.reads, x)
			return
		}
	case *ssa.UnOp:
		if from, ok := engine.ResolveLockKey(loadedFrom(x), x.Parent()); ok {
			same(from) // *s
			return
		}
		cell, _ := engine.Variable(x.X)
		if variable, ok := cell.(*ssa.Alloc); ok {
			values := storedIn(variable, val.path, x)
			for _, value := range values {
				s.add(value)
			}
			s.isOther = s.isOther || len(values) == 0
			s.isUnknown = s.isUnknown || isGiven(variable)
			return
		}
	}
	s.isOther = true
}

// isGiven reports whether the code gives the address of a variable, or of a part of it, to code that the search for its values does not see.
func isGiven(addr ssa.Value) bool {
	return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
			return false
		case *ssa.Store:
			return x.Val == addr
		case *ssa.FieldAddr:
			return isGiven(x)
		case *ssa.MakeClosure:
			captured := capturedAs(x, addr)
			return captured == nil || isGiven(captured)
		}
		return true
	})
}

// loadedFrom returns the address from which v is loaded, or v itself.
func loadedFrom(v ssa.Value) ssa.Value {
	if load, ok := v.(*ssa.UnOp); ok {
		if _, isPointer := load.X.Type().Underlying().(*types.Pointer); isPointer {
			return load.X
		}
	}
	return v
}

// partValue is the part of v with a field path. The path is "" for v itself. store is the instruction that gives v to a variable, or nil.
type partValue struct {
	v     ssa.Value
	path  string
	store *ssa.Store
}

// storedIn returns the values that the part of a variable with this field path can have at the instruction read, which can also be in a function
// literal. A value for the field itself replaces the one from a value for the complete variable only if each run stores it, and stores it later.
// The time of a store in a function literal is not known.
func storedIn(addr ssa.Value, path string, read ssa.Instruction) []partValue {
	var whole, parts []partValue
	name, rest, _ := strings.Cut(path, ".")
	for _, ref := range *addr.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr == addr && (x.Parent() != read.Parent() || engine.MayPrecede(x, read, nil)) {
				whole = append(whole, partValue{x.Val, path, x})
			}
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(x); ok && path != "" && field.Name() == name {
				parts = append(parts, storedIn(x, rest, read)...)
			}
		case *ssa.MakeClosure:
			if captured := capturedAs(x, addr); captured != nil {
				whole = append(whole, storedIn(captured, path, read)...)
			}
		}
	}
	inOrder := func(stores ...*ssa.Store) bool {
		return !slices.ContainsFunc(stores, func(store *ssa.Store) bool { return store.Parent() != read.Parent() })
	}
	for _, value := range whole {
		if !slices.ContainsFunc(parts, func(part partValue) bool {
			return inOrder(part.store, value.store) && engine.Dominates(part.store, read) && !engine.MayPrecede(part.store, value.store, nil)
		}) {
			parts = append(parts, value)
		}
	}
	return parts
}

// capturedAs returns the name of the variable addr in the function literal of closure, or nil.
func capturedAs(closure *ssa.MakeClosure, addr ssa.Value) ssa.Value {
	i := slices.Index(closure.Bindings, addr)
	if fn, ok := closure.Fn.(*ssa.Function); ok && i >= 0 && i < len(fn.FreeVars) {
		return fn.FreeVars[i]
	}
	return nil
}

// effectOfCall returns what a call in fn does to the lock when it returns.
func (ds *deadlockState) effectOfCall(fn *ssa.Function, keys []engine.LockKey, call *ssa.CallCommon, depth int) lockEffect {
	if lock, name, op, isKnown, ok := lockCall(call); ok {
		if used, ok := lockBehind(lock, name, make(map[ssa.Value]bool)); !ok || !slices.Contains(keys, used) {
			return lockEffect{}
		}
		switch {
		case op.Try:
			return lockEffect{change: possiblyTakes, isTry: true}
		case op.Acquire:
			return lockEffect{change: takesLock}
		case isKnown:
			return lockEffect{change: releasesLock}
		}
		return lockEffect{change: freesLock}
	}
	callee := engine.Declared(call.StaticCallee())
	info := ds.r.sched.infos[callee]
	if info == nil || info.Opaque || info.Summary == nil {
		return lockEffect{}
	}
	var names []engine.LockKey
	for _, key := range keys {
		names = append(names, keysInCallee(fn, key, call, callee)...)
	}
	if len(names) == 0 {
		return lockEffect{}
	}
	slices.SortFunc(names, facts.CompareLockKeys) // f(a, b) and f(b, a) ask the same question
	names = slices.Compact(names)
	// The summary does not know that two names are one lock.
	isIn := func(list []facts.LockTransition) bool {
		return len(names) == 1 && slices.ContainsFunc(list, func(t facts.LockTransition) bool { return t.Lock == names[0] })
	}
	if isIn(info.Summary.Acquires) {
		return lockEffect{change: takesLock}
	}
	var effect lockEffect
	if depth < maxFreeHelpers {
		question := questionOf(callee, names, depth+1, false)
		known := false
		if effect, known = ds.search.calls[question]; !known {
			effect = ds.effectsOf(callee, names, depth+1).whole(callee)
			ds.search.calls[question] = effect
		}
	} else if sum := info.Summary; len(sum.Acquires) > 0 || len(sum.Uncertain) > 0 || sum.UnknownAcquired {
		effect.change = possiblyTakes
	}
	if effect.change == changesNothing && isIn(info.Summary.Releases) {
		effect.change = freesLock
	}
	return effect
}

// whole returns the effect of a complete run of fn. It is changesNothing if the lock state knows all the effects.
func (e *lockEffects) whole(fn *ssa.Function) lockEffect {
	if len(e.of) == 0 {
		return lockEffect{}
	}
	isNew, isSure := false, true
	givesBack := lockEffect{change: givesLockBack}
	for _, effect := range e.of {
		switch effect.change {
		case takesLock, releasesLock, possiblyTakes:
			continue
		case possiblyChanges:
			isSure = false
		case givesLockBack:
			givesBack.isCopy, givesBack.isOther = givesBack.isCopy || effect.isCopy, givesBack.isOther || effect.isOther
		}
		isNew = true
	}
	// ends tells how the runs from the state start return: with the lock, without it, and with a new mutex. The answer is not sure if a run
	// waits for the lock that it has: the call then does not return, and the deadlock is in fn.
	ends := func(start runState) (held, free, replaced, unsure bool) {
		unsure = !isSure
		e.walk(fn, start, func(instr ssa.Instruction, s runState) bool {
			if _, ok := instr.(*ssa.Return); ok {
				held, free, replaced, unsure = held || s.held, free || !s.held, replaced || s.replaced, unsure || s.waited
			} else if _, ok := instr.(*ssa.RunDefers); ok {
				unsure = unsure || slices.ContainsFunc(e.deferredAt(instr), func(e lockEffect) bool { return e.change == possiblyChanges })
			}
			return true
		})
		return held, free, replaced, unsure
	}
	canTake, free, _, unsure := ends(runState{})
	if canTake && !free && !unsure {
		return lockEffect{change: takesLock}
	}
	unchanged := lockEffect{}
	if canTake {
		unchanged.change = possiblyTakes
	}
	if !isNew {
		return unchanged
	}
	if e.givesBack && !givesBack.isCopy {
		if held, free, _, unsure := ends(runState{saved: true, replaced: true}); held && !free && !unsure {
			return givesBack
		}
	}
	switch held, free, replaced, unsure := ends(runState{held: true}); {
	case unsure || held && free:
		return lockEffect{change: possiblyChanges, canTake: canTake}
	case free && replaced:
		return lockEffect{change: replacesLock}
	case free:
		return lockEffect{change: freesLock}
	}
	return unchanged
}

// keysInCallee returns the names of the lock key of fn in the function that call calls.
func keysInCallee(fn *ssa.Function, key engine.LockKey, call *ssa.CallCommon, callee *ssa.Function) (keys []engine.LockKey) {
	if callee.Parent() != nil {
		if key.IsGlobal() || engine.Frame(callee) == engine.Frame(fn) {
			keys = append(keys, key)
		}
		return keys
	}
	if key.IsGlobal() {
		keys = append(keys, key)
	}
	for i := range callee.Params {
		arg, ok := lockset.CallArg(call, callee, i)
		if !ok {
			continue
		}
		place, ok := lockBehind(arg, "", make(map[ssa.Value]bool))
		if !ok {
			continue
		}
		if path, ok := key.Under(place); ok {
			keys = append(keys, engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: i, FieldPath: path})
		}
	}
	return keys
}

// lockCall returns the lock, the method, and the operation of a call of a lock method, also through an interface or a method value. isKnown is true for a
// method of a mutex, for which the lock state is correct.
func lockCall(call *ssa.CallCommon) (lock ssa.Value, name string, op engine.LockOp, isKnown, ok bool) {
	if call.IsInvoke() {
		op, ok = engine.LockOpOf(call.Method)
		return call.Value, call.Method.Name(), op, false, ok
	}
	callee := call.StaticCallee()
	if callee == nil {
		return nil, "", op, false, false
	}
	method, isFunc := callee.Object().(*types.Func)
	if !isFunc {
		return nil, "", op, false, false
	}
	args := call.Args
	if value, isClosure := call.Value.(*ssa.MakeClosure); isClosure { // unlock := l.Unlock
		args = value.Bindings
	}
	if len(args) == 0 {
		return nil, "", op, false, false
	}
	if types.IsInterface(args[0].Type()) {
		op, ok = engine.LockOpOf(method)
		return args[0], method.Name(), op, false, ok
	}
	op, ok = engine.MutexOpOf(method)
	return args[0], method.Name(), op, true, ok
}

// lockBehind is engine.ResolveLockKey for a value that can also be an interface. For an interface with an object that embeds a mutex, such as
// sync.Locker(s), it returns the name of the mutex. method is the method that the code calls, or "" if it is not known.
func lockBehind(v ssa.Value, method string, seen map[ssa.Value]bool) (engine.LockKey, bool) {
	if seen[v] {
		return engine.LockKey{}, false
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.MakeInterface:
		key, ok := engine.ResolveLockKey(x.X, x.Parent())
		return key.Append(embeddedMutex(x.X.Type(), method)), ok
	case *ssa.ChangeInterface:
		return lockBehind(x.X, method, seen)
	case *ssa.TypeAssert:
		if !x.CommaOk {
			return lockBehind(x.X, method, seen)
		}
	case *ssa.UnOp:
		if types.IsInterface(x.Type()) {
			if value, ok := engine.SoleValueAt(x); ok {
				return lockBehind(value, method, seen)
			}
		}
	case *ssa.Phi:
		if !types.IsInterface(x.Type()) {
			break
		}
		var key engine.LockKey
		for i, edge := range x.Edges {
			next, ok := lockBehind(edge, method, seen)
			if !ok || i > 0 && next != key {
				return engine.LockKey{}, false
			}
			key = next
		}
		return key, true
	}
	return engine.ResolveLockKey(v, v.Parent())
}

// embeddedMutex returns the field path of the embedded mutex that has the method of t, or "". A type can have its own method Unlock, which hides
// the one of the mutex. If the method is not known, Lock and Unlock must be methods of the same mutex.
func embeddedMutex(t types.Type, method string) string {
	if method == "" {
		path := embeddedMutex(t, "Unlock")
		if embeddedMutex(t, "Lock") != path {
			return ""
		}
		return path
	}
	found, index, _ := types.LookupFieldOrMethod(t, true, nil, method)
	if fn, ok := found.(*types.Func); !ok || !engine.IsMutexMethod(fn) {
		return ""
	}
	var path []string
	for _, i := range index[:len(index)-1] {
		owner, ok := engine.Deref(t).Underlying().(*types.Struct)
		if !ok {
			return ""
		}
		path = append(path, owner.Field(i).Name())
		t = owner.Field(i).Type()
	}
	return strings.Join(path, ".")
}
