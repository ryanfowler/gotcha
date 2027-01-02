package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file tells if a call can give an error, or none, for the values that its arguments and the state of the program can have. The search of
// failrun.go knows only the reasons outside of the program, and gives needs about the parameters. Here, the search goes into the called function
// with the values of this call, and also accepts an error that the function makes for them:
//
//	if port > 65535 {
//		return fmt.Errorf("%d is not a port", port)
//	}
//
// The search needs more time. Thus only a rule that has a finding, or a walk with an open step, asks for it.

// CouldFail reports whether some run gets to the call, and the call then gives an error.
func (r *Results) CouldFail(call *ssa.Call) bool {
	if conflict, runs := r.runTo(call); !runs || conflict != nil || r.noRunTo(call) != nil {
		return false
	}
	if r.CanGiveError(&call.Call) {
		return true
	}
	if r.failures.usuallySucceeds() || !givesError(call.Call.Signature()) {
		return false
	}
	s := r.sourcesFor(call.Parent())
	return s.possiblyFails(call) && !s.isRestricted(call) && s.passable(call).can == Possible
}

// SucceedsForAll reports whether some run of the call gives no error, whatever arguments the function around the call gets.
func (r *Results) SucceedsForAll(call *ssa.Call) bool {
	return r.failures.search(call.Parent(), false).canSucceed(&call.Call)
}

// CanBeNonNil reports whether some run gives v, an argument of the call at, a value that is not nil.
func (r *Results) CanBeNonNil(v ssa.Value, at ssa.CallInstruction) bool {
	s := r.sourcesFor(at.Parent())
	return s.valueOfHeld(held{v, at, s.calls}, []test{{op: token.NEQ}}).can == Possible
}

// Compares reports whether the comparison x op k has the result holds. k is nil for the constant nil.
func Compares(x *ssa.Const, op token.Token, k constant.Value, holds bool) bool {
	if !holds {
		op = negated[op]
	}
	return fits(x.Value, []test{{op: op, value: k}}) == Possible
}

// maxPossibleLevel is maxLevel for the questions of this file, which are rare.
const maxPossibleLevel = maxLevel + 2

// sourcesFor returns the sources for a run that starts with fn.
func (r *Results) sourcesFor(fn *ssa.Function) *sources {
	s := r.newSources()
	s.exact, s.level, s.calls = true, maxPossibleLevel, r.startOf(fn)
	s.now = s.calls
	return s
}

// inside returns new sources for a search in code that has the calls.
func (s *sources) inside(calls *stack) *sources {
	return &sources{r: s.r, active: make(map[asked]bool), exact: s.exact, now: calls, level: s.level, calls: calls, brief: s.brief, ofStore: s.ofStore, asker: s}
}

// possiblyFails reports whether the call can give an error, if no condition on the way to it tells something about its arguments or about the
// state that the function reads.
func (s *sources) possiblyFails(call *ssa.Call) bool { return s.ask(nil).callFails(call) }

// ask returns a view for a call after the branches with the results in passed, which have a relation to the call.
func (s *sources) ask(passed map[*ssa.If]bool) *view {
	w := s.r.failures.ask()
	w.sources, w.passed = s, passed
	return w
}

// isRestricted reports whether a condition from which a run gets to the call reads a state that the call also uses. A condition after the
// call does not count, because the first run of the call in a loop comes before it.
func (s *sources) isRestricted(call *ssa.Call) bool {
	origins := s.searchState().ofCall(call)
	leads := leading(call.Parent(), func(b *ssa.BasicBlock) bool { return b == call.Block() })
	return slices.ContainsFunc(call.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok || !slices.ContainsFunc(b.Succs, func(succ *ssa.BasicBlock) bool { return leads[succ.Index] }) || call.Block().Dominates(b) {
			return false
		}
		examined := s.stateOfCondition(branch.Cond)
		if yes := leads[b.Succs[0].Index]; yes != leads[b.Succs[1].Index] && s.isFree(call, branch.Cond, yes) {
			// isFree does not know the state of the functions that the call runs.
			known := s.originsOf(call)
			examined = slices.DeleteFunc(slices.Clone(examined), func(origin any) bool { return slices.Contains(known, origin) })
		}
		return share(examined, origins)
	})
}

// errorTest tells if the test of an error can have the given result. It knows only the errors of calls to different packages; see errorSides.
func (s *sources) errorTest(test errorTest, result bool) source {
	call := callOf(engine.LastValue(test.err))
	if !s.exact || !test.isNil || call == nil || s.isOwnCall(call) || s.isRestricted(call) {
		return give(Unclear)
	}
	for in := s.calls; in != nil && in.call != nil; in = in.up {
		if call, ok := in.call.(*ssa.Call); !ok || s.isRestricted(call) {
			return give(Unclear)
		}
	}
	w := s.ask(nil)
	if succeeds := result == (test.op == token.EQL); succeeds && s.isReadable(call) && w.callSucceeds(call) || !succeeds && w.callFails(call) {
		return give(Possible)
	}
	return give(Unclear)
}

// isReadable reports whether the text of the call can have each value, if the call reads a value from a text. A text such as "x"+name is
// possibly never a number.
func (s *sources) isReadable(call *ssa.Call) bool {
	text := argument(textOf(call.Call.StaticCallee()), call.Call.StaticCallee(), call.Call.Args)
	return text == nil || s.outside(text)
}

// stateOfCondition is originsOf for a condition. If it examines the error of a call, the result also has all the state that the call uses.
func (s *sources) stateOfCondition(cond ssa.Value) []any {
	return s.searchState().ofCondition(cond)
}

// stateSearch finds the state that decides something. The state of a call can depend on itself, if the code then changes the variable:
//
//	if err := app.Commit(); err != nil {
//		return err
//	}
//	app = open() // app.Commit can also be a method of this object, in a function literal
//
// Thus the search examines each call only one time, and the sum of all the parts is complete.
type stateSearch struct {
	*sources
	seen    map[*ssa.Call]bool
	skipped int // the number of calls that were seen before
}

func (s *sources) searchState() *stateSearch {
	return &stateSearch{sources: s, seen: make(map[*ssa.Call]bool)}
}

func (s *stateSearch) ofCondition(cond ssa.Value) []any {
	peeled, _ := engine.PeelNot(cond, true)
	if test, ok := errorTestOf(peeled); ok {
		if call := callOf(engine.LastValue(test.err)); call != nil {
			return s.ofCall(call)
		}
	}
	state := s.originsOf(cond)
	for _, v := range copiedTo(cond) {
		state = append(slices.Clip(state), s.originsOf(v)...)
	}
	// The function possibly gives a place its value, and then examines both.
	for _, origin := range state {
		for _, store := range s.r.uses().stores[origin] {
			if parent, ok := cond.(ssa.Instruction); ok && store.Parent() == parent.Parent() {
				state = append(slices.Clip(state), s.originsOf(store.Val)...)
			}
		}
	}
	return state
}

// copiedTo returns the structs that the function copies to the local variables whose fields v reads.
func copiedTo(v ssa.Value) []ssa.Value {
	var copies []ssa.Value
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if seen[v] || len(seen) > maxValues {
			return
		}
		seen[v] = true
		if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
			if local := localOf(load.X); local != nil {
				for _, ref := range *local.Referrers() {
					if store, ok := ref.(*ssa.Store); ok && store.Addr == ssa.Value(local) {
						copies = append(copies, store.Val)
					}
				}
				return
			}
		}
		for _, operand := range operandsOf(v) {
			visit(operand)
		}
	}
	visit(v)
	return copies
}

// ofCall returns the state that decides the result of the call: the arguments, the places that the called functions read, and the conditions
// that select the function in a field or a variable.
func (s *stateSearch) ofCall(call *ssa.Call) []any {
	if known, ok := s.r.states.Load(call); ok {
		return known.([]any)
	}
	if s.seen[call] {
		s.skipped++
		return nil
	}
	s.seen[call] = true
	isFirst, skipped := len(s.seen) == 1, s.skipped
	state := slices.Clone(s.originsOf(call))
	add := func(origins []any) {
		for _, origin := range origins {
			if !slices.Contains(state, origin) {
				state = append(state, origin)
			}
		}
	}
	seen := make(map[*ssa.Function]bool)
	var enter func(call *ssa.Call, depth int)
	enter = func(call *ssa.Call, depth int) {
		for _, callee := range s.calleesOf(call) {
			if seen[callee] || depth >= maxStack {
				continue
			}
			seen[callee] = true
			for _, b := range callee.Blocks {
				for _, instr := range b.Instrs {
					switch x := instr.(type) {
					case *ssa.UnOp:
						if place := loadedPlace(x); place != nil {
							add([]any{place})
						}
					case *ssa.Call:
						enter(x, depth+1)
					}
				}
			}
		}
	}
	enter(call, 0)
	for _, p := range s.r.partsIn(call.Call.Value) {
		for _, chosen := range p.through {
			for _, store := range chosen.stores {
				add(s.selectors(store, chosen.load))
			}
		}
	}
	if isFirst || s.skipped == skipped { // without the parts that the search skipped, the state is not complete
		s.r.states.Store(call, state)
	}
	return state
}

// selectors returns the state that decides if a run that gets to the load does the store. For a store in a called function, this includes the
// arguments of the call.
func (s *stateSearch) selectors(store storeTo, load ssa.Instruction) []any {
	var state []any
	always := make(map[*ssa.If]bool)
	engine.Conditions(load, func(branch *ssa.If, _ bool) { always[branch] = true })
	add := func(instr ssa.Instruction) {
		engine.Conditions(instr, func(branch *ssa.If, _ bool) {
			if !always[branch] {
				state = append(state, s.ofCondition(branch.Cond)...)
			}
		})
	}
	add(store.store)
	for _, call := range store.calls {
		add(call)
		for _, arg := range call.Call.Args {
			state = append(state, s.originsOf(arg)...)
		}
	}
	return state
}

// callFails is canFail for a view that knows the sources of the values of the call. A walk asks again for the same call in each of its states,
// thus the view keeps the answer. It does not depend on the way: the view always has the same calls, the same depth, and the same limits.
func (w *view) callFails(call *ssa.Call) bool {
	if w.sources == nil {
		return w.canFail(&call.Call)
	}
	fails, ok := w.failing[call]
	if !ok {
		fails = w.findsFailure(call)
		if w.failing == nil {
			w.failing = make(map[*ssa.Call]bool)
		}
		w.failing[call] = fails
	}
	return fails
}

// findsFailure is callFails for a call that the view does not know.
func (w *view) findsFailure(call *ssa.Call) bool {
	defer func(before *ssa.Call) { w.at = before }(w.at)
	w.at = call
	if w.canFail(&call.Call) {
		return true
	}
	if !givesError(call.Call.Signature()) {
		return false
	}
	return len(w.passed) == 0 && w.enters(call, func(s *runs) bool {
		// After a panic, a function that recovers gives no error.
		return (s.fn.Recover == nil || !engine.Recovers(s.fn)) && s.findFailure()
	}) || w.isPart(call.Call.Value, func(v ssa.Value) bool {
		if call.Call.IsInvoke() {
			return w.fails(v, "", call.Call.Method.Name())
		}
		return w.functionFails(v) || w.f.r.AlwaysFails(engine.FuncValue(v))
	})
}

// callSucceeds is canSucceed for a view that knows the sources of the values of the call.
func (w *view) callSucceeds(call *ssa.Call) bool {
	if w.canSucceed(&call.Call) {
		return true
	}
	if w.sources == nil {
		return false
	}
	return len(w.passed) == 0 && w.enters(call, func(s *runs) bool {
		if !w.f.successOf(s.fn).possible {
			return false
		}
		s.succeeds = true
		return s.reach(Place{s.fn.Blocks[0], 0}, before{}, nil, true)
	}) || w.isPart(call.Call.Value, func(v ssa.Value) bool {
		method := ""
		if call.Call.IsInvoke() {
			method = call.Call.Method.Name()
		}
		return !isNilCallee(v) && w.valueSucceeds(v, method, call.Call.Args)
	})
}

// enters reports whether search finds a run in each function of the package that the call can run.
func (w *view) enters(call *ssa.Call, search func(s *runs) bool) bool {
	if w.depth >= maxObjectDepth || slices.ContainsFunc(w.f.r.inField(call.Call.Value), isNilCallee) {
		return false // the function of the view possibly has no function in the field
	}
	callees := w.sources.calleesOf(call)
	return len(callees) > 0 && every(callees, func(callee *ssa.Function) bool {
		calls, ok := w.sources.enter(call, callee)
		if !ok {
			return false
		}
		inner := &view{f: w.f, fn: callee, depth: w.depth + 1, exact: w.exact && w.depth < maxExactDepth, allows: func(need facts.FailureNeed) bool {
			arg := argument(need.Param, callee, call.Call.Args)
			return arg != nil && w.fulfils(arg, need)
		}}
		inner.sources = w.sources.inside(calls)
		s := &runs{view: inner, fn: callee, memory: w.f.r.memoryOf(callee, innerSearch), places: new(int)}
		defer w.f.r.keepMemory(s.memory)
		return search(s)
	})
}

// isPart reports whether v, a field or a variable of the function, can have a value for which holds is true: some run does the stores that
// give it this value, and no store that replaces it.
func (w *view) isPart(v ssa.Value, holds func(ssa.Value) bool) bool {
	return slices.ContainsFunc(w.f.r.partsIn(v), func(p part) bool {
		if len(w.passed) > 0 && len(p.through) != 1 {
			// The branches possibly tell about a different store.
			p.through = slices.DeleteFunc(slices.Clone(p.through), func(c selection) bool { return len(c.stores) == 1 })
		}
		// Two loads can have more than one value, and the conditions for these values possibly exclude each other.
		choices := 0
		for _, chosen := range p.through {
			if len(chosen.stores) > 1 {
				choices++
			}
		}
		return choices <= 1 && every(p.through, w.isSelected) && holds(p.v)
	})
}

// isSelected reports whether some run does the store of c, and then loads its value.
func (w *view) isSelected(c selection) bool {
	return c.in == nil && w.sources.gives(c, c.load, w.passed)
}

// gives reports whether some run does the store of c, and then gets to the instruction load with its value. passed has the results of branches
// before load that have a relation to it.
func (s *sources) gives(c selection, load ssa.Instruction, passed map[*ssa.If]bool) bool {
	if s.isGiving(load) {
		return false
	}
	if !s.runsStore(c.store) {
		return false
	}
	// A related branch before the load must select one of the stores, and not decide something else.
	explained := make(map[*ssa.If]bool)
	excludes := func(store storeTo) bool {
		excluded := false
		engine.Conditions(store.at, func(branch *ssa.If, holds bool) {
			if result, ok := passed[branch]; ok {
				explained[branch] = true
				excluded = excluded || result != holds
			}
		})
		return excluded
	}
	if excludes(c.store) {
		return false
	}
	var others []storeTo
	for _, other := range c.stores {
		if !excludes(other) && other.store != c.store.store && comesBefore(other.at, load) && (other.at == c.store.at || comesBefore(c.store.at, other.at)) {
			others = append(others, other)
		}
	}
	if len(explained) < len(passed) {
		return false
	}
	switch len(others) {
	case 0:
		return true
	case 1:
		inner := s.inside(s.calls)
		inner.giving = load
		return others[0].at != c.store.at && !share(s.searchState().selectors(c.store, load), s.searchState().selectors(others[0], load)) && inner.avoids(c.store.at, others[0], load)
	}
	return false
}

// isGiving reports whether the search is part of a search for the store that gives the value of load. In a loop, the way to the load can go through
// the same load. An answer for it would need the same search again, and the number of searches would double with each iteration.
func (s *sources) isGiving(load ssa.Instruction) bool {
	outer := s
	for outer != nil && outer.giving != load {
		outer = outer.asker
	}
	if outer == nil {
		return false
	}
	for inner := s; inner != outer.asker; inner = inner.asker {
		inner.cycle = true // the memory must not keep an answer that depends on the outer search
	}
	s.setLow()
	return true
}

// runsStore reports whether a run does the store.
func (s *sources) runsStore(store storeTo) bool {
	at := s
	for _, call := range store.calls {
		if at.passable(call).can != Possible {
			return false
		}
		calls, ok := at.enter(call, engine.FuncValue(call.Call.Value))
		if !ok {
			return false
		}
		at = at.inside(calls)
	}
	return at.passable(store.store).can == Possible
}

// avoids reports whether a run gets from the instruction from to the instruction to of the same function, and does not do the store.
func (s *sources) avoids(from ssa.Instruction, store storeTo, to ssa.Instruction) bool {
	isTo := func(instr ssa.Instruction) bool { return instr == to }
	if s.hasWay(After(from), isTo, func(instr ssa.Instruction) bool { return instr == store.at }) {
		return true
	}
	if len(store.calls) != 1 || !s.hasWay(After(from), isTo, nil) {
		return false
	}
	callee := engine.FuncValue(store.calls[0].Call.Value)
	calls, ok := s.enter(store.calls[0], callee)
	return ok && s.inside(calls).hasWay(Place{callee.Blocks[0], 0}, isReturn, func(instr ssa.Instruction) bool { return instr == store.store })
}

// hasWay reports whether a run surely gets from start to an instruction for which end is true, and not to one for which stop is true.
func (s *sources) hasWay(start Place, end, stop func(ssa.Instruction) bool) bool {
	if s.level <= 0 {
		s.setLow()
		return false
	}
	inner := s.inside(s.calls)
	inner.level--
	found, limited := walkOnce(s.r, Way{Start: start, sources: inner}, struct{}{}, Steps[struct{}]{
		Visit: func(instr ssa.Instruction, at struct{}) (struct{}, Verdict) {
			switch {
			case end(instr):
				return at, Occurs
			case stop != nil && stop(instr):
				return at, Prevented
			}
			return at, Continues
		},
	})
	return found != nil && !limited && found.Open == nil
}

// isPossible reports whether the argument v can fulfil the condition need, which the usual search does not know. at is the call that gets v.
func (s *sources) isPossible(v ssa.Value, need facts.FailureNeed, at ssa.Instruction) bool {
	if need.Field != "" {
		return false
	}
	switch need.Kind {
	case facts.NeedsData:
		return s.isFreeText(v, at, make(map[ssa.Value]bool))
	case facts.NeedsEqual, facts.NeedsOther:
		value, ok := constantOf(need.Value)
		op := token.EQL
		if need.Kind == facts.NeedsOther {
			op = token.NEQ
		}
		return ok && s.valueOfHeld(held{v, at, s.calls}, []test{{op: op, value: value}}).can == Possible
	}
	return false
}

// constantOf returns the constant with the text of a need. It is nil for the constant nil.
func constantOf(text string) (value constant.Value, ok bool) {
	switch text {
	case noValue:
		return nil, true
	case "true", "false":
		return constant.MakeBool(text == "true"), true
	}
	if value, err := strconv.Unquote(text); err == nil {
		return constant.MakeString(value), true
	}
	value = constant.MakeFromLiteral(text, token.INT, 0)
	return value, value.Kind() == constant.Int
}

// isFreeText reports whether something outside of the program selects the text v, or a part of it, and no condition before the instruction at
// tells more about it than that it is not equal to a constant. Then, it can be a text that a reader does not accept.
func (s *sources) isFreeText(v ssa.Value, at ssa.Instruction, seen map[ssa.Value]bool) bool {
	if seen[v] || len(seen) > maxDepth || isRequest(v.Type()) || s.isExamined(v, at) || isWritten(v, at) {
		return false
	}
	seen[v] = true
	is := func(v ssa.Value) bool { return s.isFreeText(v, at, seen) }
	switch x := v.(type) {
	case *ssa.Convert:
		return is(x.X)
	case *ssa.ChangeType:
		return is(x.X)
	case *ssa.BinOp:
		return x.Op == token.ADD && (is(x.X) || is(x.Y))
	case *ssa.Slice:
		return is(x.X)
	case *ssa.Call:
		if engine.SSAFuncIs(x.Call.StaticCallee(), "strings.TrimSpace", "strings.Split", "strings.Fields") {
			return is(x.Call.Args[0])
		}
	case *ssa.Parameter:
		if arg, up, ok := s.argument(x); ok {
			return arg != nil && s.inside(up).isFreeText(arg, s.calls.call, seen)
		}
	case *ssa.UnOp:
		if x.Op != token.MUL {
			break
		}
		switch addr := x.X.(type) {
		case *ssa.IndexAddr:
			return is(addr.X)
		case *ssa.FieldAddr:
			if key, ok := engine.ResolveFieldKey(addr); ok && !s.setsOutside(key, x) && !s.r.uses().given[key] && !s.r.uses().isDecoded(key) {
				return slices.ContainsFunc(s.r.uses().stores[key], func(store *ssa.Store) bool {
					inner := s.r.sourcesFor(store.Parent())
					if inner.ofStore = true; s.ofStore {
						// The conditions around the store can be about the same field: only the first of these searches has its own level.
						inner.level, inner.asker = s.level, s
					}
					return inner.isFreeText(store.Val, store, seen) && inner.passable(store).can == Possible
				})
			}
		}
	}
	return s.outside(v)
}

// isWritten reports whether some code before the instruction at possibly changes an element of the list v.
func isWritten(v ssa.Value, at ssa.Instruction) bool {
	if _, isList := v.Type().Underlying().(*types.Slice); !isList || v.Referrers() == nil {
		return false
	}
	writes := func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.IndexAddr:
			return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool { return !engine.OnlyLoads(ref) })
		case *ssa.Call:
			builtin, ok := x.Call.Value.(*ssa.Builtin)
			return !ok || builtin.Name() != "len"
		case *ssa.Convert, *ssa.Range, *ssa.BinOp, *ssa.DebugRef:
			return false
		}
		return true
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		// A different load of the variable gives the same list.
		switch addr := load.X.(type) {
		case *ssa.Alloc:
			return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
				other, isLoad := ref.(*ssa.UnOp)
				if _, isStore := ref.(*ssa.Store); isStore {
					return false
				}
				return !isLoad || slices.ContainsFunc(*other.Referrers(), func(ref ssa.Instruction) bool { return ref != at && comesBefore(ref, at) && writes(ref) })
			})
		case *ssa.FreeVar:
			return true
		}
	}
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool { return ref != at && comesBefore(ref, at) && writes(ref) })
}

// isExamined reports whether a condition before the instruction at tells something about the text v.
func (s *sources) isExamined(v ssa.Value, at ssa.Instruction) bool {
	origins := s.originsOf(v)
	leads := leading(at.Parent(), func(b *ssa.BasicBlock) bool { return b == at.Block() })
	return slices.ContainsFunc(at.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok || !slices.ContainsFunc(b.Succs, func(succ *ssa.BasicBlock) bool { return leads[succ.Index] }) || !share(s.originsOf(branch.Cond), origins) {
			return false
		}
		cond, isTrue := engine.PeelNot(branch.Cond, true)
		if _, list := iterationOf(cond); list != nil {
			return false
		}
		_, want, ok := testOf(cond, true)
		if !ok || len(want) != 1 || want[0].op != token.EQL && want[0].op != token.NEQ {
			return true
		}
		// The run must be able to take the step for a text that is not equal to the constant.
		other := 0
		if isTrue == (want[0].op == token.EQL) {
			other = 1
		}
		return !leads[b.Succs[other].Index]
	})
}

// neverStep returns the step after the branch that no run takes, or -1: the package settles the condition, or the step needs a success of a
// call that always fails:
//
//	func check(name string) error { return errNotSupported }
func (r *Results) neverStep(branch *ssa.If) int {
	if never := r.fullBranchOf(branch).never; never >= 0 || !r.failures.isComplete() {
		return never
	}
	never, ok := r.steps.Load(branch)
	if !ok {
		never = -1
		if test, isFirst, ok := nilTest(branch); ok && r.failures.search(branch.Parent(), true).neverNilAt(test.err, step{block: branch.Block()}) {
			if never = 1; isFirst {
				never = 0
			}
		}
		r.steps.Store(branch, never)
	}
	return never.(int)
}

// failsInEachRun reports whether the function gives an error in each run, because its conditions exclude each run to the other return statements.
// AlwaysFails does not know the conditions:
//
//	if name == "" {
//		return errNoName
//	}
//	if name != "" {
//		return errNotSupported
//	}
//	return nil
func (r *Results) failsInEachRun(fn *ssa.Function) bool {
	if len(fn.Blocks) == 0 || !givesError(fn.Signature) || r.hasOtherFiles() {
		return false
	}
	fails, ok := r.failing.Load(fn)
	if !ok {
		s := r.failures.search(fn, true)
		s.memory = r.memoryOf(fn, innerSearch)
		fails = s.neverNil()
		r.keepMemory(s.memory)
		r.failing.Store(fn, fails)
	}
	return fails.(bool)
}

// hasOtherFiles reports whether the package has files that this build ignores, such as those for a different platform. They can have a
// different body for a function.
func (r *Results) hasOtherFiles() bool {
	return slices.ContainsFunc(r.pass.IgnoredFiles, func(path string) bool { return !strings.HasSuffix(path, "_test.go") })
}

// examinesAgain reports whether one of the earlier branches examined a result of the call whose error the branch tests. The two answers can
// depend on each other. The way itself knows if an error is nil.
func examinesAgain(branch *ssa.If, passed map[*ssa.If]bool) bool {
	cond, _ := engine.PeelNot(branch.Cond, true)
	test, ok := errorTestOf(cond)
	if !ok {
		return len(passed) > 0
	}
	err := engine.LastValue(test.err)
	call := callOf(err)
	for earlier := range passed {
		cond, _ := engine.PeelNot(earlier.Cond, true)
		if other, ok := errorTestOf(cond); ok && other.isNil && engine.LastValue(other.err) == err {
			continue
		}
		if call == nil || dependsOn(cond, call) {
			return true
		}
	}
	return false
}

// dependsOn reports whether the code of the function calculates v from the call.
func dependsOn(v ssa.Value, call *ssa.Call) bool {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if v == ssa.Value(call) || seen[v] || len(seen) > maxValues {
			return v == ssa.Value(call)
		}
		seen[v] = true
		if last := engine.LastValue(v); last != v && visit(last) {
			return true
		}
		switch x := v.(type) {
		case *ssa.Phi:
			return slices.ContainsFunc(x.Edges, visit) || slices.ContainsFunc(x.Block().Preds, func(b *ssa.BasicBlock) bool {
				branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
				return ok && visit(branch.Cond)
			})
		case *ssa.Alloc:
			return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				store, ok := ref.(*ssa.Store)
				return ok && visit(store.Val)
			})
		}
		return slices.ContainsFunc(operandsOf(v), visit)
	}
	return visit(v)
}

// startsLoop tells if some run gets to the first iteration of the loop with the branch. iteration is the
// step that starts an iteration. passed has the earlier results of the way.
func (s *sources) startsLoop(p *relations, branch *ssa.If, iteration int, passed string) Possibility {
	earlier := p.earlier(passed, branch)
	cond, isTrue := engine.PeelNot(branch.Cond, true)
	if _, list := iterationOf(cond); list != nil {
		return s.lengthAfter(p, list, token.GTR, earlier).can
	}
	if text := textOfLoop(cond); text != nil {
		known, ok := s.after(p, text, earlier)
		if !ok {
			return Unclear
		}
		return s.value(text, append(known, test{op: token.NEQ, value: constant.MakeString("")})).can
	}
	holds := isTrue == (iteration == 0)
	if x, ok := cond.(*ssa.BinOp); ok {
		b := branch.Block()
		if phi, ok := x.Y.(*ssa.Phi); isPhiOf(x.X, b) || ok && isPhiOf(phi, b) && isChanged(phi) {
			compared := *x
			if compared.X, compared.Y = beforeLoop(x.X, b), beforeLoop(x.Y, b); compared.X == nil || compared.Y == nil {
				return Unclear
			}
			v, want, ok := testOf(&compared, holds)
			if !ok {
				return Unclear
			}
			known, ok := s.after(p, v, earlier)
			switch {
			case !ok:
				return Unclear
			case implies(numbersOf(v.Type()), known, want):
				return Possible
			}
			return s.value(v, append(known, want...)).can
		}
	}
	return s.condition(p, cond, holds, earlier).can
}

// neverStarts returns the step to the first iteration of the loop with the branch, and reports whether no run takes it.
func (s *sources) neverStarts(p *relations, branch *ssa.If) (step int, never bool) {
	// A range statement that always leaves in its first iteration has no way back to its condition, thus loopStep does not know it.
	if _, list := iterationOf(branch.Cond); list == nil && textOfLoop(branch.Cond) == nil && branch.Block().Succs[0].Comment != "rangeint.body" {
		isLoop := false
		if step, isLoop = s.r.loopStep(branch); !isLoop {
			return 0, false
		}
	}
	starts := s.startsLoop(p, branch, step, "")
	return step, starts == Impossible
}

// textOfLoop returns the text for the condition of a statement such as for range text, or nil.
func textOfLoop(cond ssa.Value) ssa.Value {
	if x, ok := cond.(*ssa.Extract); ok && x.Index == 0 {
		if next, ok := x.Tuple.(*ssa.Next); ok && next.IsString {
			return next.Iter.(*ssa.Range).X
		}
	}
	return nil
}

// lengthAfter tells if the length of the list can have the relation op to 0 after the earlier branches of the way.
func (s *sources) lengthAfter(p *relations, list ssa.Value, op token.Token, earlier string) source {
	var known []test
	for _, e := range p.results(earlier) {
		other, tests, ok := testOf(e.cond, e.holds)
		if !ok {
			return give(Unclear)
		}
		size, _ := other.(*ssa.Call)
		switch {
		case size != nil && isLength(size) && sameExpression(size.Call.Args[0], list):
			known = append(known, tests...)
		case sameExpression(other, list): // the comparison with nil
			if tests[0].op == token.EQL {
				known = append(known, test{op: token.EQL, value: constant.MakeInt64(0)})
			}
		case s.areSeparate(other, list):
		case !s.isSibling(other, list, tests):
			return give(Unclear)
		}
	}
	want := []test{{op: op, value: constant.MakeInt64(0)}}
	if implies(numbers{{0, math.MaxInt64}}, known, want) {
		return give(Possible) // the run got here
	}
	return s.length(list, append(known, want...))
}

// implies reports whether each of the numbers that fulfills the tests known also fulfills want, and there is one.
func implies(nums numbers, known, want []test) bool {
	if len(known) == 0 {
		return false
	}
	wanted := allNumbers
	for i, t := range slices.Concat(known, want) {
		if t.value == nil {
			return false
		}
		n, exact := constant.Int64Val(constant.ToInt(t.value))
		if !exact || n == math.MaxInt64 {
			return false
		}
		if i < len(known) {
			nums = nums.and(numbersFor(t.op, n))
		} else {
			wanted = wanted.and(numbersFor(t.op, n))
		}
	}
	return len(nums) > 0 && len(nums.and(wanted.others())) == 0
}

func isPhiOf(v ssa.Value, b *ssa.BasicBlock) bool {
	phi, ok := v.(*ssa.Phi)
	return ok && phi.Block() == b
}

// beforeLoop returns the value of v at the first condition of the loop with the first block b. It is v itself if no iteration changes v, and nil
// if the value is not known.
func beforeLoop(v ssa.Value, b *ssa.BasicBlock) ssa.Value {
	if !isPhiOf(v, b) {
		return v
	}
	phi := v.(*ssa.Phi)
	if first := firstValue(phi); first != nil {
		return first
	}
	for i, pred := range b.Preds {
		if b.Dominates(pred) && phi.Edges[i] != v {
			return nil
		}
	}
	return v
}

// firstValue returns the value that the counter of a loop has before the first iteration. It is nil if a condition before the loop selects it.
func firstValue(counter *ssa.Phi) ssa.Value {
	var first ssa.Value
	for i, pred := range counter.Block().Preds {
		if v := counter.Edges[i]; !counter.Block().Dominates(pred) {
			if first != nil && first != v && !sameConstant(first, v) {
				return nil
			}
			first = v
		}
	}
	return first
}

// sidesOf adds the results that the test of an error in the branch can have to those that the usual search knows; see Results.errorSides.
func (s *sources) sidesOf(d *draft, branch *ssa.If, q question, passed map[*ssa.If]bool) (can [2]Possibility, isError bool) {
	fails, other, otherStep, isError := s.r.errorSides(d, branch, q)
	can = [2]Possibility{Unclear, Unclear}
	if _, isNever := s.r.failureStep(branch); isError && (isNever || examinesAgain(branch, passed)) {
		return can, true
	}
	if key := d.terms[q.about].key; isError && q.ask == asksNil && key.op == opValue && d.isFree(q) {
		if call := callOf(key.v); call != nil {
			w := s.ask(passed)
			if d.isExaminedBefore(&call.Call) {
				w.knows = d.knowsArgument
			}
			other = other || w.callSucceeds(call)
			if b := branch.Block(); !other || engine.PassedCheck(b, b.Succs[otherStep]) == nil {
				fails = fails || w.callFails(call) // if a failure only ends the run, the way needs no proof of it
			}
		}
	}
	if other {
		can[otherStep] = Possible
	}
	if fails {
		can[1-otherStep] = Possible
	}
	return can, isError
}
