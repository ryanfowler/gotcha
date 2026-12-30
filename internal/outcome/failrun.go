package outcome

import (
	"encoding/binary"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file finds the ways to a failure of one function: the search for a run that gets to a return statement with an error.

// updateWays looks for ways to a failure of fn, and reports whether it found a new one.
func (f *failures) updateWays(fn *ssa.Function) bool {
	old := f.ways[fn]
	if len(old) > 0 && len(old[0].Needs) == 0 || len(old) >= maxFailureWays {
		return false
	}
	if engine.SSAFuncIs(fn, "(*net.Resolver).lookupHost", "(*net.Resolver).lookupIPAddr") {
		// These functions ask name servers. Their code keeps the errors in a variable until all the servers failed.
		f.ways[fn] = []facts.FailureWay{{Needs: []facts.FailureNeed{{Kind: facts.NeedsUnknown, Param: len(fn.Params) - 1}}}}
		return len(old) == 0
	}
	if engine.SSAFuncIs(fn, "(*net/http.Client).do") {
		// The answer of a server can also lead to an error, but these data come only through the transport.
		f.ways[fn] = []facts.FailureWay{{Needs: []facts.FailureNeed{{Kind: facts.NeedsFailure, Field: "Transport", Method: "RoundTrip"}}}}
		return len(old) == 0
	}
	if i := textOf(fn); i >= 0 {
		f.ways[fn] = []facts.FailureWay{{Needs: []facts.FailureNeed{{Kind: facts.NeedsData, Param: i}}}}
		return len(old) == 0
	}
	// The first runs accept each condition, and thus find those that can be necessary.
	var all []facts.FailureNeed
	s := &runs{view: &view{f: f, fn: fn, outer: true}, fn: fn}
	s.allows = func(need facts.FailureNeed) bool {
		if !slices.Contains(all, need) {
			all = append(all, need)
		}
		return true
	}
	if !s.hasFailure() {
		return false
	}
	type search struct {
		needs []facts.FailureNeed
		can   bool
	}
	var searches []search
	first := s
	find := func(needs []facts.FailureNeed, way func(s *runs) bool) bool {
		s := &runs{view: &view{f: f, fn: fn, outer: true, wider: first.known}, fn: fn, needs: needs, answers: first.shared()}
		s.allows = s.has
		return way(s)
	}
	works := func(needs []facts.FailureNeed) bool {
		for _, old := range searches {
			if slices.Equal(needs, old.needs) {
				return old.can
			}
		}
		if len(searches) >= maxFailureSearches {
			return false
		}
		can := find(needs, (*runs).findFailure)
		searches = append(searches, search{needs, can})
		return can
	}
	// isPossible reports whether the conditions on the way do not exclude each other.
	isPossible := func(needs []facts.FailureNeed) bool { return find(needs, (*runs).isPossible) }
	if works(nil) && isPossible(nil) {
		f.ways[fn] = []facts.FailureWay{{}}
		return true
	}
	// This search does not stop at a failure. The calls after it can have other conditions.
	s.reach(Place{fn.Blocks[0], 0}, before{}, func(instr ssa.Instruction, at before) bool {
		s.leadsToError(instr, at)
		return false
	}, true)
	if !s.outside && len(s.nonNil) == 0 || len(all) > maxFailureNeeds {
		return false
	}
	ways := slices.Clone(old)
	try := func(choice []facts.FailureNeed) {
		if len(ways) >= maxFailureWays || !works(choice) {
			return
		}
		needs := necessary(choice, works)
		if isPossible(needs) && !slices.ContainsFunc(ways, func(way facts.FailureWay) bool {
			return every(way.Needs, func(need facts.FailureNeed) bool { return slices.Contains(needs, need) })
		}) {
			ways = append(ways, facts.FailureWay{Needs: needs})
		}
	}
	for _, choice := range choices(all) {
		if !works(choice) {
			continue
		}
		// One stream or text from outside of the program is often sufficient.
		var streams, others []facts.FailureNeed
		for _, need := range choice {
			if need.Kind == facts.NeedsFailure || need.Kind == facts.NeedsData {
				streams = append(streams, need)
			} else {
				others = append(others, need)
			}
		}
		if len(streams) > 1 {
			for _, one := range streams {
				try(append(slices.Clone(others), one))
			}
		}
		try(choice)
	}
	if len(ways) == len(old) {
		return false
	}
	f.ways[fn] = ways
	return true
}

// relation tells if the conditions of a function can exclude each other.
type relation int

const (
	separate relation = iota // each condition examines a different value
	related
	tooMany // the function has too many different ways for a search that knows the conditions
)

// conditionsOf tells if two conditions of fn examine the same value, or if one of them can tell something about the other one. The usual
// counter of a loop does not count.
func (f *failures) conditionsOf(fn *ssa.Function) relation {
	if known, ok := f.conditions.Load(fn); ok {
		return known.(relation)
	}
	found := separate
	if !f.r.standard() && hasRelated(fn) {
		found = related
	}
	f.conditions.Store(fn, found)
	return found
}

func hasRelated(fn *ssa.Function) bool {
	seen := make(map[ssa.Value]bool)
	for _, b := range fn.Blocks {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		for _, leaf := range leavesOf(branch.Cond) {
			isSame := seen[leaf]
			switch x := leaf.(type) {
			case *ssa.Phi:
				isSame = !isChanged(x)
			case *ssa.UnOp:
				_, isVariable := variableOf(x)
				isSame = isSame || isVariable || statusOf(x) != nil
			}
			if isSame {
				return true
			}
			seen[leaf] = true
		}
	}
	return false
}

// necessary returns needs without those that works does not need. It first tries to remove many of them in one step.
func necessary(needs []facts.FailureNeed, works func([]facts.FailureNeed) bool) []facts.FailureNeed {
	for end, size := len(needs), len(needs); end > 0; {
		size = min(size, end)
		if fewer := slices.Delete(slices.Clone(needs), end-size, end); works(fewer) {
			needs, end = fewer, end-size
			size *= 2
		} else if size > 1 {
			size /= 2
		} else {
			end-- // this one is necessary
		}
	}
	return needs
}

// choices returns the sets of the conditions that can be true at the same time: a parameter is equal to one constant, or to none.
func choices(all []facts.FailureNeed) [][]facts.FailureNeed {
	var free, values []facts.FailureNeed
	for _, need := range all {
		equal := need
		equal.Kind = facts.NeedsEqual
		if need.Kind == facts.NeedsEqual || need.Kind == facts.NeedsOther && slices.Contains(all, equal) {
			values = append(values, need)
		} else {
			free = append(free, need)
		}
	}
	sets := [][]facts.FailureNeed{free}
	for len(values) > 0 {
		param := values[0].Param
		var options [][]facts.FailureNeed
		var none []facts.FailureNeed // for a bool, no argument fulfils this
		values = slices.DeleteFunc(slices.Clone(values), func(need facts.FailureNeed) bool {
			if need.Param != param {
				return false
			}
			if need.Kind == facts.NeedsEqual {
				options = append(options, []facts.FailureNeed{need})
			}
			if need.Kind = facts.NeedsOther; !slices.Contains(none, need) {
				none = append(none, need)
			}
			return true
		})
		var next [][]facts.FailureNeed
		for _, option := range append(options, none) {
			for _, set := range sets {
				if len(next) < maxFailureChoice {
					next = append(next, append(slices.Clone(set), option...))
				}
			}
		}
		sets = next
	}
	return sets
}

// updateAlways looks for the fact that fn never gives a nil error, and reports whether it is new.
func (f *failures) updateAlways(fn *ssa.Function) bool {
	old := f.always[fn]
	if old != nil && old.ForAll() {
		return false
	}
	isLocal := f.r.hasOtherFiles() || engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || call.Call.StaticCallee() == nil {
			return false
		}
		always := f.alwaysOf(call.Call.StaticCallee())
		return always != nil && always.OnThisPlatform
	})
	never := func(nonNil ...ssa.Value) bool {
		s := f.search(fn, false)
		s.nonNil = nonNil
		return s.neverNil()
	}
	// Go documents this for each listener. The code has an exception for a server of the package golang.org/x/net/http2.
	if engine.SSAFuncIs(fn, "(*net/http.Server).Serve", "(*net/http.Server).ServeTLS") || never() {
		f.always[fn] = &facts.AlwaysFails{OnThisPlatform: isLocal}
		return true
	}
	var params []int
	for i, p := range fn.Params {
		if isError(p.Type()) && never(p) {
			params = append(params, i)
		}
	}
	if outer := fn.Parent(); outer != nil {
		for i, p := range outer.Params {
			if isError(p.Type()) && never(p) {
				params = append(params, -1-i)
			}
		}
	}
	var nils []int
	for i, p := range fn.Params {
		if s := f.search(fn, false); isTestedForNil(p) {
			if s.isNil = p; s.neverNil() {
				nils = append(nils, i)
			}
		}
	}
	if len(params)+len(nils) == 0 || old != nil && len(old.Params) == len(params) && len(old.Nils) == len(nils) {
		return false
	}
	f.always[fn] = &facts.AlwaysFails{Params: params, Nils: nils, OnThisPlatform: isLocal}
	return true
}

// isTestedForNil reports whether a condition compares p with nil.
func isTestedForNil(p *ssa.Parameter) bool {
	return !isError(p.Type()) && slices.ContainsFunc(*p.Referrers(), func(ref ssa.Instruction) bool {
		test, ok := ref.(*ssa.BinOp)
		return ok && test.X == p && engine.IsNilConst(test.Y)
	})
}

// runs looks for runs of a function.
type runs struct {
	*view
	fn     *ssa.Function
	needs  []facts.FailureNeed
	nonNil []ssa.Value    // the errors that are not nil in the runs
	isNil  *ssa.Parameter // a parameter that is nil in the runs, or nil
	failed *ssa.Call      // the call that fails at the start of the runs, or nil
	// variables are the variables that hold the error of failed: a function literal that it runs assigns them.
	variables []ssa.Value
	outside   bool // the search found a call that fails for a reason outside of the program
	// results has the answers of leadsToError for each call.
	results map[runAt]bool
	// variable is the captured variable whose error the search examines at the end of a function literal, or nil for the last result.
	variable *ssa.FreeVar
	succeeds bool // the runs must give no error; see success.go
	// inEachBuild tells that a call always fails only if this is so for each platform; see neverStep.
	inEachBuild bool
	limited     bool // the search for a success has too many places
	// excluded has the tests that must not find the error of the runs, or is nil. argumentDiffers tells this for an argument, or is nil.
	excluded        []errorTest
	argumentDiffers func(p *ssa.Parameter) bool
	// chosen has the values of the phis of a run; see step.
	chosen  map[string][]choice
	answers *answers // for all the searches of one function
	// memory is that of a search that knows the conditions on the way, or nil; see isPossible.
	memory *memory
	places *int // the number of the places of such a search
}

// answers has the answers of functions that do not depend on the needs of a search.
type answers struct {
	steps   map[*ssa.BasicBlock]blockStep    // of Results.kindOf
	sources map[ssa.Value][]place            // of sourcesOf
	tests   map[*ssa.BasicBlock][]testResult // of testsAround
	numbers map[ssa.Value]int                // of number
}

// testResult is an error test, and the result that it has.
type testResult struct {
	test  errorTest
	holds bool
}

func newAnswers() *answers {
	return &answers{make(map[*ssa.BasicBlock]blockStep), make(map[ssa.Value][]place), make(map[*ssa.BasicBlock][]testResult), make(map[ssa.Value]int)}
}

// shared returns the answers for the searches of the function.
func (s *runs) shared() *answers {
	if s.answers == nil {
		s.answers = newAnswers()
	}
	return s.answers
}

// testsAround returns the error tests around the end of block b. The nearest one is the first.
func (s *runs) testsAround(b *ssa.BasicBlock) []testResult {
	tests, ok := s.shared().tests[b]
	if !ok {
		engine.VisitConditions(b.Instrs[len(b.Instrs)-1], func(branch *ssa.If, holds bool) bool {
			cond, holds := engine.PeelNot(branch.Cond, holds)
			if test, ok := errorTestOf(cond); ok {
				tests = append(tests, testResult{test, holds})
			}
			return true
		})
		s.answers.tests[b] = tests
	}
	return tests
}

type blockStep struct {
	kind  Kind
	first int
}

// sourcesOf returns the places that decide the condition; see the function sourcesOf.
func (s *runs) sourcesOf(cond ssa.Value) []place {
	places, ok := s.shared().sources[cond]
	if !ok {
		places = sourcesOf(cond, func(*ssa.Call) bool { return false })
		s.shared().sources[cond] = places
	}
	return places
}

// usualKind is Results.kindOf for branch.
func (s *runs) usualKind(branch *ssa.If, d *draft, q question) (kind Kind, first int) {
	if d != nil {
		return s.f.r.kindOf(d, branch, q)
	}
	known, ok := s.shared().steps[branch.Block()]
	if !ok {
		known.kind, known.first = s.f.r.kindOf(nil, branch, question{})
		s.shared().steps[branch.Block()] = known
	}
	return known.kind, known.first
}

// before is what a run knows at the start of a block. known is nil if the search does not know the conditions, and passed is for a walk with
// sources; see node.
type before struct {
	known  *Known
	passed string
}

// runAt is a place of a run: an instruction, and what the way to its block knows.
type runAt struct {
	instr ssa.Instruction
	before
}

// choice is the value that a phi has.
type choice struct {
	phi   *ssa.Phi
	value ssa.Value
}

func (s *runs) has(need facts.FailureNeed) bool {
	if slices.Contains(s.needs, need) {
		return true
	}
	return need.Kind == facts.NeedsOther && slices.ContainsFunc(s.needs, func(known facts.FailureNeed) bool {
		return known.Kind == facts.NeedsEqual && known.Param == need.Param && known.Value != need.Value
	})
}

// step is a block of a run. errs is a key of runs.chosen: the values of the errors that depend on the way to the block.
type step struct {
	block *ssa.BasicBlock
	errs  string
}

// next returns the step from at to the next block to. A phi with more than one value for this step keeps no value.
func (s *runs) next(at step, to *ssa.BasicBlock) step {
	pred := slices.Index(to.Preds, at.block)
	isOne := !slices.Contains(to.Preds[pred+1:], at.block)
	values := s.chosen[at.errs]
	copied := false
	for _, instr := range to.Instrs {
		phi, ok := instr.(*ssa.Phi)
		if !ok {
			break
		}
		if !isError(phi.Type()) {
			continue
		}
		if !copied {
			values, copied = slices.Clone(values), true
		}
		values = slices.DeleteFunc(values, func(c choice) bool { return c.phi == phi })
		if isOne {
			values = append(values, choice{phi, s.valueAt(phi.Edges[pred], at)})
		}
	}
	if !copied {
		return step{to, at.errs}
	}
	slices.SortFunc(values, func(a, b choice) int { return s.number(a.phi) - s.number(b.phi) })
	var key []byte
	for _, c := range values {
		key = binary.AppendUvarint(binary.AppendUvarint(key, uint64(s.number(c.phi))), uint64(s.number(c.value)))
	}
	errs := string(key)
	if s.chosen == nil {
		s.chosen = make(map[string][]choice)
	}
	s.chosen[errs] = values
	return step{to, errs}
}

// number returns the number that a key of chosen has for the value. All constants for nil have one number.
func (s *runs) number(v ssa.Value) int {
	if engine.IsNilConst(v) {
		return 0
	}
	numbers := s.shared().numbers
	n, ok := numbers[v]
	if !ok {
		n = len(numbers) + 1
		numbers[v] = n
	}
	return n
}

// canFail reports whether a run surely gives an error for a reason outside of the program. The first search is fast, because it does not
// know the conditions on the way.
func (s *runs) canFail() bool {
	nonNil := s.nonNil
	if !s.findFailure() {
		return false
	}
	s.nonNil = nonNil
	return s.isPossible()
}

// isPossible is findFailure for a search that knows the conditions on the way, if they can exclude each other. It is only for runs for
// which findFailure is true. The standard library has no useless conditions, thus the search does not look for them.
func (s *runs) isPossible() bool {
	switch s.f.conditionsOf(s.fn) {
	case separate:
		return true
	case tooMany:
		return false
	}
	s.memory, s.places = s.f.r.memoryOf(s.fn, innerSearch), new(int)
	can := s.findFailure()
	s.f.r.keepMemory(s.memory)
	s.memory = nil
	return can
}

// findFailure is canFail for one search. If memory is not nil, the search knows the conditions on the way.
func (s *runs) findFailure() bool {
	if !s.hasFailure() {
		return false // the usual answer, without a search
	}
	// A function that examines its data can also give an error for them. This is a failure if the other data also lead to one.
	data := len(s.nonNil) > 0 || !slices.ContainsFunc(s.needs, func(need facts.FailureNeed) bool {
		return need.Kind == facts.NeedsUnknown || need.Kind == facts.NeedsOther && need.Value != noValue
	})
	// With the sources, each error is a failure.
	return s.reach(Place{s.fn.Blocks[0], 0}, before{}, s.leadsToError, data || s.view.sources != nil) && (s.outside || len(s.nonNil) > 0 || s.view.sources != nil)
}

// hasFailure reports whether the function gets an error that is not nil, or has an instruction that can fail. It prepares the runs for a
// search.
func (s *runs) hasFailure() bool {
	s.results, s.outside = make(map[runAt]bool), false
	for _, p := range s.fn.Params {
		if isError(p.Type()) && s.asks(facts.FailureNeed{Kind: facts.NeedsFailure}, p) {
			s.nonNil = append(s.nonNil, p)
		}
	}
	return len(s.nonNil) > 0 || s.view.sources != nil || engine.AnyInstr(s.fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && (s.view.canFail(&call.Call) || len(s.assignedBy(call)) > 0) || s.view.loadsFailure(instr)
	})
}

// leadsToError reports whether instr gets an error, because it is a call that can fail, or a load of the error of an earlier call, and a
// run then surely returns an error.
func (s *runs) leadsToError(instr ssa.Instruction, before before) bool {
	call, isCall := instr.(*ssa.Call)
	if _, isLoad := instr.(*ssa.UnOp); !isCall && !isLoad {
		return false
	}
	at := runAt{instr, before}
	if leads, ok := s.results[at]; ok {
		return leads
	}
	var nonNil, variables []ssa.Value
	switch {
	case isCall:
		if variables = s.assignedBy(call); len(variables) == 0 && !s.view.callFails(call) {
			return false
		}
		nonNil = errorsOf(call)
	case s.view.loadsFailure(instr):
		nonNil = []ssa.Value{instr.(*ssa.UnOp)}
	default:
		return false
	}
	after := &runs{
		variable: s.variable, view: s.view, fn: s.fn, needs: s.needs, nonNil: slices.Concat(s.nonNil, nonNil),
		failed: call, variables: variables, answers: s.shared(), memory: s.memory, places: s.places,
		excluded: s.excluded, argumentDiffers: s.argumentDiffers,
	}
	leads := after.reach(After(instr), before, nil, true)
	s.results[at] = leads
	s.outside = s.outside || leads
	return leads
}

// assignedBy returns the variables that hold an error after a failure of call: the function literal that it runs assigns them.
//
//	withLock(func() { f, err = os.Open(name) })
func (s *runs) assignedBy(call *ssa.Call) []ssa.Value {
	var variables []ssa.Value
	for i, arg := range call.Call.Args {
		closure, ok := arg.(*ssa.MakeClosure)
		if !ok || !runsArgument(call, i) {
			continue
		}
		fn := closure.Fn.(*ssa.Function)
		for i, variable := range closure.Bindings {
			pointer, ok := variable.Type().(*types.Pointer)
			if !ok || !isError(pointer.Elem()) || s.view.depth >= maxObjectDepth {
				continue
			}
			s.view.depth++
			// Only the parameters of this function are known, and not those of the literal.
			known := func(need facts.FailureNeed) bool {
				v := argument(need.Param, fn, nil)
				return v != nil && s.fulfils(v, need)
			}
			inner := &runs{view: &view{f: s.f, fn: fn, depth: s.view.depth, allows: known}, fn: fn, variable: fn.FreeVars[i]}
			if inner.canFail() {
				variables = append(variables, variable)
			}
			s.view.depth--
		}
	}
	return variables
}

// runsArgument reports whether the function that call calls runs its argument i, a function literal, each time before it returns.
func runsArgument(call *ssa.Call, i int) bool {
	callee := call.Call.StaticCallee()
	if callee == nil || i >= len(callee.Params) {
		return callee != nil && engine.SSAFuncIs(callee, "(*sync.Once).Do")
	}
	return engine.AnyInstr(callee, func(instr ssa.Instruction) bool {
		inner, ok := instr.(*ssa.Call)
		return ok && inner.Call.Value == callee.Params[i] && every(callee.Blocks, func(b *ssa.BasicBlock) bool {
			_, returns := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			return !returns || b == callee.Recover || engine.Excluded(b) || engine.Dominates(inner, b.Instrs[len(b.Instrs)-1])
		})
	})
}

// errorsOf returns the values that hold the error of call.
func errorsOf(call *ssa.Call) []ssa.Value {
	results := call.Call.Signature().Results()
	errs := []ssa.Value{call} // for a call with more results, only storedIn uses it
	for _, ref := range *call.Referrers() {
		if x, ok := ref.(*ssa.Extract); ok && x.Index == results.Len()-1 {
			errs = append(errs, x)
		}
	}
	return errs
}

const (
	maxRunSteps      = 4000 // the places of one walk that does not know the conditions on the way
	maxPossibleSteps = 2048 // the places of all the walks of isPossible
)

// reach reports whether a run surely gets from start to an instruction for which end is true, or to a return statement with an error that
// is not nil, if returns is true. The state of the walk is step.errs.
func (s *runs) reach(start Place, at before, end func(instr ssa.Instruction, at before) bool, returns bool) bool {
	w := Way{Start: start, from: at.known, passed: at.passed, sources: s.view.sources, memory: s.memory, blind: s.memory == nil, NotNil: s.nonNil}
	if w.blind {
		w.limit = maxRunSteps
	} else if w.limit = min(maxNodes, maxPossibleSteps-*s.places); w.limit <= 0 {
		return false
	}
	var k *walk[string]
	k = newWalk(s.f.r, w, Steps[string]{
		Visit: func(instr ssa.Instruction, errs string) (string, Verdict) {
			if ret, ok := instr.(*ssa.Return); ok {
				b := ret.Block()
				if returns && b != s.fn.Recover {
					at := step{b, errs}
					if s.succeeds && s.givesNil(ret, at, k.now.known) || !s.succeeds && s.givesFailure(ret, at) {
						return errs, Occurs
					}
				}
				return errs, Prevented
			}
			if end != nil && end(instr, before{k.now.known, k.now.passed}) {
				return errs, Occurs
			}
			return errs, Continues
		},
		Step:   s.follow,
		kindOf: s.kindOf,
	})
	k.run("")
	if !w.blind {
		if *s.places += len(k.places); s.succeeds {
			s.limited = k.limited
		} else if k.limited {
			s.f.conditions.Store(s.fn, tooMany)
		}
	}
	return len(k.ends) > 0 && k.sure()[0]
}

// follow is next for a walk.
func (s *runs) follow(from, to *ssa.BasicBlock, errs string) (string, bool) {
	return s.next(step{from, errs}, to).errs, true
}

// kindOf returns who selects the step after branch for the errors errs. blocked is the index of a step that no run takes, or -1. d and q
// are for a search that knows the conditions on the way; see Results.kindOf.
func (s *runs) kindOf(branch *ssa.If, errs string, d *draft, q question) (kind Kind, first, blocked int) {
	if s.succeeds {
		kind, first, blocked = s.successKind(branch, step{branch.Block(), errs})
	} else {
		kind, first, blocked = s.kindAt(branch, step{branch.Block(), errs}, d, q)
	}
	if kind != Any && kind != First || blocked >= 0 || d == nil || d.isFree(q) {
		return kind, first, blocked
	}
	// The conditions on the way possibly decide this one. But each loop ends.
	if i, ok := s.f.r.loopStep(branch); ok {
		return Ends, i, -1
	}
	return All, 0, -1
}

func (s *runs) kindAt(branch *ssa.If, at step, d *draft, q question) (kind Kind, first, blocked int) {
	cond, holds := engine.PeelNot(branch.Cond, true)
	index := func(result bool) int { // of the step for this result of cond
		if result == holds {
			return 0
		}
		return 1
	}
	if test, ok := errorTestOf(cond); ok {
		v := s.valueAt(test.err, at)
		if test.isNil && s.neverNilAt(test.err, at) {
			return Any, 0, index(test.op == token.EQL)
		}
		if test.isNil && engine.IsNilConst(v) {
			return Any, 0, index(test.op == token.NEQ)
		}
		// The objects of the standard library keep errors in their fields; see failkept.go.
		fails, other := s.outsideTest(test, at), s.isOther(test, at)
		otherStep := index((test.op == token.EQL) == test.isNil)
		switch {
		case fails && other || s.f.r.standard() && s.derived(test.err, false):
			return Any, 0, -1
		case other:
			return First, otherStep, -1
		case fails:
			return First, 1 - otherStep, -1
		}
		return All, 0, -1
	}
	if s.view.sources != nil {
		kind, first = s.usualKind(branch, d, q)
		return kind, first, -1 // the walk then asks for the sources of the values
	}
	if test, ok := cond.(*ssa.BinOp); ok && (test.Op == token.EQL || test.Op == token.NEQ) {
		if values, compared := s.compare(test); compared {
			return chosenStep(values, index)
		}
	}
	if p, ok := cond.(*ssa.Parameter); ok {
		return chosenStep(s.isEqual(p, "true", "false"), index)
	}
	if list, empty := listOf(cond); list != nil && !s.isNotEmpty(list, empty) {
		if i, ok := s.f.r.loopStep(branch); ok {
			return Ends, i, -1
		}
		return All, 0, -1 // the loop possibly does nothing
	}
	if !s.f.r.standard() && isTypeTest(cond) {
		return All, 0, -1 // a function usually gives errors of one type
	}
	if kind, first := s.usualKind(branch, d, q); kind != All {
		return kind, first, -1
	}
	if s.derived(cond, true) {
		return Any, 0, -1
	}
	return All, 0, -1
}

// listOf returns the value that tells the number of the iterations of a loop with the condition cond, and the constant for which there is
// none: a list, a map, or a number. It returns nil for a different condition.
func listOf(cond ssa.Value) (list ssa.Value, empty string) {
	if element, ok := cond.(*ssa.Extract); ok {
		if next, ok := element.Tuple.(*ssa.Next); ok && element.Index == 0 {
			return next.Iter.(*ssa.Range).X, noValue
		}
		return nil, ""
	}
	test, ok := cond.(*ssa.BinOp)
	if !ok || test.Op != token.LSS {
		return nil, ""
	}
	if call, ok := test.Y.(*ssa.Call); ok {
		if builtin, ok := call.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "len" {
			return call.Call.Args[0], noValue
		}
	}
	return test.Y, "0"
}

// isNotEmpty reports whether a loop over the list has an iteration, if a parameter or a package variable has the list.
func (s *runs) isNotEmpty(list ssa.Value, empty string) bool {
	at := placeOf(list)
	if p := parameterAt(at); p != nil {
		_, isText := p.Type().Underlying().(*types.Basic)
		return isText && empty == noValue || s.asks(facts.FailureNeed{Kind: facts.NeedsOther, Value: empty}, p)
	}
	_, isGlobal := at.base.(*ssa.Global)
	return !isGlobal || s.f.r.standard()
}

// isTypeTest reports whether cond tells if an error has a type.
func isTypeTest(cond ssa.Value) bool {
	extract, ok := cond.(*ssa.Extract)
	if !ok {
		return false
	}
	test, ok := extract.Tuple.(*ssa.TypeAssert)
	return ok && isError(test.X.Type())
}

// results tells which results of a condition the needs of the runs fulfil.
type results struct{ yes, no bool }

func chosenStep(values results, index func(result bool) int) (kind Kind, first, blocked int) {
	switch {
	case values.yes == values.no && !values.yes:
		return All, 0, -1 // the condition is not known
	case values.yes && values.no:
		return Any, 0, -1
	}
	return Any, 0, index(!values.yes)
}

// compare returns the results of a test of a parameter with a constant. compared is false for a different test.
func (s *runs) compare(test *ssa.BinOp) (values results, compared bool) {
	x, y := test.X, test.Y
	if _, ok := x.(*ssa.Const); ok {
		x, y = y, x
	}
	k, ok := y.(*ssa.Const)
	at := placeOf(x)
	p, ok2 := at.base.(*ssa.Parameter)
	if !ok || !ok2 || at.field != "" || x != p && engine.Origin(x) != p {
		return results{}, false
	}
	values = s.isEqual(p, constantText(k), "")
	if test.Op == token.NEQ {
		values.yes, values.no = values.no, values.yes
	}
	return values, true
}

// isEqual tells if the parameter is equal to value. other is the only other value, if there is one.
func (s *runs) isEqual(p *ssa.Parameter, value, other string) results {
	yes := s.asks(facts.FailureNeed{Kind: facts.NeedsEqual, Value: value}, p)
	if other != "" {
		return results{yes, s.asks(facts.FailureNeed{Kind: facts.NeedsEqual, Value: other}, p)}
	}
	return results{yes, s.asks(facts.FailureNeed{Kind: facts.NeedsOther, Value: value}, p)}
}

// derived reports whether only data that the caller does not know, or data from outside of the program, decide the condition. In the
// standard library, each result of a condition that does not depend on the arguments is possible: its code has no useless
// conditions. objects tells that this is also true for the objects that a function of the library makes.
func (s *runs) derived(cond ssa.Value, objects bool) bool {
	standard := s.f.r.standard()
	if test, ok := cond.(*ssa.BinOp); ok && standard && engine.IsNilConst(test.Y) {
		if _, isFunc := test.X.Type().Underlying().(*types.Signature); isFunc {
			return true // a test hook or an optional callback
		}
	}
	fails := func(call *ssa.Call) bool {
		return call == s.failed || s.view.callFails(call) || standard && objects && givesObject(call)
	}
	if s.needs == nil { // the search for the possible needs: also those that a call without a failure has
		for _, at := range s.sourcesOf(cond) {
			if p, ok := at.base.(*ssa.Parameter); ok {
				s.asks(facts.FailureNeed{Kind: facts.NeedsUnknown, Field: at.field}, p)
			}
		}
	}
	found := standard
	sources := s.sourcesOf(cond)
	if slices.ContainsFunc(sources, func(at place) bool { call, ok := at.base.(*ssa.Call); return ok && fails(call) }) {
		sources = sourcesOf(cond, fails) // without the arguments of the calls that fail
	}
	// The library compares the data of an object, or of a call, with a number or a text that it gets, as ReadString does with the
	// delimiter. Each result is then possible, also for a constant.
	object := standard && slices.ContainsFunc(sources, func(at place) bool {
		if call, ok := at.base.(*ssa.Call); ok {
			return fails(call)
		}
		p, ok := at.base.(*ssa.Parameter)
		return ok && at.field != "" && s.asks(facts.FailureNeed{Kind: facts.NeedsUnknown, Field: at.field}, p)
	})
	for _, at := range sources {
		switch x := at.base.(type) {
		case *ssa.Parameter:
			if _, isBasic := x.Type().Underlying().(*types.Basic); isBasic && object {
				continue
			}
			if !s.asks(facts.FailureNeed{Kind: facts.NeedsUnknown, Field: at.field}, x) {
				return false
			}
			found = true
		case *ssa.Call:
			if fails(x) {
				found = true
			} else if !standard && (len(x.Call.Args) == 0 && !x.Call.IsInvoke() || givesOneConstant(x.Call.StaticCallee())) {
				return false // the arguments are also in the list
			}
		case *ssa.Alloc:
			// The operating system fills the variable.
			filled := slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				call, ok := ref.(*ssa.Call)
				return ok && s.view.canFail(&call.Call)
			})
			if !standard && !filled {
				return false
			}
			found = true
		default:
			if !standard {
				return false
			}
		}
	}
	return found
}

// givesOneConstant reports whether the function always has the same constant as its first result.
func givesOneConstant(fn *ssa.Function) bool {
	if fn == nil || len(fn.Blocks) == 0 {
		return false
	}
	var found *ssa.Const
	return every(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover || len(ret.Results) == 0 {
			return true
		}
		k, ok := engine.ReturnedValue(ret, 0).(*ssa.Const)
		if !ok || found != nil && constantText(k) != constantText(found) {
			return false
		}
		found = k
		return true
	})
}

// givesObject reports whether the first result of call is not only a number, a text, or a bool about its arguments.
func givesObject(call *ssa.Call) bool {
	results := call.Call.Signature().Results()
	if results.Len() == 0 {
		return false
	}
	_, isBasic := results.At(0).Type().Underlying().(*types.Basic)
	return !isBasic
}

// callOf returns the call that gives the error v as its last result, or nil.
func callOf(v ssa.Value) *ssa.Call {
	switch x := v.(type) {
	case *ssa.Call:
		return x
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && x.Index == call.Call.Signature().Results().Len()-1 {
			return call
		}
	}
	return nil
}

// outsideTest reports whether something outside of the program decides the test of an error.
func (s *runs) outsideTest(test errorTest, at step) bool {
	v := s.valueAt(test.err, at)
	call := callOf(v)
	return test.isNil && call != nil && s.view.callFails(call)
}

// isOther reports whether the error of the test can also be nil, or an error that the test does not find.
func (s *runs) isOther(test errorTest, at step) bool {
	// The needs for a success are also needs of the failure. The data of an argument are usually correct.
	w := &view{f: s.f, fn: s.view.fn, depth: s.view.depth, exact: s.view.exact, allows: func(need facts.FailureNeed) bool {
		return need.Kind != facts.NeedsEqual && need.Kind != facts.NeedsOther || s.view.allows(need)
	}}
	isOther := func(v ssa.Value) bool {
		call := callOf(v)
		if call == nil {
			return false
		}
		isNil, isTested := s.testedAt(v, at.block)
		return (isNil || !isTested) && w.canSucceed(&call.Call) || !test.isNil && s.view.differs(&call.Call, []errorTest{test}, make(map[ssa.Value]bool))
	}
	v := s.valueAt(test.err, at)
	if phi, ok := v.(*ssa.Phi); ok {
		return every(phi.Edges, func(edge ssa.Value) bool { return edge == v || isOther(edge) })
	}
	return isOther(v)
}

// neverNil reports whether each return of the function gives an error that is not nil. A function that never returns has no such error.
func (s *runs) neverNil() bool {
	returns := false
	w, r := Way{Start: Place{s.fn.Blocks[0], 0}, memory: s.memory, blind: s.memory == nil}, s.f.r
	if w.blind {
		r = nil
	}
	k := newWalk(r, w, Steps[string]{
		Visit: func(instr ssa.Instruction, errs string) (string, Verdict) {
			ret, ok := instr.(*ssa.Return)
			switch {
			case !ok:
				return errs, Continues
			case !s.givesFailure(ret, step{ret.Block(), errs}):
				return errs, Occurs
			}
			returns = true
			return errs, Prevented
		},
		Step: s.follow,
		kindOf: func(branch *ssa.If, errs string, _ *draft, _ question) (kind Kind, first, blocked int) {
			cond, holds := engine.PeelNot(branch.Cond, true)
			if test, ok := errorTestOf(cond); ok && test.isNil && s.neverNilAt(test.err, step{branch.Block(), errs}) {
				if (test.op == token.EQL) == holds {
					return Any, 0, 0
				}
				return Any, 0, 1
			}
			if test, ok := cond.(*ssa.BinOp); ok && s.isNil != nil && test.X == s.isNil && engine.IsNilConst(test.Y) {
				if (test.Op == token.EQL) == holds {
					return Any, 0, 1
				}
				return Any, 0, 0
			}
			return Any, 0, -1
		},
	})
	k.run("")
	return returns && len(k.ends) == 0 && !k.limited && (s.fn.Recover == nil || !slices.Contains(s.fn.Blocks, s.fn.Recover) || !s.recovers())
}

// recovers reports whether a deferred call of the function can recover from a panic. The function can then give nil. Only the deferred
// function itself can recover, and not a function that it calls. A function whose code is not known possibly does.
func (s *runs) recovers() bool {
	return engine.AnyInstr(s.fn, func(instr ssa.Instruction) bool {
		deferred, ok := instr.(*ssa.Defer)
		if !ok {
			return false
		}
		if _, ok := deferred.Call.Value.(*ssa.Builtin); ok {
			return false
		}
		fn := engine.FuncValue(deferred.Call.Value)
		if fn == nil || len(fn.Blocks) == 0 || fn.Synthetic != "" {
			return !fromStandard(fn)
		}
		return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok {
				return false
			}
			builtin, ok := call.Call.Value.(*ssa.Builtin)
			return ok && builtin.Name() == "recover"
		})
	})
}

// givesFailure reports whether ret gives an error that is not nil, if the run gets to it by the step at.
func (s *runs) givesFailure(ret *ssa.Return, at step) bool {
	if s.variable != nil {
		values, known := s.storedIn(s.variable, ret)
		return known && len(values) > 0 && s.keepsVariable(s.variable) &&
			every(values, func(v ssa.Value) bool { return s.neverNilAt(v, step{block: ret.Block()}) })
	}
	if len(ret.Results) == 0 {
		return false
	}
	v := ret.Results[len(ret.Results)-1]
	if s.excluded != nil {
		if load, ok := v.(*ssa.UnOp); ok && !s.keepsAfter(load.X, func(inner *runs, store *ssa.Store) bool {
			inner.excluded = s.excluded
			return inner.differsAt(store.Val, step{block: store.Block()}, make(map[ssa.Value]bool))
		}) || !s.differsAt(v, at, make(map[ssa.Value]bool)) {
			return false
		}
	}
	return s.neverNilAt(v, at) && s.keeps(v)
}

// keeps reports whether no deferred function changes the result v to a nil error.
func (s *runs) keeps(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	return !ok || s.keepsVariable(load.X)
}

// keepsVariable is keeps for the variable with the result.
func (s *runs) keepsVariable(variable ssa.Value) bool {
	return s.keepsAfter(variable, func(inner *runs, store *ssa.Store) bool {
		// The function possibly assigns an error only if there is none.
		onlyNil := false
		engine.Conditions(store, func(branch *ssa.If, holds bool) {
			cond, holds := engine.PeelNot(branch.Cond, holds)
			if test, ok := errorTestOf(cond); ok && test.isNil && holds == (test.op == token.EQL) {
				load, ok := test.err.(*ssa.UnOp)
				onlyNil = onlyNil || ok && load.X == store.Addr
			}
		})
		return onlyNil || inner.neverNilAt(store.Val, step{block: store.Block()})
	})
}

// keepsAfter reports whether allows is true for each store of a deferred function to the variable with the result. allows gets the runs of
// this function. Each use that the search does not know possibly gives the address of the variable to a deferred function.
func (s *runs) keepsAfter(variable ssa.Value, allows func(inner *runs, store *ssa.Store) bool) bool {
	if !engine.AnyInstr(s.fn, func(instr ssa.Instruction) bool { _, ok := instr.(*ssa.Defer); return ok }) {
		return true
	}
	if _, ok := variable.(*ssa.Global); ok || variable.Referrers() == nil {
		return false
	}
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
			continue
		case *ssa.Store:
			if x.Addr != variable {
				return false
			}
			continue
		}
		closure, ok := ref.(*ssa.MakeClosure)
		if !ok {
			return false
		}
		if onlyReads(closure, variable) || every(*closure.Referrers(), func(use ssa.Instruction) bool {
			call, ok := use.(*ssa.Call)
			return ok && (call.Call.Value == closure || runsArgument(call, slices.Index(call.Call.Args, ssa.Value(closure))))
		}) {
			continue // only a call before the return statement runs it
		}
		fn := closure.Fn.(*ssa.Function)
		inner := &runs{view: s.view, fn: fn}
		for i, binding := range closure.Bindings {
			if binding != variable {
				continue
			}
			for _, use := range *fn.FreeVars[i].Referrers() {
				switch x := use.(type) {
				case *ssa.UnOp, *ssa.DebugRef:
				case *ssa.Store:
					if x.Addr != fn.FreeVars[i] {
						return false
					}
					if !allows(inner, x) {
						return false
					}
				default:
					return false
				}
			}
		}
	}
	return true
}

// valueAt returns the value that v has if the run gets to the block of at by this step.
func (s *runs) valueAt(v ssa.Value, at step) ssa.Value {
	for range engine.MaxSteps {
		switch x := v.(type) {
		case *ssa.Phi:
			if i := slices.IndexFunc(s.chosen[at.errs], func(c choice) bool { return c.phi == x }); i >= 0 {
				return s.chosen[at.errs][i].value
			}
		case *ssa.ChangeInterface:
			v = x.X
			continue
		case *ssa.UnOp:
			if x.Op == token.MUL {
				if last := engine.LastValue(x); last != x {
					v = last
					continue
				}
				if values, ok := s.storedIn(x.X, x); ok && len(values) == 1 && values[0] != v {
					v = values[0]
					continue
				}
				if value, ok := engine.SoleValueAt(x); ok { // a captured variable
					v = value
					continue
				}
			}
		}
		return v
	}
	return v
}

// neverNilAt reports whether the error v is never nil in a run that gets to the block of at by this step.
func (s *runs) neverNilAt(v ssa.Value, at step) bool {
	return s.neverNilValue(v, at, &nilAnswers{never: make(map[ssa.Value]bool)})
}

// nilAnswers has the answers of one search of neverNilAt. For a question that is still open, the answer is that the value is never nil: the
// other values tell. Thus the answer that a value can be nil is final, but the opposite answer possibly relies on an open question.
type nilAnswers struct {
	never map[ssa.Value]bool
	order []ssa.Value // the values that are never nil, in the order of the questions
}

// of returns the answer for v. It uses find only for a new question.
func (a *nilAnswers) of(v ssa.Value, find func() bool) bool {
	if never, ok := a.never[v]; ok {
		return never
	}
	before := len(a.order)
	a.never[v], a.order = true, append(a.order, v)
	if find() {
		return true
	}
	for _, later := range a.order[before:] {
		delete(a.never, later) // it possibly relies on v
	}
	a.never[v], a.order = false, a.order[:before]
	return false
}

func (s *runs) neverNilValue(v ssa.Value, at step, seen *nilAnswers) bool {
	if slices.Contains(s.nonNil, v) {
		return true
	}
	if s.knownNonNil(v, at.block) {
		return true
	}
	if other := s.valueAt(v, at); other != v {
		return s.neverNilValue(other, at, seen)
	}
	if engine.IsNilConst(v) {
		return false
	}
	return seen.of(v, func() bool { return s.neverGivesNil(v, seen) })
}

// neverGivesNil examines the code that gives the value v, for neverNilValue.
func (s *runs) neverGivesNil(v ssa.Value, seen *nilAnswers) bool {
	switch x := v.(type) {
	case *ssa.Phi:
		for i, edge := range x.Edges {
			if !s.neverNilValue(edge, step{block: x.Block().Preds[i]}, seen) {
				return false
			}
		}
		return true
	case *ssa.UnOp:
		if variable, ok := x.X.(*ssa.Global); ok && x.Op == token.MUL {
			return s.f.hasError(variable)
		}
		if values, ok := s.storedIn(x.X, x); ok {
			return len(values) > 0 && every(values, func(value ssa.Value) bool { return s.neverNilValue(value, step{block: x.Block()}, seen) })
		}
		return x.Op == token.MUL && s.f.r.startAt(x, func(value ssa.Value, b *ssa.BasicBlock) bool {
			return s.neverNilValue(value, step{block: b}, seen)
		}) == Impossible
	case *ssa.Call, *ssa.Extract:
		return callOf(v) != nil && s.neverSucceeds(callOf(v), seen)
	}
	return newError(v)
}

// neverSucceeds reports whether the call always gives an error.
func (s *runs) neverSucceeds(call *ssa.Call, seen *nilAnswers) bool {
	is := func(arg ssa.Value) bool {
		return isError(arg.Type()) && s.neverNilValue(arg, step{block: call.Block()}, seen)
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return s.isAfterEnd(call)
	}
	if engine.SSAFuncIs(callee, "errors.New", "fmt.Errorf") {
		return true
	}
	if engine.SSAFuncIs(callee, "errors.Join") {
		if slice, ok := call.Call.Args[0].(*ssa.Slice); ok {
			if array, ok := slice.X.(*ssa.Alloc); ok {
				return slices.ContainsFunc(elementsOf(array), is)
			}
		}
		return false
	}
	if engine.SSAFuncIs(callee, "context.Cause") {
		return s.isAfterEnd(call)
	}
	if isLevel, ok := compressionLevel(&call.Call); ok {
		return !isLevel
	}
	always := s.f.alwaysOf(callee)
	if s.inEachBuild {
		if s.memory == nil && s.f.r.failsInEachRun(callee) { // with a memory, this is the search of failsInEachRun
			return true
		}
		if always != nil && always.OnThisPlatform {
			return false
		}
	}
	return always != nil && (always.ForAll() || getsNil(always, &call.Call) || slices.ContainsFunc(always.Params, func(i int) bool {
		arg := argument(i, callee, call.Call.Args)
		return arg != nil && is(arg)
	}))
}

// getsNil reports whether the call gives nil for a parameter for which the function then always fails.
func getsNil(always *facts.AlwaysFails, call *ssa.CallCommon) bool {
	return slices.ContainsFunc(always.Nils, func(i int) bool { return i < len(call.Args) && engine.IsNilConst(engine.Origin(call.Args[i])) })
}

// isAfterEnd reports whether the call asks a context for its error after the context ended: the code got a value from its channel Done.
func (s *runs) isAfterEnd(call *ssa.Call) bool {
	var ctx ssa.Value
	switch {
	case !call.Call.IsInvoke():
		if !engine.SSAFuncIs(call.Call.StaticCallee(), "context.Cause") {
			return false
		}
		ctx = call.Call.Args[0]
	case call.Call.Method.Name() == "Err" && types.TypeString(call.Call.Value.Type(), nil) == "context.Context":
		ctx = call.Call.Value
	default:
		return false
	}
	isDone := func(ch ssa.Value) bool {
		done, ok := engine.Origin(ch).(*ssa.Call)
		return ok && done.Call.IsInvoke() && done.Call.Method.Name() == "Done" && s.sameContext(done.Call.Value, ctx)
	}
	for _, b := range call.Parent().Blocks {
		for _, instr := range b.Instrs {
			receive, ok := instr.(*ssa.UnOp)
			if ok && receive.Op == token.ARROW && isDone(receive.X) && engine.Dominates(receive, call) {
				return true
			}
			sel, ok := instr.(*ssa.Select)
			if !ok {
				continue
			}
			for i, state := range sel.States {
				if state.Dir != types.RecvOnly || !isDone(state.Chan) {
					continue
				}
				if len(sel.States) == 1 && sel.Blocking && engine.Dominates(sel, call) {
					return true
				}
				if _, to := engine.CaseEdge(sel, i); to != nil && len(to.Preds) == 1 && to.Dominates(call.Block()) {
					return true
				}
			}
		}
	}
	return false
}

// sameContext reports whether x and y are the same value, or first x and then y loads it from a variable that does not change.
func (s *runs) sameContext(x, y ssa.Value) bool {
	x, y = engine.Origin(x), engine.Origin(y)
	if x == y {
		return true
	}
	a, b := placeOf(x), placeOf(y)
	if a.base != b.base || a.field != b.field || a.field == "" {
		return false
	}
	from, ok := x.(*ssa.UnOp)
	to, ok2 := y.(*ssa.UnOp)
	if _, isParameter := a.base.(*ssa.Parameter); !isParameter || !ok || !ok2 || from.Parent() != to.Parent() {
		return false
	}
	changes := func(instrs []ssa.Instruction) bool {
		return slices.ContainsFunc(instrs, func(instr ssa.Instruction) bool {
			if store, ok := instr.(*ssa.Store); ok {
				return placeOf(store.Addr) == a
			}
			call, ok := instr.(*ssa.Call)
			return ok && s.changesObject(call, from.X)
		})
	}
	// Go back from the load y to the load x.
	start, end := from.Block(), to.Block()
	i, j := slices.Index(start.Instrs, ssa.Instruction(from)), slices.Index(end.Instrs, ssa.Instruction(to))
	if start == end && i < j {
		return !changes(start.Instrs[i:j])
	}
	if changes(end.Instrs[:j]) || changes(start.Instrs[i:]) {
		return false
	}
	seen := map[*ssa.BasicBlock]bool{start: true, end: true}
	for work := slices.Clone(end.Preds); len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if !seen[b] {
			if seen[b] = true; changes(b.Instrs) {
				return false
			}
			work = append(work, b.Preds...)
		}
	}
	return true
}

// knownNonNil reports whether a condition around the block b tells that the error v is not nil.
func (s *runs) knownNonNil(v ssa.Value, b *ssa.BasicBlock) bool {
	if _, ok := v.(*ssa.Const); ok {
		return false
	}
	return slices.ContainsFunc(s.testsAround(b), func(known testResult) bool {
		test := known.test
		if test.isNil {
			return known.holds == (test.op == token.NEQ) && s.sameError(test.err, v)
		}
		return known.holds == (test.op == token.EQL) && s.sameError(test.err, v) && s.f.isKnown(test)
	})
}

// sameError reports whether x and y are the same error: one value, or two loads of a variable without a store between them.
func (s *runs) sameError(x, y ssa.Value) bool {
	if x == y {
		return true
	}
	a, ok := x.(*ssa.UnOp)
	b, ok2 := y.(*ssa.UnOp)
	if !ok || !ok2 || a.X != b.X || a.Op != token.MUL || b.Op != token.MUL {
		return false
	}
	if _, ok := a.X.(*ssa.Alloc); !ok {
		return false
	}
	from, ok := s.storedIn(a.X, a)
	to, ok2 := s.storedIn(b.X, b)
	return ok && ok2 && len(from) == 1 && len(to) == 1 && from[0] == to[0]
}

// storedIn returns the values that a variable, or a field of an object, can have before the instruction at. known is false if other
// code possibly changes it. A variable that a function literal changes is known only if the literal is a deferred function.
func (s *runs) storedIn(addr ssa.Value, at ssa.Instruction) (values []ssa.Value, known bool) {
	same := func(other ssa.Value) bool { return other == addr }
	changes := func(ssa.CallInstruction) bool { return false }
	switch x := addr.(type) {
	case *ssa.Alloc:
		var ok bool
		if changes, ok = changesOf(x, s.f.r.standard()); !ok {
			return nil, false
		}
	case *ssa.FreeVar:
		var ok bool
		if changes, ok = changesOf(x, s.f.r.standard()); !ok {
			return nil, false
		}
	case *ssa.FieldAddr:
		same = func(other ssa.Value) bool {
			field, ok := other.(*ssa.FieldAddr)
			return ok && field.X == x.X && field.Field == x.Field
		}
		changes = func(call ssa.CallInstruction) bool { return s.changesObject(call, x.X) }
	default:
		return nil, false
	}
	seen := make(map[*ssa.BasicBlock]bool)
	// The runs start at the failed call. Between it and the end, they go only through the blocks after it.
	var after map[*ssa.BasicBlock]bool
	if s.failed != nil {
		if after = blocksAfter(s.failed.Block()); !after[at.Block()] {
			after = nil
		}
	}
	known = true
	var visit func(b *ssa.BasicBlock, before int)
	visit = func(b *ssa.BasicBlock, before int) {
		for _, instr := range slices.Backward(b.Instrs[:before]) {
			switch x := instr.(type) {
			case *ssa.Store:
				if field, ok := x.Addr.(*ssa.FieldAddr); ok && !same(field) && s.isAlias(field, addr) {
					known = false
					return
				}
				if same(x.Addr) && !engine.IsSelfStore(x) {
					if !slices.Contains(values, x.Val) {
						values = append(values, x.Val)
					}
					return
				}
			case *ssa.Alloc:
				if x == addr {
					values = append(values, ssa.NewConst(nil, x.Type().(*types.Pointer).Elem()))
					return
				}
			case ssa.CallInstruction:
				if s.failed != nil && instr == ssa.Instruction(s.failed) && slices.Contains(s.variables, addr) {
					values = append(values, s.failed)
					return
				}
				if changes(x) {
					known = false
					return
				}
			}
		}
		if len(b.Preds) == 0 {
			known = false // the value before the function
		}
		if s.failed != nil && b == s.failed.Block() {
			after = nil // before the call, the runs come from each block
		}
		for _, pred := range b.Preds {
			if !seen[pred] && (after == nil || after[pred]) {
				seen[pred] = true
				visit(pred, len(pred.Instrs))
			}
		}
	}
	visit(at.Block(), slices.Index(at.Block().Instrs, at))
	return values, known
}

// isAlias reports whether field is possibly the same field as addr, but of an object that the code gets in a different way.
func (s *runs) isAlias(field *ssa.FieldAddr, addr ssa.Value) bool {
	other, ok := addr.(*ssa.FieldAddr)
	if !ok || s.f.r.standard() || field.Field != other.Field || !types.Identical(field.X.Type(), other.X.Type()) {
		return false
	}
	_, isNew := field.X.(*ssa.Alloc)
	return !isNew
}

// changesObject reports whether the call can change the object that addr is the address of, or a part of it. Only a function of the
// standard library that does not get the object, and a builtin function, surely do not.
func (s *runs) changesObject(call ssa.CallInstruction, addr ssa.Value) bool {
	common := call.Common()
	base := placeOf(addr).base
	if slices.ContainsFunc(common.Args, func(arg ssa.Value) bool { return placeOf(arg).base == base }) {
		return true
	}
	if _, ok := common.Value.(*ssa.Builtin); ok || s.f.r.standard() {
		return false
	}
	if common.IsInvoke() && common.Method.Pkg() != nil && common.Method.Pkg().Path() == "context" {
		return false // a context does not know the object that has it
	}
	return !fromStandard(common.StaticCallee())
}

// blocksAfter returns b and the blocks that a run can get to from it.
func blocksAfter(b *ssa.BasicBlock) map[*ssa.BasicBlock]bool {
	after := map[*ssa.BasicBlock]bool{b: true}
	for work := []*ssa.BasicBlock{b}; len(work) > 0; {
		from := work[len(work)-1]
		work = work[:len(work)-1]
		for _, to := range from.Succs {
			if !after[to] {
				after[to] = true
				work = append(work, to)
			}
		}
	}
	return after
}

// changesOf returns a function that reports whether a call can change the variable, because it runs a function literal that assigns it.
// ok is false if other code can have the address of the variable. The standard library also gives the address to its test hooks.
func changesOf(variable ssa.Value, standard bool) (changes func(ssa.CallInstruction) bool, ok bool) {
	var writers []ssa.Value
	escapes := false // a call can run a writer that it does not get
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != variable {
				return nil, false
			}
		case *ssa.UnOp, *ssa.DebugRef:
		case *ssa.MakeClosure:
			if deferredOnly(x) || onlyReads(x, variable) {
				continue
			}
			writers = append(writers, x)
			escapes = escapes || slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool { _, ok := use.(*ssa.Call); return !ok })
		case *ssa.Call:
			if !standard || x.Call.StaticCallee() != nil {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	return func(call ssa.CallInstruction) bool {
		return escapes && len(writers) > 0 || slices.ContainsFunc(writers, func(writer ssa.Value) bool {
			return call.Common().Value == writer || slices.Contains(call.Common().Args, writer)
		})
	}, true
}

// onlyReads reports whether the function literal only loads the variable.
func onlyReads(closure *ssa.MakeClosure, variable ssa.Value) bool {
	i := slices.Index(closure.Bindings, variable)
	values, known := valuesOf(closure.Fn.(*ssa.Function).FreeVars[i])
	return known && len(values) == 0
}

// deferredOnly reports whether the code uses the function literal only in a defer statement.
func deferredOnly(closure *ssa.MakeClosure) bool {
	return !slices.ContainsFunc(*closure.Referrers(), func(ref ssa.Instruction) bool {
		deferred, ok := ref.(*ssa.Defer)
		return !ok || deferred.Call.Value != closure
	})
}

// errorTest is a condition that examines an error: err == nil, err == target, errors.Is(err, target), or os.IsNotExist(err).
type errorTest struct {
	err      ssa.Value
	isNil    bool
	op       token.Token // EQL or NEQ; EQL for a call
	target   ssa.Value   // nil for a function of os
	name     string      // the function of os
	exact    bool        // the test does not look into the error
	variable *ssa.Global // the package variable with the error, for a test that has no value for target; or nil
}

// isKnown reports whether the target of the test is surely not nil.
func (f *failures) isKnown(t errorTest) bool {
	if t.target == nil {
		return true
	}
	if load, ok := t.target.(*ssa.UnOp); ok {
		variable, ok := load.X.(*ssa.Global)
		return ok && f.hasError(variable)
	}
	return newError(t.target)
}

// errorTestOf returns the test of an error that cond is.
func errorTestOf(cond ssa.Value) (test errorTest, ok bool) {
	switch x := cond.(type) {
	case *ssa.BinOp:
		if x.Op != token.EQL && x.Op != token.NEQ || !isError(x.X.Type()) && !isError(x.Y.Type()) {
			return errorTest{}, false
		}
		err, target := x.X, x.Y
		if engine.IsNilConst(err) || isGlobal(err) && !isGlobal(target) && !engine.IsNilConst(target) {
			err, target = target, err
		}
		return errorTest{err: err, isNil: engine.IsNilConst(target), op: x.Op, target: target, exact: true}, isError(err.Type())
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		if engine.SSAFuncIs(callee, "errors.Is") {
			return errorTest{err: x.Call.Args[0], op: token.EQL, target: x.Call.Args[1]}, true
		}
		if engine.SSAFuncIs(callee, "os.IsNotExist", "os.IsExist", "os.IsPermission", "os.IsTimeout") {
			return errorTest{err: x.Call.Args[0], op: token.EQL, name: callee.Name()}, true
		}
	}
	return errorTest{}, false
}

func isGlobal(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return false
	}
	_, ok = load.X.(*ssa.Global)
	return ok
}
