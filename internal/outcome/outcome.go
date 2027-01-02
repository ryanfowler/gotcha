package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// Analyzer finds the functions that can fail for a reason outside of the program, and exports a fact for each of them.
// Its result is a *Results.
var Analyzer = &analysis.Analyzer{
	Name:     "gotchaoutcomes",
	Doc:      "finds the functions that can fail for a reason outside of the program, and those that possibly do not return",
	Requires: []*analysis.Analyzer{engine.Analyzer},
	FactTypes: []analysis.Fact{
		new(facts.CanFail), new(facts.AlwaysFails), new(facts.SeldomSucceeds), new(facts.HoldsObject),
		new(facts.ForwardsResponse), new(facts.MayStop), new(facts.NeverFails), new(facts.GivesNeverFailing),
	},
	ResultType: reflect.TypeFor[*Results](),
	Run: func(pass *analysis.Pass) (any, error) {
		r := &Results{pass: pass, prog: pass.ResultOf[engine.Analyzer].(*engine.Program)}
		r.never.examine(pass, r.prog.Funcs)
		r.failures.examine(r)
		r.examineStops()
		for fn, stop := range r.stops {
			if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj && obj.Pkg() == pass.Pkg {
				pass.ExportObjectFact(obj, stop)
			}
		}
		r.failures.export(pass)
		return r, nil
	},
}

// Results answers questions about the branches of the functions of a package. Several goroutines can use it at the same
// time.
type Results struct {
	pass     *analysis.Pass
	prog     *engine.Program
	failures failures // complete after the run of the analyzer
	never    neverFailing
	stops    map[*ssa.Function]*facts.MayStop

	shapes   sync.Map                         // *ssa.Function to *shape
	branches sync.Map                         // *ssa.If to *branchInfo
	last     [purposes]atomic.Pointer[memory] // of the last search with each purpose; see memoryOf

	pure  sync.Map // *ssa.Function to bool; see isPure
	types typeNames

	routes routes // see restricts

	usesOnce    sync.Once
	packageUses *packageUses // see uses
	sources     sync.Map     // asked to costed
	exact       sync.Map     // sources for an exact search; see held.go
	chains      sync.Map     // see chainsTo
	stacks      sync.Map     // stack to the only object for it
	ordered     sync.Map     // the instruction to its ways; see waysTo
	runners     sync.Map     // the question to map[*ssa.Function]bool; see runnersOf
	changers    sync.Map     // the place to map[*ssa.Function]bool; see changersOf
	parts       sync.Map     // the values of fields, by load; see partsIn
	callersOnce sync.Once
	callers     map[*ssa.Function][]*ssa.Function // see callersOf
	dynamic     map[string][]*ssa.Function        // the functions that call an interface or a function value; see dynamicKey
	origins     sync.Map                          // ssa.Value to []any; see originsOf
	premises    sync.Map                          // *ssa.BasicBlock to []premise; see around
	related     sync.Map                          // *ssa.Function to *relations
	states      sync.Map                          // *ssa.Call to []any; see stateOf
	withErrors  sync.Map                          // *ssa.Function to *relations; see relatedWithErrors

	replaced sync.Map // ssa.Instruction to bool; see isReplaced

	doubts sync.Map // askedDoubt to doubtOfBlock; see DoubtAt
	dead   sync.Map // *ssa.BasicBlock to *Open; see deadInside

	steps   sync.Map // *ssa.If to int; see neverStep
	failing sync.Map // *ssa.Function to bool; see failsInEachRun
	runs    sync.Map // *ssa.BasicBlock to blockRun; see blockRuns
}

// branchInfo has what is the same for each way to a branch, and what does not depend on the functions that can fail.
type branchInfo struct {
	first     int  // the step that starts an iteration, if isLoop is true
	isLoop    bool // see iterates
	isEmpty   bool // the loop never has an iteration; see isAlwaysEmpty and isEmptied
	unfailing int  // the step that needs the error of a call that never fails, or -1; see ImpossibleEdges

	fullOnce    sync.Once // guards the fields below, which failures.examine does not need
	isExamined  bool      // see isExaminedLoop
	stopsAt     int       // the step that always ends with a panic or with the end of the process, or -1
	alwaysAsked bool      // each run of the function gets to the branch
	never       int       // the step that the package never takes, because its code settles the condition, or -1; see engine.Program.Settled

	emptyLoop atomic.Pointer[int] // see Results.emptyLoop
}

func (r *Results) branchOf(branch *ssa.If) *branchInfo {
	if known, ok := r.branches.Load(branch); ok {
		return known.(*branchInfo)
	}
	info := &branchInfo{stopsAt: -1, never: -1, unfailing: r.never.failedStep(branch, nil)}
	info.first, info.isLoop = r.iterates(branch)
	list := listOfLoop(branch)
	info.isEmpty = list != nil && isAlwaysEmpty(list, nil)
	if _, list := iterationOf(branch.Cond); list != nil {
		info.isEmpty = info.isEmpty || isEmptied(list)
	}
	actual, _ := r.branches.LoadOrStore(branch, info)
	return actual.(*branchInfo)
}

func (r *Results) fullBranchOf(branch *ssa.If) *branchInfo {
	info := r.branchOf(branch)
	info.fullOnce.Do(func() {
		if holds, ok := r.prog.Settled(branch.Cond); ok && holds {
			info.never = 1
		} else if ok {
			info.never = 0
		}
		if info.isLoop {
			info.isExamined = r.isExaminedLoop(branch)
		}
		if step, list := iterationOf(branch.Cond); list != nil && info.never < 0 && r.IsNeverSet(list) {
			info.never = step
		}
		b := branch.Block()
		if first, second := r.fails(b.Succs[0]), r.fails(b.Succs[1]); first != second {
			if second {
				info.stopsAt = 1
			} else {
				info.stopsAt = 0
			}
			info.alwaysAsked = !returnsWithout(b.Parent().Blocks[0], b)
		}
	})
	return info
}

// emptyLoop returns the step that starts an iteration, if the branch is the condition of a loop that never has one: no call of the function
// gives it a list with an element, or a limit above the start. It returns -1 for each other branch, also if the package does not have all calls.
func (r *Results) emptyLoop(branch *ssa.If) int {
	info := r.branchOf(branch)
	known := info.emptyLoop.Load()
	if known == nil {
		step, never := r.sourcesFor(branch.Parent()).neverStarts(&relations{}, branch)
		if !never {
			step = -1
		}
		known = &step
		info.emptyLoop.Store(known)
	}
	return *known
}

// shape returns the shape of fn. r can be nil.
func (r *Results) shape(fn *ssa.Function) *shape {
	if r == nil {
		return shapeOf(fn)
	}
	known, ok := r.shapes.Load(fn)
	if !ok {
		known, _ = r.shapes.LoadOrStore(fn, shapeOf(fn))
	}
	return known.(*shape)
}

// Open is a step of a way that possibly no run takes: a branch that needs the result Holds, or a call that possibly does not return.
type Open struct {
	Branch *ssa.If
	Holds  bool
	Call   ssa.CallInstruction // nil for a branch
}

// kindOf returns who selects the step after the branch of block b on a way that knows d at the end of b. q is the question of the
// condition. For First, Loop, and Ends, first is the index of the first step. Without a draft, no earlier condition examined the values.
func (r *Results) kindOf(d *draft, branch *ssa.If, q question) (kind Kind, first int) {
	b := branch.Block()
	if i, ok := r.loopStep(branch); ok {
		if d != nil && (r.fullBranchOf(branch).isExamined || !d.hasFreeSource(branch.Cond)) {
			return Ends, i
		}
		return Loop, i
	}
	free := d == nil || d.isFree(q)
	if b.Succs[0].Comment == "rangeint.body" { // the condition before the first iteration of for range n
		if !free || d != nil && !d.hasFreeSource(branch.Cond) {
			return All, 0
		}
		return First, 0
	}
	if i, ok := r.failureStep(branch); ok {
		return First, i // the error is never nil in any run
	}
	if d != nil {
		if holds, ok := d.usualStatus(q); ok && free {
			if holds {
				return First, 0
			}
			return First, 1
		}
	}
	fails, other, otherStep, isError := r.errorSides(d, branch, q)
	if free && (fails && other || d != nil && d.isAboutRequest(q) || !isError && (r.outside(branch.Cond, b) || d != nil && d.isOutside(q))) {
		return Any, 0
	}
	// A function that always panics, or that always ends the process, has no use. Thus the other step is possible, if each run of the
	// function gets to the condition. After a failure, a condition can know about the failure.
	if info := r.fullBranchOf(branch); info.stopsAt >= 0 && info.alwaysAsked && (d == nil || !d.isExamined(d.term(branch.Cond), true)) {
		return First, 1 - info.stopsAt
	}
	if free && other {
		return First, otherStep
	}
	if free && fails {
		return First, 1 - otherStep
	}
	return All, 0
}

// WayToReturn is WayPast for a run that gets to one of the return statements rets. reached has the ones for which open is the answer: the
// statement of a sure run if there is one. A run can also surely return, but a condition that is not clear selects the statement:
//
//	if s.isOpen {
//		return nil
//	}
//	return errClosed
//
// Then reached has only the statements of which the run surely gets to one, and open is nil. Otherwise it has the first statement with a way. It
// is empty if there is no way.
func (r *Results) WayToReturn(from ssa.Instruction, rets []*ssa.Return, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (reached []*ssa.Return, open *Open) {
	cand := reachableReturns(from, rets, stop, blocked)
	if len(cand) == 0 {
		return nil, nil
	}
	if len(cand) == 1 {
		step, found := r.WayPast(from, cand[0], stop, blocked)
		if !found {
			return nil, nil
		}
		return cand[:1], step
	}
	fn := from.Parent()
	inSet := func(list []*ssa.Return) func(ssa.Instruction) bool {
		blocks := make([]bool, len(fn.Blocks))
		for _, ret := range list {
			blocks[ret.Block().Index] = true
		}
		return func(instr ssa.Instruction) bool {
			if !blocks[instr.Block().Index] {
				return false
			}
			_, ok := instr.(*ssa.Return)
			return ok
		}
	}
	isSure := func(list []*ssa.Return) bool {
		step, found := r.wayPast(from, inSet(list), stop, blocked)
		return found && step == nil
	}
	stepAll, foundAll := r.wayPast(from, inSet(cand), stop, blocked)
	if !foundAll {
		return nil, nil
	}
	var forced map[*ssa.Return]bool
	if stepAll == nil {
		if hit, f, ok := r.forcedReturns(from, cand, stop, blocked); ok {
			if len(hit) >= 2 && len(f) == len(hit) {
				return hit, nil
			}
			forced = f
		}
	}
	for _, ret := range cand {
		step, found := r.WayPast(from, ret, stop, blocked)
		if !found {
			continue
		}
		if step == nil {
			return []*ssa.Return{ret}, nil
		}
		if reached = append(reached, ret); open == nil {
			open = step
		}
	}
	if len(reached) < 2 || !isSure(reached) {
		return reached[:min(1, len(reached))], open
	}
	for _, ret := range slices.Clone(reached) {
		if forced[ret] {
			continue
		}
		others := slices.DeleteFunc(slices.Clone(reached), func(other *ssa.Return) bool { return other == ret })
		if isSure(others) {
			reached = others
		}
	}
	return reached, nil
}

// reachableReturns returns the subset of rets (in their original order) that a
// CFG path from after from can reach without passing stop or a blocked edge.
func reachableReturns(from ssa.Instruction, rets []*ssa.Return, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) []*ssa.Return {
	if len(rets) == 0 {
		return nil
	}
	fn := from.Parent()
	want := make([]bool, len(fn.Blocks))
	for _, ret := range rets {
		want[ret.Block().Index] = true
	}
	seen := make([]bool, len(fn.Blocks))
	reached := make([]bool, len(fn.Blocks))
	var work []*ssa.BasicBlock

	scan := func(b *ssa.BasicBlock, start int) {
		for _, instr := range b.Instrs[start:] {
			if want[b.Index] {
				if _, ok := instr.(*ssa.Return); ok {
					reached[b.Index] = true
					return
				}
			}
			if stop != nil && stop(instr) {
				return
			}
		}
		for _, succ := range b.Succs {
			if !seen[succ.Index] && (blocked == nil || !blocked(b, succ)) {
				seen[succ.Index] = true
				work = append(work, succ)
			}
		}
	}

	p := After(from)
	scan(p.Block, p.Index)
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		scan(b, 0)
	}

	var out []*ssa.Return
	for _, ret := range rets {
		if reached[ret.Block().Index] {
			out = append(out, ret)
		}
	}
	return out
}

// forcedReturns runs one walk to all returns in cand and reports which returns
// are reached (in cand order) and which of them cannot be removed without
// breaking the sureness of the walk. ok is false if the walk hit its node limit
// or did not prove sureness.
func (r *Results) forcedReturns(from ssa.Instruction, cand []*ssa.Return, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (hit []*ssa.Return, forced map[*ssa.Return]bool, ok bool) {
	fn := from.Parent()
	inCand := make([]bool, len(fn.Blocks))
	for _, ret := range cand {
		inCand[ret.Block().Index] = true
	}
	w := Way{
		Start:   After(from),
		Stop:    stop,
		Blocked: blocked,
		sources: r.sourcesFor(fn),
		leads:   leading(fn, func(b *ssa.BasicBlock) bool { return inCand[b.Index] }),
	}
	steps := Steps[struct{}]{Visit: func(instr ssa.Instruction, at struct{}) (struct{}, Verdict) {
		if inCand[instr.Block().Index] {
			if _, isRet := instr.(*ssa.Return); isRet {
				return at, Occurs
			}
		}
		if stop != nil && stop(instr) {
			return at, Prevented
		}
		return at, Continues
	}}
	k := newWalk(r, w, steps)
	k.run(struct{}{})
	if k.memory != nil {
		r.keepMemory(k.memory)
	}
	if k.limited {
		w.blind, w.sources = true, nil
		k = newWalk(r, w, steps)
		k.run(struct{}{})
		if k.limited {
			return nil, nil, false
		}
	}
	if len(k.ends) == 0 {
		return nil, nil, false
	}
	sure := k.sure()
	if !sure[0] && (len(k.first) == 0 || slices.ContainsFunc(k.first, func(id int) bool { return !sure[id] })) {
		return nil, nil, false
	}
	seen := make(map[*ssa.Return]bool, len(cand))
	for _, instr := range k.at {
		if ret, isRet := instr.(*ssa.Return); isRet {
			seen[ret] = true
		}
	}
	for _, ret := range cand {
		if seen[ret] {
			hit = append(hit, ret)
		}
	}
	forcedNodes := func(roots ...int) []bool {
		f := make([]bool, len(k.nodes))
		work := make([]int, 0, len(roots))
		for _, id := range roots {
			if !f[id] {
				f[id] = true
				work = append(work, id)
			}
		}
		for len(work) > 0 {
			u := work[len(work)-1]
			work = work[:len(work)-1]
			node := &k.nodes[u]
			if node.End || len(node.Next) == 0 {
				continue
			}
			switch {
			case len(node.Next) == 1 || node.Kind == All || node.Kind == Ends:
				for _, next := range node.Next {
					if !f[next] {
						f[next] = true
						work = append(work, next)
					}
				}
			case node.Kind == First && len(node.Next) == 2:
				if next := node.Next[0]; !f[next] {
					f[next] = true
					work = append(work, next)
				}
			}
		}
		return f
	}
	var f0, fFirst []bool
	if sure[0] {
		f0 = forcedNodes(0)
	}
	if len(k.first) > 0 {
		fFirst = forcedNodes(k.first...)
	}
	forced = make(map[*ssa.Return]bool, len(hit))
	for i, end := range k.ends {
		if (f0 == nil || f0[end]) && (fFirst == nil || fFirst[end]) {
			if ret, isRet := k.at[i].(*ssa.Return); isRet {
				forced[ret] = true
			}
		}
	}
	return hit, forced, true
}

// WayPast looks for a run that gets from the instruction after from to the instruction to of the same function, and that runs no instruction for
// which stop is true and takes no step for which blocked is true. blocked can be nil. open is nil if such a run surely exists. Otherwise it is a
// step that possibly prevents this. found is false if there is no way.
func (r *Results) WayPast(from, to ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (open *Open, found bool) {
	return r.wayPast(from, func(instr ssa.Instruction) bool { return instr == to }, stop, blocked)
}

// GetsToOne reports whether a run surely gets from the instruction from to one of the instructions ends of the same function, and
// runs no instruction for which stop is true. The conditions of the way can select which one.
func (r *Results) GetsToOne(from ssa.Instruction, ends []ssa.Instruction, stop func(ssa.Instruction) bool) bool {
	open, found := r.wayPast(from, func(instr ssa.Instruction) bool { return slices.Contains(ends, instr) }, stop, nil)
	return found && open == nil
}

func (r *Results) wayPast(from ssa.Instruction, end, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (open *Open, found bool) {
	return r.search(Way{Start: After(from), Stop: stop, Blocked: blocked}, end)
}

// HasRun reports whether a run gets from the instruction after from to one of the instructions ends of the same function, and runs no
// instruction for which stop is true and takes no step for which blocked is true. If the search does not know, the result is true.
//
// The conditions before from can give a large function too many places. The search then starts again at from, and knows nothing about them.
func (r *Results) HasRun(from ssa.Instruction, ends []ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (has bool) {
	fn := from.Parent()
	w := Way{Start: After(from), Blocked: blocked, leads: leading(fn, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(ends, func(end ssa.Instruction) bool { return end.Block() == b })
	})}
	steps := Steps[struct{}]{Visit: func(instr ssa.Instruction, at struct{}) (struct{}, Verdict) {
		switch {
		case slices.Contains(ends, instr):
			has = true
			return at, Occurs
		case has || stop(instr): // one run is sufficient
			return at, Prevented
		}
		return at, Continues
	}}
	_, limited := walkOnce(r, w, struct{}{}, steps)
	if limited && !has {
		w.memory = r.memoryOf(fn, completeSearch)
		w.from = (&draft{memory: w.memory}).finish()
		w.limit = 16 * maxNodes
		_, limited = walkOnce(r, w, struct{}{}, steps)
	}
	return has || limited
}

// WayTo is WayPast for a run that gets from the instruction from to the instruction to of the same function. If from is
// nil, the run starts with the function. A run that gets to from has the results of the conditions around it. free is true
// for a branch that has the result that the way needs in some run. stop and free can be nil.
func (r *Results) WayTo(from, to ssa.Instruction, stop func(ssa.Instruction) bool, free func(branch *ssa.If, holds bool) bool) (open *Open, found bool) {
	w := Way{Stop: stop, Free: free, Start: Place{to.Parent().Blocks[0], 0}}
	if from != nil {
		w.Start = After(from)
	}
	return r.search(w, func(instr ssa.Instruction) bool { return instr == to })
}

// search looks for a run of w that gets to an instruction for which end is true.
func (r *Results) search(w Way, end func(ssa.Instruction) bool) (open *Open, found bool) {
	return search(r, w, end, struct{}{}, Steps[struct{}]{})
}

// search is Results.search with a state, which is start at the start of the way. steps has no function Visit.
func search[M comparable](r *Results, w Way, end func(ssa.Instruction) bool, start M, steps Steps[M]) (open *Open, found bool) {
	steps.Visit = func(instr ssa.Instruction, at M) (M, Verdict) {
		switch {
		case end(instr):
			return at, Occurs
		case w.Stop != nil && w.Stop(instr):
			return at, Prevented
		}
		return at, Continues
	}
	w.leads = leading(w.Start.Block.Parent(), func(b *ssa.BasicBlock) bool { return slices.ContainsFunc(b.Instrs, end) })
	// If a run gets to an end for each result of the conditions, or for none, it is not necessary to know about the conditions.
	blind := w
	blind.blind, blind.Free = true, nil
	if way := Walk(r, blind, start, Steps[M]{Visit: steps.Visit}); way == nil {
		return nil, false
	} else if way.Open == nil {
		if steps.decide == nil {
			open = r.noRunTo(w.Start.next())
		}
		return open, true
	}
	way := Walk(r, w, start, steps)
	if way == nil {
		return nil, false
	}
	return way.Open, true
}

// usualStatus returns the only answer to the question q for a usual status, if q is about the status of a response. A server can also send
// a different status, thus the other answer is possible. See status.go for the runs that need it.
func (d *draft) usualStatus(q question) (holds, ok bool) {
	if key := d.terms[q.about].key; q.ask != asksNumber || key.op != opStatus || !d.isServerStatus(key) {
		return false, false
	}
	usual := d.numbers(q.about).and(usualStatuses)
	in, out := len(usual.and(q.nums)) > 0, len(usual.and(q.nums.others())) > 0
	return in != q.inverse, in != out
}

// isOutside reports whether something outside of the program decides the question q, so that each answer is possible.
func (d *draft) isOutside(q question) bool {
	key := d.terms[q.about].key
	switch key.op {
	case opValue:
		if result, ok := key.v.(*ssa.Extract); ok && result.Index == 0 && q.ask == asksNumber {
			_, ok := result.Tuple.(*ssa.Select)
			return ok
		}
	}
	return false
}

// isServerStatus reports whether a server selects the status with the key.
func (d *draft) isServerStatus(key termKey) bool {
	response := d.terms[key.a].key.v
	return response != nil && d.outcomes.failures.givesResponse(response, 0)
}

// errorTestOf returns the test of an error that is the term with the key. The error of the test is a value, or nil if the way does not know
// which value it is.
func (d *draft) errorTestOf(key termKey) (test errorTest, ok bool) {
	test.op = token.EQL
	switch key.op {
	case opIs, opEqual:
		if d.errorName(key.b) == "" {
			return errorTest{}, false
		}
		test.exact = key.op == opEqual
		test.variable, _ = d.terms[key.b].key.v.(*ssa.Global)
	case opKind:
		test.name = key.s
	default:
		return errorTest{}, false
	}
	if err := d.terms[key.a].key; err.op == opValue && isError(err.v.Type()) {
		test.err = err.v
	}
	return test, true
}

// errorSides tells which results a condition about an error can have. fails tells that a failure outside of the program gives an error, or
// the error that the condition looks for. other tells that the call can succeed, or that it can also fail with a different error; the
// function then takes otherStep. ok is false if the condition is not about an error.
func (r *Results) errorSides(d *draft, branch *ssa.If, q question) (fails, other bool, otherStep int, ok bool) {
	cond, holds := engine.PeelNot(branch.Cond, true)
	test, ok := errorTestOf(cond)
	if ok {
		if fails, other = r.sidesOf(d, test); holds != ((test.op == token.EQL) == test.isNil) {
			otherStep = 1
		}
	}
	if d == nil || fails && other || q.known != unknown {
		return fails, other, otherStep, ok
	}
	// The way can know which error a variable holds.
	held, isTest := d.errorTestOf(d.terms[q.about].key)
	if q.ask == asksNil {
		key := d.terms[q.about].key
		if held = (errorTest{op: token.EQL, isNil: true}); key.op == opValue && isError(key.v.Type()) {
			held.err, isTest = key.v, true
		}
	}
	if !isTest || held.err == nil || held.err == test.err {
		return fails, other, otherStep, ok
	}
	otherStep = 0
	if q.inverse == held.isNil {
		otherStep = 1
	}
	heldFails, heldOther := r.sidesOf(d, held)
	return fails || heldFails, other || heldOther, otherStep, true
}

// errorName returns the name of the error that a package variable holds.
func errorName(variable *ssa.Global) string {
	return errorNameIn(variable.Pkg.Pkg.Path(), variable.Name())
}

// errorNameIn is errorName for the variable name of the package with the path.
func errorNameIn(path, name string) string {
	if path == "os" || path == "io/fs" || path == "internal/oserror" {
		return name
	}
	return path + "." + name
}

// errorName returns the name of the error in the package variable t, as errorName does, or "".
func (d *draft) errorName(t int) string {
	key := d.terms[t].key
	if global, ok := key.v.(*ssa.Global); ok && key.op == opError {
		return errorName(global)
	}
	if key.op != opError {
		return ""
	}
	dot := strings.LastIndex(key.s, ".")
	return errorNameIn(key.s[:dot], key.s[dot+1:])
}

// hasFreeSource reports whether no earlier condition examined the values that decide if a loop with the condition cond has an
// iteration. The counter of the loop does not decide this.
func (d *draft) hasFreeSource(cond ssa.Value) bool {
	return !slices.ContainsFunc(leavesOf(cond), func(leaf ssa.Value) bool {
		switch x := leaf.(type) {
		case *ssa.Phi:
			if isChanged(x) {
				return false
			}
		case *ssa.BinOp:
			return false
		}
		f, _ := d.facts.get(d.term(leaf))
		return f.marked
	})
}

// Fails reports whether the instruction runs only after a result of a call that something outside of the program decides, such as
// the error of a query. The nearest condition around the instruction tells this.
func (r *Results) Fails(instr ssa.Instruction) bool {
	for b := instr.Block(); len(b.Preds) == 1; b = b.Preds[0] {
		from := b.Preds[0]
		if branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If); ok {
			return r.outside(branch.Cond, from)
		}
	}
	return false
}

func isReturn(instr ssa.Instruction) bool {
	_, ok := instr.(*ssa.Return)
	return ok
}

// DoubtAt returns the assumption with which a run of the function of instr gets to instr, or "" if one surely does. found is false if no
// run does: then, instr is dead code.
func (r *Results) DoubtAt(instr ssa.Instruction) (doubt string, found bool) {
	d := r.doubtOf(instr.Block(), false)
	return d.text, d.found
}

// ShortDoubtAt is DoubtAt, but first looks for a short way with few conditions. It can find a run at which the search of DoubtAt comes to a
// limit.
func (r *Results) ShortDoubtAt(instr ssa.Instruction) (doubt string, found bool) {
	if d := r.doubtOf(instr.Block(), true); d.text == "" {
		return "", d.found
	}
	return r.DoubtAt(instr)
}

// NeedsAt returns the sources of the values that the way to instr needs. It is only for a way without a doubt; see DoubtAt.
func (r *Results) NeedsAt(instr ssa.Instruction) []Source {
	return r.doubtOf(instr.Block(), false).needs
}

func (r *Results) doubtOf(b *ssa.BasicBlock, isBrief bool) doubtOfBlock {
	if b.Index == 0 {
		return doubtOfBlock{found: true}
	}
	key := askedDoubt{b, isBrief}
	if known, ok := r.doubts.Load(key); ok {
		return known.(doubtOfBlock)
	}
	// Each run to the block also gets to the block that dominates it.
	var d doubtOfBlock
	if around := b.Idom(); around != nil {
		d = r.doubtOf(around, isBrief)
	}
	if d.found && d.text == "" || b.Idom() == nil {
		s := r.newSources()
		var open *Open
		if s.brief = isBrief; isBrief {
			s.level = briefLevel
			var can Possibility
			if can, open = s.getsTo(b); can == Impossible {
				d = r.doubtOf(b, false)
				r.doubts.Store(key, d)
				return d
			}
			d.found = true
		} else {
			open, d.found = s.wayInto(nil, b.Instrs[0], nil, nil)
		}
		if d.needs = s.needs; open == nil && d.found {
			open = r.excludes(b.Instrs[0])
		}
		if open != nil {
			d.text = Doubt(r.pass.Fset, open)
		}
	}
	r.doubts.Store(key, d)
	return d
}

type askedDoubt struct {
	block   *ssa.BasicBlock
	isBrief bool
}

type doubtOfBlock struct {
	text  string
	found bool
	needs []Source
}

// loopStep is iterates with a memory. r can be nil.
func (r *Results) loopStep(branch *ssa.If) (iteration int, ok bool) {
	if r == nil {
		return 0, false
	}
	info := r.branchOf(branch)
	return info.first, info.isLoop
}

// iterates reports whether branch asks for the next iteration of a loop, and which step starts it. The question is one
// for an element, or one about a counter.
func (r *Results) iterates(branch *ssa.If) (iteration int, ok bool) {
	b := branch.Block()
	if !r.prog.LoopBlocks(b.Parent())[b] {
		return 0, false
	}
	first, second := leadsTo(b.Succs[0], b), leadsTo(b.Succs[1], b)
	if first == second {
		return 0, false
	}
	if second {
		iteration = 1
	}
	cond, _ := engine.PeelNot(branch.Cond, true)
	switch x := cond.(type) {
	case *ssa.Extract:
		switch tuple := x.Tuple.(type) {
		case *ssa.Next:
			return iteration, true
		case *ssa.UnOp:
			return iteration, startsLoop(b) && tuple.Op == token.ARROW
		}
	case *ssa.BinOp:
		return iteration, iteration == 0 && countsUp(x, b.Succs[0]) || startsLoop(b) && (r.isCounter(x.X, b) || r.isCounter(x.Y, b))
	case *ssa.Call:
		// A method such as Next of sql.Rows, or Scan of bufio.Scanner.
		args := len(x.Call.Args)
		if x.Call.IsInvoke() {
			args++
		}
		return iteration, startsLoop(b) && x.Call.Signature().Recv() != nil && args == 1
	}
	return 0, false
}

// isExaminedLoop reports whether a condition before the loop with the branch reads the field or the package variable that decides if the loop has
// an iteration. A walk knows the conditions about local values; see hasFreeSource.
func (r *Results) isExaminedLoop(branch *ssa.If) bool {
	if _, isCall := branch.Cond.(*ssa.Call); isCall {
		return false
	}
	places := slices.DeleteFunc(slices.Clone(r.originsOf(branch.Cond)), func(origin any) bool {
		switch origin.(type) {
		case engine.FieldKey, *ssa.Global, *ssa.Parameter:
			return false
		}
		return true
	})
	if len(places) == 0 {
		return false
	}
	loop := branch.Block()
	return slices.ContainsFunc(loop.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		other, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		return ok && b != loop && share(places, r.originsOf(other.Cond)) && leadsTo(b, loop) && !leadsTo(loop, b)
	})
}

// listOfLoop returns the call that gives the list, or the number, for a statement such as for range list, if a function gives it directly.
func listOfLoop(branch *ssa.If) *ssa.Call {
	cond := branch.Cond
	if _, list := iterationOf(cond); list != nil {
		call, _ := list.(*ssa.Call)
		return call
	}
	if x, ok := cond.(*ssa.BinOp); ok && x.Op == token.LSS && branch.Block().Succs[0].Comment == "rangeint.body" {
		call, _ := x.Y.(*ssa.Call)
		return call
	}
	return nil
}

// isAlwaysEmpty reports whether each return statement of the function that the call runs gives an empty list, or the number 0.
// through has the functions that lead to the call: a recursive call gives no other list.
func isAlwaysEmpty(call *ssa.Call, through []*ssa.Function) bool {
	callee := engine.Declared(call.Call.StaticCallee())
	if slices.Contains(through, callee) {
		return true
	}
	through = append(slices.Clip(through), callee)
	return callee != nil && len(through) <= maxChain && callee.Recover == nil && len(callee.Blocks) > 0 && callee.Signature.Results().Len() == 1 && every(callee.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			return true
		}
		if x, ok := ret.Results[0].(*ssa.MakeMap); ok {
			return len(*x.Referrers()) == 1 && len(*call.Referrers()) == 1 // no code adds an entry
		}
		result, ok := ret.Results[0].(*ssa.Call)
		return ok && isAlwaysEmpty(result, through) || isEmptyList(ret.Results[0])
	})
}

// isEmptyList reports whether v is a slice without elements, a nil map, or a number that is not positive.
func isEmptyList(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return x.IsNil() || x.Value != nil && x.Value.Kind() == constant.Int && constant.Sign(x.Value) <= 0
	case *ssa.Slice:
		if end, ok := x.High.(*ssa.Const); ok {
			return end.Int64() == 0
		}
		array, ok := engine.Deref(x.X.Type()).Underlying().(*types.Array)
		return ok && array.Len() == 0
	}
	return false
}

// isEmptied reports whether the code removes all elements from the list directly before it reads the list, as in s.items = s.items[:0].
func isEmptied(list ssa.Value) bool {
	load, ok := list.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	before := load.Block().Instrs
	for _, instr := range slices.Backward(before[:slices.Index(before, ssa.Instruction(load))]) {
		switch x := instr.(type) {
		case *ssa.Store:
			return sameExpression(x.Addr, load.X) && isEmptyList(x.Val)
		case ssa.CallInstruction:
			return false // the call can add elements
		}
	}
	return false
}

// startsLoop reports whether block b asks for each iteration of a loop statement. A condition in an iteration can also end
// the loop, but possibly it never does:
//
//	for i := range 3 {
//		if i == 5 {
//			return
//		}
//	}
func startsLoop(b *ssa.BasicBlock) bool { return strings.HasSuffix(b.Comment, ".loop") }

// isCounter reports whether v is a number that each iteration of the loop with the first block b changes.
func (r *Results) isCounter(v ssa.Value, b *ssa.BasicBlock) bool {
	if sum, ok := v.(*ssa.BinOp); ok && (sum.Op == token.ADD || sum.Op == token.SUB) {
		v = sum.X
	}
	phi, ok := v.(*ssa.Phi)
	return ok && phi.Block() == b && isChanged(phi)
}

// isChanged reports whether an iteration adds a number to phi, or subtracts one.
func isChanged(phi *ssa.Phi) bool {
	basic, ok := phi.Type().Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsInteger != 0 && slices.ContainsFunc(phi.Edges, func(edge ssa.Value) bool {
		change, ok := edge.(*ssa.BinOp)
		return ok && change.X == phi && (change.Op == token.ADD || change.Op == token.SUB)
	})
}

// countsUp reports whether test is the condition at the end of an iteration of a loop such as for range n. next is the
// first block of the next iteration.
func countsUp(test *ssa.BinOp, next *ssa.BasicBlock) bool {
	sum, ok := test.X.(*ssa.BinOp)
	if !ok || test.Op != token.LSS || sum.Op != token.ADD {
		return false
	}
	phi, ok := sum.X.(*ssa.Phi)
	return ok && phi.Block() == next && isChanged(phi)
}

// fails reports whether each path from b ends with a panic or with the end of the process. The code of an endless loop does
// not fail.
func (r *Results) fails(b *ssa.BasicBlock) bool {
	loops := r.prog.LoopBlocks(b.Parent())
	return !reaches(b, func(b *ssa.BasicBlock) bool { return loops[b] || isReturn(b.Instrs[len(b.Instrs)-1]) })
}

func leadsTo(from, to *ssa.BasicBlock) bool {
	return reaches(from, func(b *ssa.BasicBlock) bool { return b == to })
}

func reaches(from *ssa.BasicBlock, found func(*ssa.BasicBlock) bool) bool {
	return found(from) || engine.BlockReaches(from, found)
}

// outside reports whether something outside of the program decides the condition cond of block b, so that each result is
// possible.
func (r *Results) outside(cond ssa.Value, b *ssa.BasicBlock) bool {
	cond, _ = engine.PeelNot(cond, true)
	if test, ok := errorTestOf(cond); ok {
		return test.isNil && r.failures.isOpen(test.err, make(map[ssa.Value]bool))
	}
	switch x := cond.(type) {
	case *ssa.BinOp:
		if index, ok := x.X.(*ssa.Extract); ok && index.Index == 0 {
			if sel, ok := index.Tuple.(*ssa.Select); ok {
				return selectable(sel, x.Y)
			}
		}
		response := statusOf(x.X)
		if response == nil || !isConst(x.Y) {
			if response = statusOf(x.Y); !isConst(x.X) {
				return false
			}
		}
		return response != nil && r.failures.givesResponse(response, 0) && !r.shape(x.Parent()).setsStatus
	}
	return false
}

// selectable reports whether the case of sel with the index can run: see NeverReady.
func selectable(sel *ssa.Select, index ssa.Value) bool {
	i, ok := index.(*ssa.Const)
	return ok && i.Int64() >= 0 && i.Int64() < int64(len(sel.States)) && !NeverReady(sel, sel.States[i.Int64()])
}

func isConst(v ssa.Value) bool {
	_, ok := v.(*ssa.Const)
	return ok
}

// statusOf returns the response whose status v is, or whose class of the status, as in resp.StatusCode/100. It returns nil for a different
// value.
func statusOf(v ssa.Value) ssa.Value {
	if div, ok := v.(*ssa.BinOp); ok && div.Op == token.QUO && isConst(div.Y) {
		v = div.X
	}
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil
	}
	field, ok := load.X.(*ssa.FieldAddr)
	if !ok || !isResponse(field.X) {
		return nil
	}
	if variable, ok := engine.FieldVar(field); !ok || variable.Name() != "StatusCode" {
		return nil
	}
	if load, ok := field.X.(*ssa.UnOp); ok && load.Op == token.MUL {
		if only, ok := engine.SoleValue(load.X); ok {
			return only // a function literal captures the variable of the response
		}
	}
	return field.X
}

func isResponse(v ssa.Value) bool { return engine.TypeIs(v.Type(), "*net/http.Response") }

// valuesOf returns the values that the code assigns to a variable, also in function literals. known is false if other code
// can get the address of the variable.
func valuesOf(variable ssa.Value) (values []ssa.Value, known bool) {
	known = true
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != variable {
				known = false
				continue
			}
			values = append(values, x.Val)
		case *ssa.MakeClosure:
			fn := x.Fn.(*ssa.Function)
			for i, binding := range x.Bindings {
				if binding == variable {
					more, ok := valuesOf(fn.FreeVars[i])
					values, known = append(values, more...), known && ok
				}
			}
		case *ssa.UnOp, *ssa.DebugRef:
		default:
			known = false
		}
	}
	return values, known
}

var errorType = types.Universe.Lookup("error").Type()

func isError(t types.Type) bool { return types.Identical(t, errorType) }
