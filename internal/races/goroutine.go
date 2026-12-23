package races

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// relay updates the release signals of each spawned goroutine access in s
// with signals relayed by s itself. Both diagnostic checking and fact
// export rely on these updated release masks.
func (c *checker) relay(s *summary) {
	if s == nil || len(s.spawns) == 0 {
		return
	}
	for _, g := range s.spawns {
		for i, x := range g.accesses {
			g.accesses[i].release = s.relayed(x.release)
		}
	}
}

func withinRefinedBudget(s *summary) bool {
	if len(s.spawns) == 0 {
		return false
	}
	totalSpawnAcc := 0
	for _, g := range s.spawns {
		totalSpawnAcc += len(g.accesses)
	}
	if totalSpawnAcc > maxRefinedSpawnAccesses {
		return false
	}
	return totalSpawnAcc*(len(s.accesses)+totalSpawnAcc) <= maxRefinedPairs
}

// checkGoroutines reports the races between the goroutines that the
// function of s and its callees start, and between these goroutines and
// the function itself.
func (c *checker) checkGoroutines(s *summary) {
	if s == nil || len(s.spawns) == 0 {
		return
	}
	// Always relay the cached summary first so exportFacts matches FactsOnly.
	c.relay(s)
	if s.localTruncatedAccesses || s.localTruncatedSpawns {
		var refined *summary
		if c.refinements < maxRefinements {
			c.refinements++
			if cand := c.refineSummary(s.fn, s.ctx); cand != nil && withinRefinedBudget(cand) {
				refined = cand
			}
		}
		if refined != nil {
			if s.localTruncatedAccesses {
				c.meter.resolveAccessTruncation(s.truncAccessPos, !refined.localTruncatedAccesses)
			}
			if s.localTruncatedSpawns {
				c.meter.resolveSpawnTruncation(s.truncSpawnPos, !refined.localTruncatedSpawns)
			}
			s = refined
			c.relay(s)
			c.meter.refined(s.fn.Pos())
		} else {
			if s.localTruncatedAccesses {
				c.meter.resolveAccessTruncation(s.truncAccessPos, false)
			}
			if s.localTruncatedSpawns {
				c.meter.resolveSpawnTruncation(s.truncSpawnPos, false)
			}
		}
	}
	self := make([]access, 0, len(s.accesses))
	entry := c.locks[s.fn]
	for _, y := range s.accesses {
		// The caller of fn can signal after fn returns.
		y.release |= s.afterAt(y.at) | byCancel | bySignal
		if entry != nil && (len(entry.Entry.Locks) > 0 || len(entry.Entry.Maybe) > 0 || entry.Entry.Unknown || entry.Entry.Async) {
			y.held = y.held.union(heldLocks{callerLock: true})
		}
		if len(s.ctx) > 0 {
			// The memory can be that of a caller, and so can the lock.
			y.held = y.held.union(heldLocks{unknownLock: true})
		}
		self = append(self, y)
	}

	// done holds an access to the memory that has a finding: one for each
	// variable is enough.
	var done []access
	found := func(x, y access, trigger, msg string, evidence []report.Evidence) {
		done = append(done, x)
		// Another function can call the same code and see the same race.
		xp, yp := x.reportPos(), y.reportPos()
		pair := [2]token.Pos{min(xp, yp), max(xp, yp)}
		if !c.pairs[pair] {
			c.pairs[pair] = true
			rule, title := report.RuleGoroutineRace, fmt.Sprintf("data race on %s", x.loc)
			switch x.use {
			case useChannel:
				rule, title = report.RuleCloseRace, fmt.Sprintf("channel %s is closed while another goroutine can use it", x.loc)
			case useWaitGroup:
				rule, title = report.RuleWGAddInGoroutine, fmt.Sprintf("%s.Wait can run before %s.Add", x.loc, x.loc)
			case useWaitGroupDone:
				rule, title = report.RuleWGAddAfterGo, fmt.Sprintf("%s.Done can run before %s.Add", x.loc, x.loc)
			}
			if tr := c.cfg.Trace; tr != nil {
				tr.Record(c.pass.Fset.Position(x.pos), rule+" candidate before report filters")
				tr.Record(c.pass.Fset.Position(y.pos), rule+" candidate before report filters")
			}
			if x.appendLen != 0 || y.appendLen != 0 {
				msg += ". The append reuses spare capacity in the shared backing array. Clip the destination slice before appending or synchronize the accesses."
				title = "append races on the backing array at " + x.loc.String()
			}
			if x.limit != nil {
				msg += "; " + x.limit.Text
			}
			f := c.emit(s.fn, rule, yp, x.loc.String(), title, msg, evidence)
			if f == nil {
				return
			}
			if rule == report.RuleGoroutineRace {
				f.Consequence = raceConsequence(x, y, f.Consequence)
			}
			f.Trigger = cmp.Or(trigger, f.Trigger)
			if x.open || y.open {
				f.Assume("The call through an interface or a function value runs the function that this package supplies.")
			}
		}
	}
	// conflict resolves an append to the shared element before checking
	// order and deciding whether the memory already has a finding.
	conflict := func(x, y access) (access, access, bool) {
		if x.appendLen != 0 || y.appendLen != 0 {
			return c.appendConflict(x, y)
		}
		return x, y, x.use == y.use && (x.write || y.write) && !(x.atomic && y.atomic) && x.loc.Overlaps(y.loc)
	}
	settled := func(x, y access) bool {
		return slices.ContainsFunc(done, func(d access) bool {
			return d.use == x.use && (d.loc.Overlaps(x.loc) || d.loc.Overlaps(y.loc))
		})
	}
	// live holds, for each goroutine, the accesses that can be evidence.
	live := make([][]access, len(s.spawns))
	for i, g := range s.spawns {
		live[i] = c.undecided(s, g)
	}
	for i, g := range s.spawns {
		if !g.how.besideParent() {
			continue
		}
		for _, y := range self {
			if x, ok := c.useBeforeStore(s, g, y); ok && !settled(x, y) {
				evidence := []report.Evidence{{Pos: g.pos, Label: "timer starts"}}
				evidence = addAccess(evidence, x, "in the timer function")
				evidence = addAccess(evidence, y, "after the timer starts")
				found(x, y, "", fmt.Sprintf(
					"%s is written here after the timer starts, and %s at %s by the function that the timer runs; no lock or synchronization orders the two accesses",
					y.loc, x.verb(), c.at(x.pos)), evidence)
			}
		}
		for _, x := range live[i] {
			for _, y := range self {
				if c.storedTimer(g, y) != nil {
					continue // see useBeforeStore
				}
				if x.use == useWaitGroupDone && y.use == useWaitGroup && y.write {
					if x.loc.Overlaps(y.loc) &&
						!slices.ContainsFunc(done, func(d access) bool {
							return d.use == useWaitGroupDone && (d.loc.Overlaps(x.loc) || d.loc.Overlaps(y.loc))
						}) &&
						c.wgDoneRacesWithAddAfterGo(s, g, x, y) {
						evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
						evidence = addAccess(evidence, x, "in the goroutine")
						evidence = addAccess(evidence, y, "after the goroutine starts")
						found(x, y, "", fmt.Sprintf(
							"%s.Add is called here after the goroutine that starts at %s, which calls Done at %s; call Add before the go statement",
							y.loc, c.at(g.pos), c.at(x.pos)), evidence)
					}
					continue
				}
				x, y, ok := conflict(x, y)
				if !ok || strings.Contains(x.loc.Path, "[?]") && engine.SameSweep(y.at, g.at) {
					continue
				}
				if settled(x, y) {
					if x.use != useWaitGroup {
						c.meter.pair(x, y, silentReported)
					}
					continue
				}
				if x.use == useWaitGroup {
					if !c.wgAddRacesWithWait(s, g, x, y) {
						continue
					}
					evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
					evidence = addAccess(evidence, x, "in the goroutine")
					evidence = addAccess(evidence, y, "after the goroutine starts")
					found(x, y, "", fmt.Sprintf(
						"%s.Add is called at %s in the goroutine that starts at %s, and %s.Wait can run here before Add; call Add before the go statement",
						y.loc, c.at(x.pos), c.at(g.pos), y.loc), evidence)
					continue
				}
				why := c.racesWithStarter(s, g, x, y)
				c.meter.pair(x, y, why)
				if why != racy {
					continue
				}
				evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
				evidence = addAccess(evidence, x, "in the goroutine")
				evidence = addAccess(evidence, y, "after the goroutine starts")
				found(x, y, fmt.Sprintf("The goroutine runs %s at the same time as, or after, its starter runs %s.", c.at(x.pos), c.at(y.pos)), fmt.Sprintf(
					"%s is %s here and %s at %s in the goroutine that starts at %s; no lock or synchronization orders the two accesses",
					y.loc, y.verb(), x.verb(), c.at(x.pos), c.at(g.pos)), evidence)
			}
		}
	}
	c.checkTestFatal(s)
	c.checkTestEnd(s)
	for i, g := range s.spawns {
		for j, h := range s.spawns {
			if g.how != h.how {
				continue
			}
			if i == j && g.how.several() && g.at.Pos() != g.pos {
				// A callee starts the goroutines. The check of the
				// callee reports the races among them.
				continue
			}
			if i != j && g.how.joined() {
				continue
			}
			if i != j && g.how.onEvent() && (!g.scoped || !h.scoped || !g.scope.Same(h.scope)) {
				// Two HTTP handlers can run at the same time only if
				// one ServeMux serves both.
				continue
			}
			for _, x := range live[i] {
				if x.use == useWaitGroup || x.use == useWaitGroupDone {
					continue
				}
				for _, y := range live[j] {
					x, y, ok := conflict(x, y)
					if !ok {
						continue
					}
					if settled(x, y) {
						c.meter.pair(x, y, silentReported)
						continue
					}
					why := c.racesWithOther(s, g, x, h, y, i == j)
					c.meter.pair(x, y, why)
					if why == racy {
						// Report at a write: that is the access to change.
						if y.write {
							reportPair(c, g, h, x, y, i == j, found)
						} else {
							reportPair(c, h, g, y, x, i == j, found)
						}
					}
				}
			}
		}
	}
}

// raceConsequence returns what the race between x and y can do. A read tells
// how the code uses the value. otherwise is the result if that is not known.
func raceConsequence(x, y access, otherwise string) string {
	switch {
	case !x.write && x.effect != "":
		return x.effect
	case !y.write && y.effect != "":
		return y.effect
	}
	return cmp.Or(report.Worse(x.effect, y.effect), otherwise)
}

// checkTestFatal reports goroutines that call Fatal, Fatalf, FailNow, Skip,
// Skipf, or SkipNow on the enclosing test's *testing.T or *testing.B.
func (c *checker) checkTestFatal(s *summary) {
	if !c.cfg.enabled(report.RuleTestFatal) {
		return
	}
	var test engine.Location
	if c.isTestBody(s.fn) || c.isSynctestBody(s.fn) {
		test = engine.Location{Root: s.fn.Params[0]}
	} else if loc, ok := c.testCleanupTarget(s.fn); ok {
		test = loc
	} else {
		return
	}
	for _, g := range s.spawns {
		for _, x := range g.accesses {
			if x.use != useTestFatal || !x.loc.Same(test) {
				continue
			}
			startLabel := "goroutine starts"
			if g.how == byRunParallel {
				startLabel = "b.RunParallel starts goroutines"
			} else if g.how == byParallelSubtest {
				startLabel = "parallel subtest starts"
			}
			evidence := []report.Evidence{{Pos: g.pos, Label: startLabel}}
			c.emit(s.fn, report.RuleTestFatal, x.pos, x.loc.String(),
				fmt.Sprintf("%s calls Fatal/FailNow/Skip from a non-test goroutine", x.loc),
				fmt.Sprintf("%s calls Fatal, FailNow, or Skip in the goroutine that starts at %s; call it from the test goroutine instead",
					x.loc, c.at(g.pos)),
				addAccess(evidence, x, "in the goroutine"))
		}
	}
}

// directTestFatalAccess returns a useTestFatal access for a direct goroutine
// spawn of a fatal testing method (`go t.Fatal(...)`, `go t.FailNow()`,
// `wg.Go(t.FailNow)`, `f := t.FailNow; go f()`).
func (c *checker) directTestFatalAccess(call ssa.CallInstruction, value ssa.Value, enter signals) (access, bool) {
	if !c.cfg.enabled(report.RuleTestFatal) {
		return access{}, false
	}
	if goInstr, isGo := call.(*ssa.Go); isGo {
		m, recv := testMethod(goInstr)
		if m == nil {
			m, recv = c.customTestMethod(goInstr)
		}
		if m != nil && isFatalTestMethodName(m.Name()) {
			if l, ok := c.locator().Locate(recv); ok {
				return access{at: call, pos: call.Pos(), loc: l, use: useTestFatal, enter: enter}, true
			}
		}
	}
	v := value
	if load, ok := v.(*ssa.UnOp); ok && isLoad(load) {
		if sole, ok := engine.SoleValue(load.X); ok {
			v = sole
		}
	}
	mc, ok := v.(*ssa.MakeClosure)
	if !ok || len(mc.Bindings) == 0 {
		return access{}, false
	}
	fn, ok := mc.Fn.(*ssa.Function)
	if !ok || !strings.HasPrefix(fn.Synthetic, "bound method") {
		return access{}, false
	}
	m, ok := fn.Object().(*types.Func)
	if !ok || m.Pkg() == nil || m.Pkg().Path() != "testing" || !isFatalTestMethodName(m.Name()) {
		return access{}, false
	}
	recv := mc.Bindings[0]
	if f, ok := recv.(*ssa.FieldAddr); ok {
		recv = f.X
	}
	l, ok := c.locator().Locate(recv)
	if !ok {
		return access{}, false
	}
	return access{at: call, pos: call.Pos(), loc: l, use: useTestFatal, enter: enter}, true
}

// checkTestEnd reports the goroutines of a test that can use the test
// after it ends. Such a use panics, and can stop another test.
func (c *checker) checkTestEnd(s *summary) {
	if !c.isTestBody(s.fn) {
		return
	}
	test := engine.Location{Root: s.fn.Params[0]}
	for _, g := range s.spawns {
		if !g.how.besideParent() {
			continue
		}
		for _, x := range g.accesses {
			// A use under a condition, such as an error report, or after
			// a wait, can be one that does not happen late.
			if (x.use != useTest && x.use != useTestFatal) || !x.loc.Same(test) || x.maybe || !x.enter.has(byAny) {
				continue
			}
			late := func(ret *ssa.Return) bool { return s.reaches(g.at, ret, x.release, nil, c.hearing(s, g)) }
			if !g.leaves.has(x.release) || !slices.ContainsFunc(s.returns(), late) {
				continue
			}
			if x.release != 0 && c.hasCleanup(s.fn, x.release) {
				continue
			}
			evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
			c.emit(s.fn, report.RuleTestEnd, x.pos, x.loc.String(), fmt.Sprintf("%s is used after the test can end", x.loc), fmt.Sprintf(
				"%s is used in the goroutine that starts at %s, and the test can end before that; the use then panics",
				x.loc, c.at(g.pos)), addAccess(evidence, x, "in the goroutine"))
			break
		}
	}
}

// addAccess adds the calls that lead to an access, and the access, to an
// evidence chain.
func addAccess(evidence []report.Evidence, a access, where string) []report.Evidence {
	for _, pos := range a.calls {
		evidence = append(evidence, report.Evidence{Pos: pos, Label: "call " + where, Kind: report.StepCall})
	}
	return append(evidence, report.Evidence{Pos: a.pos, Label: fmt.Sprintf("%s %s %s", a.loc, a.verb(), where), Kind: report.StepConflict})
}

// reportPair reports a race between two goroutines, or between several
// that one statement starts.
func reportPair(c *checker, g, h spawn, x, y access, same bool, found func(x, y access, trigger, msg string, evidence []report.Evidence)) {
	if same {
		if g.how == byHTTPHandler {
			evidence := []report.Evidence{{Pos: g.pos, Label: "HTTP handler registered here runs concurrently per request"}}
			if x.pos != y.pos {
				evidence = addAccess(evidence, x, "in one request")
			}
			found(x, y, "Two requests run the handler at the same time.", fmt.Sprintf(
				"%s is %s by concurrent requests to the HTTP handler registered at %s; no lock or synchronization orders the accesses",
				y.loc, y.verb(), c.at(g.pos)), addAccess(evidence, y, "in each request"))
			return
		}
		startLabel := "the loop starts several goroutines here"
		startWhat := "the loop"
		if g.how == byRunParallel {
			startLabel = "b.RunParallel starts several goroutines here"
			startWhat = "b.RunParallel"
		}
		evidence := []report.Evidence{{Pos: g.pos, Label: startLabel}}
		if x.pos != y.pos {
			evidence = addAccess(evidence, x, "in one goroutine")
		}
		found(x, y, "Two of the goroutines run the marked code at the same time.", fmt.Sprintf(
			"%s is %s by several goroutines that %s starts at %s; no lock or synchronization orders the accesses",
			y.loc, y.verb(), startWhat, c.at(g.pos)), addAccess(evidence, y, "in each goroutine"))
		return
	}
	if g.how == byHTTPHandler {
		evidence := []report.Evidence{{Pos: g.pos, Label: "one HTTP handler registered here"}}
		evidence = addAccess(evidence, x, "in that handler")
		evidence = append(evidence, report.Evidence{Pos: h.pos, Label: "another HTTP handler registered here"})
		found(x, y, "Requests run the two handlers at the same time.", fmt.Sprintf(
			"%s is %s in the HTTP handler registered at %s and %s in the HTTP handler registered at %s; no lock or synchronization orders the two accesses",
			y.loc, y.verb(), c.at(h.pos), x.verb(), c.at(g.pos)), addAccess(evidence, y, "in the other handler"))
		return
	}
	evidence := []report.Evidence{{Pos: g.pos, Label: "one goroutine starts"}}
	evidence = addAccess(evidence, x, "in that goroutine")
	evidence = append(evidence, report.Evidence{Pos: h.pos, Label: "another goroutine starts"})
	found(x, y, "", fmt.Sprintf(
		"%s is %s in the goroutine that starts at %s and %s in the goroutine that starts at %s; no lock or synchronization orders the two accesses",
		y.loc, y.verb(), c.at(h.pos), x.verb(), c.at(g.pos)), addAccess(evidence, y, "in the other goroutine"))
}

// wgDoneRacesWithAddAfterGo reports whether wg.Done (x) inside goroutine g
// can run before wg.Add (y) in the starter function s.fn, causing a negative
// WaitGroup counter panic.
func (c *checker) wgDoneRacesWithAddAfterGo(s *summary, g spawn, x, y access) bool {
	if !y.write || x.maybe || unreachableBlock(y.at.Block()) {
		return false
	}
	if _, isGo := g.at.(*ssa.Go); !isGo {
		return false
	}
	if x.loc.Path == "" {
		alloc, ok := x.loc.Root.(*ssa.Alloc)
		if !ok || alloc.Parent() != s.fn {
			return false
		}
		info := c.inspectLocalWG(s.fn, alloc)
		if !info.ok || info.hasGoAdd || info.hasNonStarterSyncAdd {
			return false
		}
		if !info.noAddBeforeGo(s.fn, g.at) {
			return false
		}
		if !info.isFirstAdd(s.fn, y.at) {
			return false
		}
		return c.racesWithStarter(s, g, x, y) == racy
	}
	return c.fieldWGDoneRacesWithAddAfterGo(s, g, x, y)
}

// noAddBeforeGo reports whether none of info.starterAdds can execute on any
// path from starter's entry block to goInstr without passing through goInstr.
func (info *localWGInfo) noAddBeforeGo(starter *ssa.Function, goInstr ssa.Instruction) bool {
	if info.noAddBefore == nil {
		info.noAddBefore = make(map[ssa.Instruction]bool)
	}
	if res, cached := info.noAddBefore[goInstr]; cached {
		return res
	}
	res := computeNoAddBeforeGo(starter, info.starterAdds, goInstr)
	info.noAddBefore[goInstr] = res
	return res
}

func computeNoAddBeforeGo(starter *ssa.Function, starterAdds []ssa.Instruction, goInstr ssa.Instruction) bool {
	if len(starter.Blocks) == 0 {
		return false
	}
	addSet := make(map[ssa.Instruction]bool, len(starterAdds))
	for _, a := range starterAdds {
		addSet[a] = true
	}
	goBlock := goInstr.Block()
	seen := make([]bool, len(starter.Blocks))
	work := []*ssa.BasicBlock{starter.Blocks[0]}
	seen[starter.Blocks[0].Index] = true
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		for _, instr := range b.Instrs {
			if instr == goInstr {
				break
			}
			if addSet[instr] {
				return false
			}
		}
		if b == goBlock {
			continue
		}
		for _, succ := range b.Succs {
			if !seen[succ.Index] {
				seen[succ.Index] = true
				work = append(work, succ)
			}
		}
	}
	return true
}

// isFirstAdd reports whether y is a starter Add that no other starter Add can
// precede on any path in starter.
func (info *localWGInfo) isFirstAdd(starter *ssa.Function, y ssa.Instruction) bool {
	if info.firstAdds == nil {
		info.firstAdds = computeFirstAdds(starter, info.starterAdds)
	}
	return info.firstAdds[y]
}

// computeFirstAdds returns the subset of starterAdds that no other Add in
// starterAdds can precede. Uses an O(V+E) forward propagation over starter's CFG.
func computeFirstAdds(starter *ssa.Function, starterAdds []ssa.Instruction) map[ssa.Instruction]bool {
	res := make(map[ssa.Instruction]bool, len(starterAdds))
	if len(starterAdds) == 0 {
		return res
	}
	if len(starterAdds) == 1 {
		res[starterAdds[0]] = true
		return res
	}
	addSet := make(map[ssa.Instruction]bool, len(starterAdds))
	for _, a := range starterAdds {
		addSet[a] = true
	}
	n := len(starter.Blocks)
	firstInBlock := make([]ssa.Instruction, n)
	countInBlock := make([]int, n)
	for _, b := range starter.Blocks {
		for _, instr := range b.Instrs {
			if addSet[instr] {
				if countInBlock[b.Index] == 0 {
					firstInBlock[b.Index] = instr
				}
				countInBlock[b.Index]++
			}
		}
	}

	// Propagate which distinct Add(s) can reach each block's entry.
	// nil = none, multi = >=2 distinct Adds, otherwise the single reaching Add.
	var multi = new(ssa.Alloc) // unique sentinel ssa.Instruction
	inSrc := make([]ssa.Instruction, n)
	work := make([]*ssa.BasicBlock, 0, len(starterAdds))
	push := func(succ *ssa.BasicBlock, src ssa.Instruction) {
		cur := inSrc[succ.Index]
		if cur == multi || cur == src {
			return
		}
		if cur == nil {
			inSrc[succ.Index] = src
		} else {
			inSrc[succ.Index] = multi
		}
		work = append(work, succ)
	}
	for _, b := range starter.Blocks {
		if countInBlock[b.Index] == 0 {
			continue
		}
		src := firstInBlock[b.Index]
		if countInBlock[b.Index] > 1 {
			src = multi
		}
		for _, succ := range b.Succs {
			push(succ, src)
		}
	}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		src := inSrc[b.Index]
		for _, succ := range b.Succs {
			push(succ, src)
		}
	}
	for _, a := range starterAdds {
		idx := a.Block().Index
		if firstInBlock[idx] == a && (inSrc[idx] == nil || inSrc[idx] == a) {
			res[a] = true
		}
	}
	return res
}

// wgAddRacesWithWait reports whether wg.Add (x) inside goroutine g can race
// with wg.Wait (y) in the starter function s.fn. To guarantee zero false
// positives, g.at must be a direct go statement in s.fn, and wg must be a
// closed-world local WaitGroup (or closed-world unexported struct-field
// WaitGroup) with no wg.Go and no synchronous wg.Add outside the goroutines.
func (c *checker) wgAddRacesWithWait(s *summary, g spawn, x, y access) bool {
	if !x.write || y.write || x.maybe {
		return false
	}
	if _, isGo := g.at.(*ssa.Go); !isGo {
		return false
	}
	if x.loc.Path == "" {
		alloc, ok := x.loc.Root.(*ssa.Alloc)
		if !ok || alloc.Parent() != s.fn {
			return false
		}
		info := c.inspectLocalWG(s.fn, alloc)
		if !info.ok || len(info.starterAdds) > 0 || info.hasNonStarterSyncAdd {
			return false
		}
		return c.racesWithStarter(s, g, x, y) == racy
	}
	return c.fieldWGAddRacesWithWait(s, g, x, y)
}

type fieldWGInfo struct {
	escaped     bool
	hasSyncAdd  bool
	addsByFunc  map[*ssa.Function][]ssa.Instruction
	noAddBefore map[ssa.Instruction]bool
	firstAdds   map[ssa.Instruction]bool
}

func (c *checker) fieldWGAddRacesWithWait(s *summary, g spawn, x, y access) bool {
	if len(y.calls) != 0 || strings.ContainsRune(x.loc.Path, '[') {
		return false
	}
	fk, ok := waitGroupFieldKey(y.at)
	if !ok {
		return false
	}
	info := c.inspectFieldWGs()[fk]
	if info == nil || info.escaped || info.hasSyncAdd {
		return false
	}
	return c.racesWithStarter(s, g, x, y) == racy
}

func (c *checker) fieldWGDoneRacesWithAddAfterGo(s *summary, g spawn, x, y access) bool {
	if len(y.calls) != 0 || strings.ContainsRune(x.loc.Path, '[') {
		return false
	}
	fk, ok := waitGroupFieldKey(y.at)
	if !ok {
		return false
	}
	info := c.inspectFieldWGs()[fk]
	if info == nil || info.escaped || len(info.addsByFunc) != 1 {
		return false
	}
	starterAdds := info.addsByFunc[s.fn]
	if len(starterAdds) == 0 {
		return false
	}
	if info.noAddBefore == nil {
		info.noAddBefore = make(map[ssa.Instruction]bool)
	}
	noBefore, cached := info.noAddBefore[g.at]
	if !cached {
		noBefore = computeNoAddBeforeGo(s.fn, starterAdds, g.at)
		if noBefore {
			// A struct field retains its counter across calls, so an earlier
			// call to s.fn could have taken a different branch to prime s.wg.
			// Require every Add in s.fn to be reachable from g.at.
			for _, a := range starterAdds {
				if !engine.MayPrecede(g.at, a, nil) {
					noBefore = false
					break
				}
			}
		}
		info.noAddBefore[g.at] = noBefore
	}
	if !noBefore {
		return false
	}
	if info.firstAdds == nil {
		info.firstAdds = computeFirstAdds(s.fn, starterAdds)
	}
	if !info.firstAdds[y.at] {
		return false
	}
	return c.racesWithStarter(s, g, x, y) == racy
}

// waitGroupFieldKey returns the FieldKey of an unexported non-pointer
// sync.WaitGroup struct field accessed by a WaitGroup method call/defer.
func waitGroupFieldKey(instr ssa.Instruction) (engine.FieldKey, bool) {
	call, ok := instr.(ssa.CallInstruction)
	if !ok || call.Common().IsInvoke() || len(call.Common().Args) == 0 {
		return engine.FieldKey{}, false
	}
	v := call.Common().Args[0]
	for {
		ct, ok := v.(*ssa.ChangeType)
		if !ok {
			break
		}
		v = ct.X
	}
	fa, ok := v.(*ssa.FieldAddr)
	if !ok || !isWaitGroupPtrType(fa.Type()) {
		return engine.FieldKey{}, false
	}
	fk, ok := engine.ResolveFieldKey(fa)
	if !ok || token.IsExported(fk.FieldName) || strings.ContainsRune(fk.FieldName, '.') {
		return engine.FieldKey{}, false
	}
	return fk, true
}

func isWaitGroupPtrType(t types.Type) bool {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := types.Unalias(ptr.Elem()).(*types.Named)
	return ok && named.Obj() != nil && named.Obj().Pkg() != nil &&
		named.Obj().Pkg().Path() == "sync" && named.Obj().Name() == "WaitGroup"
}

// inspectFieldWGs lazily builds closed-world usage summaries for all
// unexported non-pointer sync.WaitGroup struct fields in the package.
func (c *checker) inspectFieldWGs() map[engine.FieldKey]*fieldWGInfo {
	if c.fieldWGs != nil {
		return c.fieldWGs
	}
	c.fieldWGs = make(map[engine.FieldKey]*fieldWGInfo)
	get := func(fk engine.FieldKey) *fieldWGInfo {
		info := c.fieldWGs[fk]
		if info == nil {
			info = &fieldWGInfo{}
			c.fieldWGs[fk] = info
		}
		return info
	}
	onlyGoNamed := c.computeOnlyGoNamedFuncs()
	for _, fn := range c.prog.Funcs {
		if len(fn.Blocks) == 0 {
			continue
		}
		onlyGo := isOnlyGoClosure(fn) || onlyGoNamed[fn]
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				fa, ok := instr.(*ssa.FieldAddr)
				if !ok || !isWaitGroupPtrType(fa.Type()) {
					continue
				}
				fk, ok := engine.ResolveFieldKey(fa)
				if !ok || token.IsExported(fk.FieldName) || strings.ContainsRune(fk.FieldName, '.') {
					continue
				}
				info := get(fk)
				if info.escaped {
					continue
				}
				if fa.Referrers() == nil {
					continue
				}
				for _, ref := range *fa.Referrers() {
					switch r := ref.(type) {
					case *ssa.DebugRef:
					case *ssa.Call, *ssa.Defer:
						common := r.(ssa.CallInstruction).Common()
						if common.IsInvoke() || len(common.Args) == 0 || common.Args[0] != fa {
							info.escaped = true
							continue
						}
						callee := common.StaticCallee()
						if callee == nil {
							info.escaped = true
							continue
						}
						m, ok := callee.Object().(*types.Func)
						if !ok || !isWaitGroupMethod(m) {
							info.escaped = true
							continue
						}
						switch m.Name() {
						case "Wait", "Done":
						case "Add":
							if !isNegativeConstAdd(common) {
								if info.addsByFunc == nil {
									info.addsByFunc = make(map[*ssa.Function][]ssa.Instruction)
								}
								info.addsByFunc[fn] = append(info.addsByFunc[fn], r)
								if !onlyGo {
									info.hasSyncAdd = true
								}
							}
						default: // including "Go"
							info.escaped = true
						}
					default:
						info.escaped = true
					}
				}
			}
		}
	}
	return c.fieldWGs
}

// computeOnlyGoNamedFuncs returns the set of unexported package-level
// functions and methods whose every source reference in the package is the
// callee of a go statement (never called synchronously, deferred, taken as a
// function/method value or expression, referenced in a global initializer,
// matching any interface method in the package, or marked with //go:linkname
// or //export).
func (c *checker) computeOnlyGoNamedFuncs() map[*ssa.Function]bool {
	goCalleeIdents := make(map[*ast.Ident]bool)
	directiveNames := make(map[string]bool)
	for _, file := range c.pass.Files {
		for _, cg := range file.Comments {
			for _, cm := range cg.List {
				text := cm.Text
				if strings.HasPrefix(text, "//go:linkname ") || strings.HasPrefix(text, "//export ") {
					fields := strings.Fields(text)
					if len(fields) >= 2 {
						directiveNames[fields[1]] = true
					}
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			gs, ok := n.(*ast.GoStmt)
			if !ok {
				return true
			}
			switch fun := ast.Unparen(gs.Call.Fun).(type) {
			case *ast.Ident:
				goCalleeIdents[fun] = true
			case *ast.SelectorExpr:
				goCalleeIdents[fun.Sel] = true
			}
			return true
		})
	}

	ifaceMethods := make(map[string]bool)
	recordIface := func(t types.Type) {
		if t == nil {
			return
		}
		if iface, ok := t.Underlying().(*types.Interface); ok {
			for i := range iface.NumMethods() {
				ifaceMethods[iface.Method(i).Name()] = true
			}
		}
	}
	for _, tv := range c.pass.TypesInfo.Types {
		recordIface(tv.Type)
	}
	for _, obj := range c.pass.TypesInfo.Defs {
		if tn, ok := obj.(*types.TypeName); ok {
			recordIface(tn.Type())
		}
	}

	goUsed := make(map[*types.Func]bool)
	nonGoUsed := make(map[*types.Func]bool)
	for id, obj := range c.pass.TypesInfo.Uses {
		fnObj, ok := obj.(*types.Func)
		if !ok || fnObj.Pkg() != c.pass.Pkg {
			continue
		}
		orig := fnObj.Origin()
		if orig.Exported() {
			continue
		}
		if goCalleeIdents[id] {
			goUsed[orig] = true
		} else {
			nonGoUsed[orig] = true
		}
	}

	res := make(map[*ssa.Function]bool)
	for _, fn := range c.prog.Funcs {
		if fn.Parent() != nil || fn.Synthetic != "" || fn.Origin() != nil {
			continue
		}
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj == nil || obj.Exported() {
			continue
		}
		orig := obj.Origin()
		if !goUsed[orig] || nonGoUsed[orig] || directiveNames[orig.Name()] {
			continue
		}
		if fn.Signature.Recv() != nil && ifaceMethods[orig.Name()] {
			continue
		}
		res[fn] = true
	}
	return res
}

// isOnlyGoClosure reports whether closure fn is only ever launched via a go
// statement (never called synchronously, deferred, stored, or passed as an arg).
func isOnlyGoClosure(fn *ssa.Function) bool {
	if fn.Parent() == nil || fn.Referrers() == nil {
		return false
	}
	foundGo := false
	checkRefs := func(v ssa.Value) bool {
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.Go:
				if r.Call.Value == v {
					foundGo = true
					continue
				}
				return false
			default:
				return false
			}
		}
		return true
	}
	for _, ref := range *fn.Referrers() {
		switch r := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.MakeClosure:
			if !checkRefs(r) {
				return false
			}
		case *ssa.Go:
			if r.Call.Value == fn {
				foundGo = true
				continue
			}
			return false
		default:
			return false
		}
	}
	return foundGo
}

type localWGInfo struct {
	ok                   bool
	starterAdds          []ssa.Instruction        // non-negative Add calls in starter
	hasNonStarterSyncAdd bool                     // non-negative Add in a synchronous closure or helper
	hasGoAdd             bool                     // non-negative Add inside a spawned goroutine
	noAddBefore          map[ssa.Instruction]bool // cached noAddBeforeGo per go instruction
	firstAdds            map[ssa.Instruction]bool // cached starterAdds with no other preceding Add
}

// inspectLocalWG verifies that every use of the local WaitGroup alloc is a
// direct Add/Done/Wait (or capture/go-arg/local-helper call leading only to
// those), with no wg.Go anywhere, and classifies every non-negative Add by
// whether it runs synchronously or inside a spawned goroutine.
func (c *checker) inspectLocalWG(starter *ssa.Function, alloc *ssa.Alloc) *localWGInfo {
	if c.localWGs == nil {
		c.localWGs = make(map[*ssa.Alloc]*localWGInfo)
	}
	if cached, ok := c.localWGs[alloc]; ok {
		return cached
	}
	info := &localWGInfo{}
	c.localWGs[alloc] = info
	type visitKey struct {
		v    ssa.Value
		inGo bool
	}
	seen := make(map[visitKey]bool)
	var visit func(v ssa.Value, inGo bool) bool
	visit = func(v ssa.Value, inGo bool) bool {
		k := visitKey{v: v, inGo: inGo}
		if seen[k] {
			return true
		}
		seen[k] = true
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case *ssa.ChangeType:
				if !visit(r, inGo) {
					return false
				}
			case *ssa.UnOp:
				if !isLoad(r) || !visit(r, inGo) {
					return false
				}
			case *ssa.Store:
				if r.Addr == v {
					continue
				}
				if val, sole := engine.SoleValue(r.Addr); sole && val == v {
					if !visit(r.Addr, inGo) {
						return false
					}
					continue
				}
				return false
			case *ssa.MakeClosure:
				fn, ok := r.Fn.(*ssa.Function)
				if !ok || !c.isLocal(fn) || r.Referrers() == nil {
					return false
				}
				var modes []bool
				for _, cref := range *r.Referrers() {
					switch cr := cref.(type) {
					case *ssa.DebugRef:
					case *ssa.Go:
						if cr.Call.Value != r {
							return false
						}
						modes = append(modes, true)
					case *ssa.Call, *ssa.Defer:
						if cr.(ssa.CallInstruction).Common().Value != r {
							return false
						}
						modes = append(modes, inGo)
					default:
						return false
					}
				}
				for i, b := range r.Bindings {
					if b != v {
						continue
					}
					if i >= len(fn.FreeVars) {
						return false
					}
					for _, childInGo := range modes {
						if !visit(fn.FreeVars[i], childInGo) {
							return false
						}
					}
				}
			case *ssa.Go:
				callee := r.Call.StaticCallee()
				if callee == nil || r.Call.IsInvoke() || !c.isLocal(callee) || len(r.Call.Args) != len(callee.Params) {
					return false
				}
				for i, arg := range r.Call.Args {
					if arg == v && !visit(callee.Params[i], true) {
						return false
					}
				}
			case *ssa.Call, *ssa.Defer:
				common := r.(ssa.CallInstruction).Common()
				callee := common.StaticCallee()
				if callee == nil || common.IsInvoke() {
					return false
				}
				if len(common.Args) > 0 && common.Args[0] == v {
					if m, ok := callee.Object().(*types.Func); ok && isWaitGroupMethod(m) {
						switch m.Name() {
						case "Wait", "Done":
							continue
						case "Add":
							if isNegativeConstAdd(common) {
								continue
							}
							if inGo {
								info.hasGoAdd = true
							} else if r.Parent() == starter {
								info.starterAdds = append(info.starterAdds, r)
							} else {
								info.hasNonStarterSyncAdd = true
							}
							continue
						default: // including "Go"
							return false
						}
					}
				}
				if !c.isLocal(callee) || len(common.Args) != len(callee.Params) {
					return false
				}
				for i, arg := range common.Args {
					if arg == v && !visit(callee.Params[i], inGo) {
						return false
					}
				}
			default:
				return false
			}
		}
		return true
	}
	info.ok = visit(alloc, false)
	return info
}

func isNegativeConstAdd(common *ssa.CallCommon) bool {
	if len(common.Args) != 2 {
		return false
	}
	k, ok := common.Args[1].(*ssa.Const)
	if !ok || k.Value == nil {
		return false
	}
	n, exact := constant.Int64Val(k.Value)
	return exact && n < 0
}

// racesWithStarter tells whether access x of the goroutine g can run at
// the same time as the later access y of the function that starts g.
func (c *checker) racesWithStarter(s *summary, g spawn, x, y access) silence {
	if x.held.excludes(y.held) {
		return silentLock
	}
	if x.claimed && c.claims(y.at) {
		return silentClaim
	}
	if sameOnce(g.once, y.once) && g.at != y.at {
		return silentClaim // another call of Do runs the code of y, or g does not start
	}
	if y.runsWithout(g) || c.restarts(s, g, x, y) || c.onlyBefore(s, g, y) || onlyUnset(g, y) || c.runsOnce(g, y) {
		return silentClaim
	}
	// Can an event after x be seen before y?
	after := relevant(x.release, y)
	if !g.leaves.has(after) || !y.enter.has(after) || !s.reaches(g.at, y.at, after, x.loc.Birth(), c.hearing(s, g)) {
		return silentJoin
	}
	if len(y.calls) == 0 && c.waitsInReturn(y, after) {
		return silentReturn
	}
	// Can an event after y be seen before x?
	if !c.entersWithoutStarter(s, g, x, relevant(y.release, x), y, after) {
		return silentWait
	}
	return racy
}

// runsWithout reports whether y is in a deferred call that no run of the function
// makes if it starts the goroutine g:
//
//	if ok {
//		go func() { close(ch) }()
//	} else {
//		defer close(ch)
//	}
func (y *access) runsWithout(g spawn) bool {
	d := y.deferred
	return d != nil && d.Parent() == g.at.Parent() && y.at.Parent() == d.Parent() &&
		!engine.MayPrecede(d, g.at, nil) && !engine.MayPrecede(g.at, d, nil)
}

// onlyBefore reports whether y runs only while a pointer is nil, and the same code
// sets the pointer before the function starts the goroutine g:
//
//	for msg := range in {
//		if msg.open {
//			if t.conn != nil {
//				return
//			}
//			t.open() // sets t.conn
//			go t.pump()
//		}
//	}
//
// After the start of g, a later iteration of the loop then does not get to y. No code
// can set the pointer to nil again.
func (c *checker) onlyBefore(s *summary, g spawn, y access) bool {
	if y.deferred != nil || !engine.Dominates(y.at, g.at) {
		return false
	}
	found := false
	engine.Conditions(y.at, func(branch *ssa.If, holds bool) {
		cmp, ok := branch.Cond.(*ssa.BinOp)
		if found || !ok || !(cmp.Op == token.EQL && holds || cmp.Op == token.NEQ && !holds) {
			return
		}
		load, ok := cmp.X.(*ssa.UnOp)
		if null, isConst := cmp.Y.(*ssa.Const); !ok || !isLoad(load) || !isConst || !null.IsNil() {
			return
		}
		field, ok := load.X.(*ssa.FieldAddr)
		if !ok {
			return
		}
		pointer, ok := c.locator().Locate(field)
		found = ok && oneObject(pointer) && !c.canReset(field) && slices.ContainsFunc(s.accesses, func(w access) bool {
			return w.write && w.at == y.at && w.loc.Same(pointer)
		})
	})
	return found
}

// onlyUnset reports whether y runs only while a local variable is nil, and the
// function gives the variable an object before it starts the goroutine g:
//
//	var results chan int
//	if len(jobs) > 0 {
//		results = make(chan int)
//		go func() { results <- work() }()
//	}
//	if results == nil {
//		results = make(chan int) // does not run after the start of g
//	}
func onlyUnset(g spawn, y access) bool {
	if y.deferred != nil {
		return false
	}
	found := false
	engine.Conditions(y.at, func(branch *ssa.If, holds bool) {
		cmp, ok := branch.Cond.(*ssa.BinOp)
		if found || !ok || !(cmp.Op == token.EQL && holds || cmp.Op == token.NEQ && !holds) {
			return
		}
		load, ok := cmp.X.(*ssa.UnOp)
		if null, isConst := cmp.Y.(*ssa.Const); !ok || !isLoad(load) || !isConst || !null.IsNil() {
			return
		}
		variable, ok := load.X.(*ssa.Alloc)
		found = ok && !remade(variable) && slices.ContainsFunc(objectStores(variable), func(set *ssa.Store) bool {
			return engine.Dominates(set, g.at)
		})
	})
	return found
}

// objectStores returns the stores to a local variable if each of them gives it a new
// object, so that the variable is not nil again after the first one. It returns nil if
// other code can change the variable.
func objectStores(variable *ssa.Alloc) []*ssa.Store {
	var sets []*ssa.Store
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
		case *ssa.Store:
			if x.Addr != variable || !isNewObject(x.Val) {
				return nil
			}
			sets = append(sets, x)
		case *ssa.MakeClosure:
			for i, bound := range x.Bindings {
				if bound == variable && !onlyLoaded(x.Fn.(*ssa.Function).FreeVars[i]) {
					return nil
				}
			}
		default:
			return nil
		}
	}
	return sets
}

// isNewObject reports whether v is an object that the function makes: it is not nil.
func isNewObject(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.MakeChan, *ssa.MakeMap, *ssa.MakeSlice, *ssa.MakeClosure, *ssa.Alloc:
		return true
	}
	return false
}

// onlyLoaded reports whether a closure only reads the variable that it captures.
func onlyLoaded(variable *ssa.FreeVar) bool {
	for _, ref := range *variable.Referrers() {
		switch ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
		default:
			return false
		}
	}
	return true
}

// runsOnce reports whether a flag permits only one run of y and of the start of g:
//
//	for range ticker.C {
//		if !started {
//			started = true
//			timer.Run() // changes the timer, and starts a goroutine that reads it
//		}
//	}
//
// No code can clear the flag, and each iteration of a loop reads the same flag.
func (c *checker) runsOnce(g spawn, y access) bool {
	if y.deferred != nil || y.at != g.at && !engine.Dominates(y.at, g.at) {
		return false
	}
	found := false
	engine.Conditions(y.at, func(branch *ssa.If, holds bool) {
		cond := branch.Cond
		if cmp, ok := cond.(*ssa.BinOp); ok && cmp.Op == token.EQL && isFalse(cmp.Y) { // started == false
			cond, holds = cmp.X, !holds
		}
		load, ok := cond.(*ssa.UnOp)
		if found || holds || !ok || !isLoad(load) {
			return
		}
		flag, ok := c.locator().Locate(load.X)
		if !ok || !oneObject(flag) || c.clears(load.X) {
			return
		}
		instrs := y.at.Block().Instrs
		for _, instr := range instrs[:slices.Index(instrs, y.at)] {
			store, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			set, ok := c.locator().Locate(store.Addr)
			found = found || ok && set.Same(flag) && isTrueValue(store.Val)
		}
	})
	return found
}

// oneObject reports whether l is the same variable in each iteration of a loop.
func oneObject(l engine.Location) bool {
	birth := l.Birth()
	return !strings.Contains(l.Path, "[") && (birth == nil || !remade(birth))
}

// remade reports whether each iteration of a loop makes a new variable at birth.
func remade(birth ssa.Instruction) bool {
	return engine.Reaches(birth, birth, func(ssa.Instruction) bool { return false }, nil)
}

func isFalse(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && k.Value.Kind() == constant.Bool && !constant.BoolVal(k.Value)
}

// clears reports whether other code can clear the flag at the address: a field, or a
// variable of the package.
func (c *checker) clears(flag ssa.Value) bool {
	switch x := flag.(type) {
	case *ssa.FieldAddr:
		v, ok := engine.FieldVar(x)
		return !ok || v.Exported() || c.canReset(x)
	case *ssa.Global:
		if x.Object() == nil || x.Object().Exported() {
			return true
		}
		// init has the initial values of the variables of the package.
		funcs := slices.Concat(c.prog.Funcs, []*ssa.Function{x.Pkg.Func("init")})
		return slices.ContainsFunc(funcs, func(fn *ssa.Function) bool { return clearsGlobal(fn, x) })
	}
	return true
}

// clearsGlobal reports whether fn can store a value other than true in the variable, or
// uses its address.
func clearsGlobal(fn *ssa.Function, flag *ssa.Global) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if x.Addr == flag && isTrueValue(x.Val) {
					continue
				}
			case *ssa.UnOp:
				continue // a load
			}
			if slices.ContainsFunc(instr.Operands(nil), func(op *ssa.Value) bool { return *op == flag }) {
				return true
			}
		}
	}
	return false
}

// canReset reports whether the package can store nil, or false, in the field.
func (c *checker) canReset(field *ssa.FieldAddr) bool {
	v, ok := engine.FieldVar(field)
	if !ok {
		return true
	}
	if sets, ok := c.resetFields[v]; ok {
		return sets
	}
	if c.resetFields == nil {
		c.resetFields = make(map[*types.Var]bool)
	}
	sets := c.findReset(v, field.X.Type().Underlying().(*types.Pointer).Elem())
	c.resetFields[v] = sets
	return sets
}

// findReset reports whether the package can store nil, or false, in the field v of the
// struct type owner.
func (c *checker) findReset(v *types.Var, owner types.Type) bool {
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if store, ok := instr.(*ssa.Store); ok && types.Identical(store.Val.Type(), owner) {
					return true
				}
				fa, ok := instr.(*ssa.FieldAddr)
				if !ok {
					continue
				}
				if other, ok := engine.FieldVar(fa); !ok || other != v {
					continue
				}
				for _, ref := range *fa.Referrers() {
					switch x := ref.(type) {
					case *ssa.DebugRef, *ssa.UnOp, *ssa.FieldAddr:
					case *ssa.Store:
						if x.Addr != fa || !isTrueValue(x.Val) && !engine.NeverNil(x.Val, x) {
							return true
						}
					default:
						return true // the address goes to other code
					}
				}
			}
		}
	}
	return false
}

// restarts reports whether y is in a call that starts the goroutine g again, and
// the function gets the signal that g sends after x. The code that gets the signal
// then changes a variable that decides the start, and the paths do not show it:
//
//	select {
//	case <-ended:
//		retry = time.After(pause)
//	case <-retry:
//		start()
//	}
func (c *checker) restarts(s *summary, g spawn, x, y access) bool {
	if x.release&bySignal == 0 || len(y.calls) == 0 ||
		!slices.ContainsFunc(s.spawns, func(h spawn) bool { return h.at == y.at && h.pos == g.pos }) {
		return false
	}
	gets := func(ch ssa.Value, at ssa.Instruction) bool {
		object := channelObject(ch)
		if object == nil || !engine.MayPrecede(at, y.at, nil) {
			return false
		}
		ops, _ := c.chanOps(object, false)
		return slices.ContainsFunc(ops, func(op ssa.Instruction) bool { return op.Parent() == g.body })
	}
	deciders := decidersOf(y.at)
	for _, b := range s.fn.Blocks {
		for _, instr := range b.Instrs {
			switch w := instr.(type) {
			case *ssa.UnOp:
				if w.Op == token.ARROW && gets(w.X, w) && deciders.changedAfter(w) {
					return true
				}
			case *ssa.Select:
				for _, st := range w.States {
					if st.Dir != types.RecvOnly || !gets(st.Chan, w) {
						continue
					}
					for _, arm := range s.fn.Blocks {
						if len(arm.Preds) == 1 && engine.SelectedCase(arm.Preds[0], arm) == st && deciders.changedAfter(arm.Instrs[0]) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// deciders holds the variables that decide if an instruction runs: the ones in the
// conditions of the instruction, and in the channel of its case of a select
// statement.
type deciders struct {
	at    ssa.Instruction
	phis  map[*ssa.Phi]bool
	cells map[ssa.Value]bool // the addresses of variables
}

func decidersOf(at ssa.Instruction) deciders {
	d := deciders{at: at, phis: make(map[*ssa.Phi]bool), cells: make(map[ssa.Value]bool)}
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		switch x := v.(type) {
		case *ssa.Phi:
			if !d.phis[x] {
				d.phis[x] = true
				for _, edge := range x.Edges {
					visit(edge)
				}
			}
		case *ssa.UnOp:
			if x.Op == token.MUL {
				d.cells[x.X] = true
			}
			visit(x.X)
		case *ssa.BinOp:
			visit(x.X)
			visit(x.Y)
		case *ssa.FieldAddr:
			visit(x.X) // the channel of a timer
		}
	}
	engine.Conditions(at, func(branch *ssa.If, _ bool) { visit(branch.Cond) })
	for b := at.Block(); b.Idom() != nil; b = b.Idom() {
		if len(b.Preds) == 1 {
			if st := engine.SelectedCase(b.Preds[0], b); st != nil {
				visit(st.Chan)
			}
		}
	}
	return d
}

// changedAfter reports whether the code that runs only after w changes one of the
// variables, or contains the instruction itself.
func (d deciders) changedAfter(w ssa.Instruction) bool {
	if engine.Dominates(w, d.at) {
		return true
	}
	for cell := range d.cells {
		if cell.Referrers() == nil {
			continue
		}
		for _, ref := range *cell.Referrers() {
			if store, ok := ref.(*ssa.Store); ok && store.Addr == cell && (store == w || engine.Dominates(w, store)) {
				return true
			}
		}
	}
	for phi := range d.phis {
		for i, pred := range phi.Block().Preds {
			if phi.Edges[i] != phi && w.Block().Dominates(pred) {
				return true
			}
		}
	}
	return false
}

// racesWithOther tells whether access x of the goroutine g can run at
// the same time as access y of the goroutine h, which starts later. same
// is true if one statement in a loop starts both. The result is racy, or
// the reason why the two accesses cannot run at the same time.
func (c *checker) racesWithOther(s *summary, g spawn, x access, h spawn, y access, same bool) silence {
	if x.held.excludes(y.held) {
		return silentLock
	}
	if x.claimed && y.claimed || same && !g.how.several() && (c.claims(g.at) || repeatsOnResult(g) || c.once(g.at)) {
		return silentClaim
	}
	if excludedByOnce(s, g, h, same) || g.at != h.at && (sameOnce(g.once, y.once) || sameOnce(h.once, x.once)) {
		return silentClaim
	}
	if !same && g.at != h.at && c.stoppedBy(s, h.at, x) {
		return silentClaim
	}
	birth := x.loc.Birth()
	after := relevant(x.release, y)
	if !c.entersWithoutHearing(s, h, y, after, g) || !c.entersWithoutHearing(s, g, x, relevant(y.release, x), h) {
		return silentWait
	}
	if same {
		for _, a := range []access{x, y} {
			if a.split {
				return silentSplit
			}
			for _, l := range a.splitOn {
				// A value that all the goroutines share does not
				// divide the work. For b.RunParallel and HTTP handlers, every
				// location visible in s is shared by all worker goroutines.
				if !g.how.several() && !s.reaches(g.at, g.at, 0, l.Birth(), nil) {
					return silentSplit
				}
			}
		}
		if g.how.several() {
			return racy
		}
	}
	if g.at == h.at && !same {
		// One call or go statement starts both. The check of the callee
		// knows in which order.
		return silentOneCall
	}
	if g.how.onEvent() && !same {
		if !engine.MayPrecede(g.at, h.at, nil) {
			return silentOneCall
		}
		return racy
	}
	if !g.leaves.has(after) || !h.starts.has(after) || !s.reaches(g.at, h.at, after, birth, c.hearing(s, g)) {
		return silentJoin
	}
	return racy
}

// repeatsOnResult reports whether the loop around the call that starts g
// decides from the result of the call whether it runs the call again, as in
//
//	for range attempts {
//		if err := subscribe(ch); err == nil {
//			return
//		}
//	}
//
// The callee can start its goroutine only in the calls after which the loop
// stops. Two iterations are then no evidence of two goroutines. This does
// not apply if each call starts the goroutine; see spawn.always.
func repeatsOnResult(g spawn) bool {
	call, ok := g.at.(*ssa.Call)
	if !ok || g.always {
		return false
	}
	// again reports whether the call can run after control enters b.
	again := func(b *ssa.BasicBlock) bool {
		return b.Instrs[0] == ssa.Instruction(call) ||
			engine.Reaches(b.Instrs[0], call, func(ssa.Instruction) bool { return false }, nil)
	}
	for _, b := range call.Parent().Blocks {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok || !engine.MayPrecede(call, branch, nil) || again(b.Succs[0]) == again(b.Succs[1]) {
			continue
		}
		if dependsOn(branch.Cond, call) {
			return true
		}
	}
	return false
}

// dependsOn reports whether the function can compute the value v from the
// value of source. The search follows the operands of each instruction. For
// a value that the function loads from memory, it follows the values that
// the function stores to the same variable or to the same field. The answer
// is true if the search is too long: the callers stay silent then.
func dependsOn(v, source ssa.Value) bool {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if v == source || len(seen) > 4*engine.MaxSteps {
			return true
		}
		instr, ok := v.(ssa.Instruction)
		if !ok || seen[v] {
			return false
		}
		seen[v] = true
		for _, op := range instr.Operands(nil) {
			if *op != nil && visit(*op) {
				return true
			}
		}
		load, ok := v.(*ssa.UnOp)
		if !ok || !isLoad(load) {
			return false
		}
		for _, b := range instr.Parent().Blocks {
			for _, other := range b.Instrs {
				if store, ok := other.(*ssa.Store); ok && sameCell(store.Addr, load.X) && visit(store.Val) {
					return true
				}
			}
		}
		return false
	}
	return visit(v)
}

// sameCell reports whether two addresses of one function can be the same
// memory, as far as their form tells: they are the same value, or the same
// field of a struct type, or the same element type of an array or slice.
func sameCell(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	switch x := a.(type) {
	case *ssa.FieldAddr:
		y, ok := b.(*ssa.FieldAddr)
		return ok && x.Field == y.Field && types.Identical(x.X.Type(), y.X.Type())
	case *ssa.IndexAddr:
		y, ok := b.(*ssa.IndexAddr)
		return ok && types.Identical(x.X.Type(), y.X.Type())
	}
	return false
}

// entersWithoutStarter reports whether access x in goroutine g can run without
// waiting on any signal in after that can come from s.fn after y.at (or from a
// caller after s.fn returns).
func (c *checker) entersWithoutStarter(s *summary, g spawn, x access, after channel, y access, xRelease channel) bool {
	if x.enter.has(after) {
		return true
	}
	if x.bodyAt == nil || g.body == nil || !x.calleeEnter.has(after) || !x.enter.has(after&^bySignal) {
		return false
	}
	return c.entersFrom(g, x, after, func(at ssa.Instruction) *hearing {
		return c.starterAfterHearing(s, g, y.at, at, xRelease)
	})
}

// entersWithoutHearing reports whether access a in listener can run without
// waiting on any signal in after that can come from speaker.
func (c *checker) entersWithoutHearing(s *summary, listener spawn, a access, after channel, speaker spawn) bool {
	if a.enter.has(after) {
		return true
	}
	if a.bodyAt == nil || listener.body == nil || !a.calleeEnter.has(after) || !a.enter.has(after&^bySignal) {
		return false
	}
	h := c.recvHearing(s, speaker)
	return c.entersFrom(listener, a, after, func(ssa.Instruction) *hearing { return h })
}

// entersFrom reports whether access a in goroutine g, and each go statement that
// leads to g, can run without a wait on the channels of after. hear returns the
// waits before an instruction that do not count.
func (c *checker) entersFrom(g spawn, a access, after channel, hear func(at ssa.Instruction) *hearing) bool {
	for _, l := range append([]launch{{g.body, a.bodyAt}}, g.outer...) {
		if f := c.flow(l.fn); f == nil || !f.enters(l.at, after, hear(l.at)) {
			return false
		}
	}
	return true
}

// relevant returns the channels that can order an access a after an event
// that is signaled on the given channels.
//
// A goroutine that holds a lock at an access took the lock for the access
// itself, and not to wait for another goroutine. Such a lock counts only
// if both goroutines hold it; see excludes.
func relevant(release channel, a access) channel {
	if len(a.held) > 0 {
		release &^= byLock
	}
	return release
}

// waitsInReturn reports whether y is part of a return statement that also
// waits for the goroutine, as in
//
//	return results, group.Wait()
//
// The language does not specify whether the variable is read before the
// call. The gc compiler reads it after the call, and much code relies on
// that. SSA form shows the other order.
func (c *checker) waitsInReturn(y access, after channel) bool {
	instrs := y.at.Block().Instrs
	for _, instr := range instrs[slices.Index(instrs, y.at)+1:] {
		if c.orders.of(instr).acquire&after != 0 && c.sameReturn(y.pos, instr.Pos()) {
			return true
		}
	}
	return false
}

// sameReturn reports whether one return statement contains both
// positions.
func (c *checker) sameReturn(a, b token.Pos) bool {
	found := false
	for _, file := range c.pass.Files {
		if a < file.FileStart || file.FileEnd < a {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil || found || a < n.Pos() || n.End() <= a {
				return false
			}
			if ret, ok := n.(*ast.ReturnStmt); ok {
				found = ret.Pos() <= b && b < ret.End()
			}
			return true
		})
	}
	return found
}
