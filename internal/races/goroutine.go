package races

import (
	"cmp"
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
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
		c.meter.resolved(s, refined)
		if refined != nil {
			s = refined
			c.relay(s)
			c.meter.refined(s.fn.Pos())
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

	done := make(foundAccesses)
	// start is the start of the goroutine, or nil if one statement starts both goroutines. second is the start of the other
	// goroutine, or nil if the function itself makes the access y.
	var start, second ssa.Instruction
	memoryRule := report.RuleGoroutineRace
	var assumes []string // see starterRacesByName
	const unrelated = report.RuleUnrelatedWait
	// likely has the first finding with an assumption for each memory, and waiting has their memory. They wait for the end of the search,
	// because a later pair of accesses can prove a race on the same memory. A function can have millions of pairs, so the search for a proof
	// examines only maxRepeats of them.
	const maxRepeats = 1000
	type finding struct {
		x, y access
		emit func()
	}
	var likely []finding
	waiting, repeats := make(foundAccesses), 0
	emitLikely := func() {
		for _, f := range likely {
			if !done.has(f.x, f.y) {
				f.emit()
			}
		}
		likely, waiting = nil, make(foundAccesses)
	}
	// isSettled reports whether the finding for the memory of x and y is known.
	isSettled := func(x, y access) bool {
		if !done.has(x, y) && waiting.has(x, y) {
			if repeats++; repeats == maxRepeats {
				emitLikely()
			}
		}
		return done.has(x, y)
	}
	found := func(g, h *spawn, x, y access, trigger, msg string, evidence []report.Evidence) {
		var steps *doubt // about a run that does the two steps in s.fn
		if start != nil {
			steps = c.doubtOfSteps(start, cmp.Or(second, y.step()), second != nil, y.loc)
			if steps == noRun && inVariable(x.loc, s.fn) {
				return // two calls of the function have different variables
			}
		}
		// Another function can call the same code and see the same race.
		xp, yp := x.reportPos(), y.reportPos()
		pair := [2]token.Pos{min(xp, yp), max(xp, yp)}
		isRepeat := waiting.has(x, y)
		if i, ok := c.startersAt[yp]; ok && !isRepeat && !slices.Contains(c.findings[i].Starters, claim.FuncID(s.fn)) {
			c.findings[i].Starters = append(c.findings[i].Starters, claim.FuncID(s.fn))
		}
		isHidden := c.pairs[pair] || c.reported[yp] || c.skip(yp) // emit gives no finding
		if isRepeat && isHidden {
			return
		}
		if c.pairs[pair] {
			done.add(x)
			return
		}
		var assumptions []string
		assume := func(text string) { assumptions = append(assumptions, text) }
		startsG, startsH := g.steps(y.loc), h.steps(y.loc)
		doubts := []*doubt{c.doubtOf(startsG), c.doubtOf(startsH), steps, c.doubtOf(x.steps, wayOf(startsG)...), c.doubtOf(y.steps, wayOf(startsH)...)}
		if slices.Contains(doubts, neverRuns) {
			return
		}
		own := &accessStep{at: y.step(), loc: y.loc} // the function itself makes the access y
		startY := own
		if h != nil {
			own, startY = nil, h.steps(y.loc)
		}
		pointer, same := c.doubtOfPointer(append(wayOf(g.steps(y.loc)), wayOf(x.steps)...), append(wayOf(startY), wayOf(y.steps)...))
		if !same {
			return
		}
		doubts = append(doubts, pointer)
		doubts = append(doubts, c.doubtOfState(s.fn, g.how.onEvent(), g.steps(y.loc), h.steps(y.loc), own, x.steps, y.steps))
		for _, d := range doubts {
			if d != nil {
				assume(d.text(c))
			}
		}
		assumptions = append(assumptions, assumes...)
		if g.scoped && g.scope == (engine.Location{}) && c.prog.SSA.Pkg.Pkg.Name() == "main" && !c.servesDefault() {
			assume("A server gives its requests directly to http.DefaultServeMux.")
		}
		if _, possibly := orderedByLock(&x, &y); possibly {
			if under := cmp.Or(x.under, y.under); under != nil {
				assume(fmt.Sprintf("%s holds no lock that orders the two accesses.", under.Name()))
			} else {
				assume("No function of a different package holds a lock that orders the two accesses.")
			}
		}
		turn := x.claimed.Excludes(y.claimed)
		switch {
		case h == nil:
			turn = x.claimed.Excludes(c.claims(y.at))
		case g.at == h.at:
			turn = max(turn, c.claims(g.at).Wait)
		}
		if turn != engine.NoWait {
			assume("More than one goroutine can get the turn that the accesses need.")
		}
		if x.open || y.open {
			assume("The call through an interface or a function value runs the function that this package supplies.")
		}
		usual := memoryRule
		emit := func() {
			done.add(x)
			c.pairs[pair] = true
			rule, title := usual, fmt.Sprintf("data race on %s", x.loc)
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
			c.startersAt[yp], f.Starters = len(c.findings)-1, []string{claim.FuncID(s.fn)}
			if rule == usual {
				f.Consequence = raceConsequence(x, y, f.Consequence)
			}
			f.Trigger = cmp.Or(trigger, f.Trigger)
			for _, text := range assumptions {
				f.Assume(text)
			}
		}
		switch {
		case len(assumptions) == 0 || isHidden || repeats >= maxRepeats:
			emit()
		case !isRepeat:
			likely = append(likely, finding{x, y, emit})
			waiting.add(x)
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
	besideStarter := func(g spawn, x, y access) {
		start, second = g.at, nil
		evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
		evidence = addAccess(evidence, x, "in the goroutine")
		evidence = addAccess(evidence, y, "after the goroutine starts")
		found(&g, nil, x, y, fmt.Sprintf("The goroutine runs %s at the same time as, or after, its starter runs %s.", c.at(x.pos), c.at(y.pos)), fmt.Sprintf(
			"%s is %s here and %s at %s in the goroutine that starts at %s; no lock or synchronization orders the two accesses",
			y.loc, y.verb(), x.verb(), c.at(x.pos), c.at(g.pos)), evidence)
	}
	besideOther := func(i, j int, x, y access) {
		g, h := s.spawns[i], s.spawns[j]
		if start, second = nil, nil; i != j || !g.how.several() {
			start, second = g.at, h.at // for one statement in a loop, both are the same
		}
		// Report at a write: that is the access to change.
		if y.write {
			reportPair(c, g, h, x, y, i == j, found)
		} else {
			reportPair(c, h, g, y, x, i == j, found)
		}
	}
	// assumeNoWait adds the assumptions of openWaits and openTimers to the finding, if there are some. g and h are the goroutines that make
	// the accesses of way and other, or nil for the function itself.
	assumeNoWait := func(from ssa.Instruction, g, h *spawn, way, other *accessStep, speaker string) {
		if assume := c.openWaits(from, way, other, speaker); assume != "" {
			assumes = append(assumes, assume)
		}
		full := func(g *spawn, way *accessStep) []ssa.Instruction {
			return append(wayOf(g.steps(engine.Location{})), wayOf(way)...)
		}
		if assume := c.openTimers(s.fn, full(g, way), full(h, other)); assume != "" {
			assumes = append(assumes, assume)
		}
	}
	var silent []silentPair
	// noteSilent keeps a pair that is silent because of an order. The names of the objects can show that there is none.
	noteSilent := func(why silence, use use, pair silentPair) {
		if (why == silentJoin || why == silentWait) && use == useMemory && c.cfg.enabled(unrelated) {
			silent = append(silent, pair)
		}
	}
	starter := accessIndex{accesses: self}
	// live holds, for each goroutine, the accesses that can be evidence.
	live := make([]accessIndex, len(s.spawns))
	for i, g := range s.spawns {
		live[i].accesses = c.undecided(s, g)
	}
	for i, g := range s.spawns {
		if !g.how.besideParent() {
			continue
		}
		start = g.at
		for _, y := range self {
			if x, ok := c.useBeforeStore(s, g, y); ok && !isSettled(x, y) {
				evidence := []report.Evidence{{Pos: g.pos, Label: "timer starts"}}
				evidence = addAccess(evidence, x, "in the timer function")
				evidence = addAccess(evidence, y, "after the timer starts")
				found(&g, nil, x, y, "", fmt.Sprintf(
					"%s is written here after the timer starts, and %s at %s by the function that the timer runs; no lock or synchronization orders the two accesses",
					y.loc, x.verb(), c.at(x.pos)), evidence)
			}
		}
		for xi, x := range live[i].accesses {
			for _, other := range starter.partners(&x) {
				y := *other
				if c.storedTimer(g, y) != nil {
					continue // see useBeforeStore
				}
				if x.use == useWaitGroupDone && y.use == useWaitGroup && y.write {
					if x.loc.Overlaps(y.loc) && !isSettled(x, y) && c.wgDoneRacesWithAddAfterGo(s, g, x, y) {
						evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
						evidence = addAccess(evidence, x, "in the goroutine")
						evidence = addAccess(evidence, y, "after the goroutine starts")
						found(&g, nil, x, y, "", fmt.Sprintf(
							"%s.Add is called here after the goroutine that starts at %s, which calls Done at %s; call Add before the go statement",
							y.loc, c.at(g.pos), c.at(x.pos)), evidence)
					}
					continue
				}
				x, y, ok := conflict(x, y)
				if !ok || strings.Contains(x.loc.Path, "[?]") && engine.SameSweep(y.at, g.at) {
					continue
				}
				if isSettled(x, y) {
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
					found(&g, nil, x, y, "", fmt.Sprintf(
						"%s.Add is called at %s in the goroutine that starts at %s, and %s.Wait can run here before Add; call Add before the go statement",
						y.loc, c.at(x.pos), c.at(g.pos), y.loc), evidence)
					continue
				}
				why := c.racesWithStarter(s, g, x, y)
				if why == racy {
					switch order, assume := c.orderedByLock(s, g, x, y); order {
					case sureOrder:
						why = silentLock
					case possibleOrder:
						assumes = []string{assume}
					}
				}
				c.meter.pair(x, y, why)
				if why == racy {
					own := &accessStep{at: y.step(), inner: y.steps}
					assumeNoWait(g.at, nil, &g, own, x.steps, "the goroutine")
					assumeNoWait(nil, &g, nil, x.steps, own, s.fn.Name())
					besideStarter(g, x, y)
				}
				assumes = nil
				noteSilent(why, x.use, silentPair{&live[i].accesses[xi], other, i, -1})
			}
		}
	}
	start = nil
	c.checkTestFatal(s)
	c.checkTestEnd(s)
	// The order of g and h matters: racesWithOther asks whether h can start after
	// g. Thus the loop examines each pair of goroutines in both orders.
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
			for xi, x := range live[i].accesses {
				if x.use == useWaitGroup || x.use == useWaitGroupDone {
					continue
				}
				for _, other := range live[j].partners(&x) {
					x, y, ok := conflict(x, *other)
					if !ok {
						continue
					}
					if isSettled(x, y) {
						c.meter.pair(x, y, silentReported)
						continue
					}
					why := c.racesWithOther(s, g, x, h, y, i == j)
					c.meter.pair(x, y, why)
					if why == racy {
						if c.lockBetween(g, x, h, y) {
							assumes = append(assumes, "No goroutine waits for a lock until the other one makes its access.")
						}
						assumeNoWait(nil, &g, &h, x.steps, y.steps, "the other goroutine")
						assumeNoWait(nil, &h, &g, y.steps, x.steps, "the other goroutine")
						besideOther(i, j, x, y)
					}
					assumes = nil
					noteSilent(why, x.use, silentPair{&live[i].accesses[xi], other, i, j})
				}
			}
		}
	}
	emitLikely()
	if len(silent) == 0 {
		return
	}
	c.undecidedPairs = append(c.undecidedPairs, func() {
		memoryRule = unrelated
		for _, p := range silent {
			x, y, _ := conflict(*p.x, *p.y)
			if isSettled(x, y) || orderedByOnce(&x, &y) {
				continue
			}
			var races bool
			if g := &s.spawns[p.g]; p.h < 0 {
				if races, assumes = c.starterRacesByName(s, g, x, y); races {
					besideStarter(*g, x, y)
				}
			} else if races, assumes = c.othersRaceByName(s, g, x, &s.spawns[p.h], y, p.g == p.h); races {
				besideOther(p.g, p.h, x, y)
			}
		}
		emitLikely()
	})
}

// silentPair is two accesses of the goroutines with the numbers g and h. h is -1 if the function that starts g makes the access y. A
// package can have millions of them, thus it does not contain the accesses.
type silentPair struct {
	x, y *access
	g, h int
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
func reportPair(c *checker, g, h spawn, x, y access, same bool, found func(g, h *spawn, x, y access, trigger, msg string, evidence []report.Evidence)) {
	if same {
		if g.how == byHTTPHandler {
			evidence := []report.Evidence{{Pos: g.pos, Label: "HTTP handler registered here runs concurrently per request"}}
			if x.pos != y.pos {
				evidence = addAccess(evidence, x, "in one request")
			}
			found(&g, &h, x, y, "Two requests run the handler at the same time.", fmt.Sprintf(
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
		found(&g, &h, x, y, "Two of the goroutines run the marked code at the same time.", fmt.Sprintf(
			"%s is %s by several goroutines that %s starts at %s; no lock or synchronization orders the accesses",
			y.loc, y.verb(), startWhat, c.at(g.pos)), addAccess(evidence, y, "in each goroutine"))
		return
	}
	if g.how == byHTTPHandler {
		evidence := []report.Evidence{{Pos: g.pos, Label: "one HTTP handler registered here"}}
		evidence = addAccess(evidence, x, "in that handler")
		evidence = append(evidence, report.Evidence{Pos: h.pos, Label: "another HTTP handler registered here"})
		found(&g, &h, x, y, "Requests run the two handlers at the same time.", fmt.Sprintf(
			"%s is %s in the HTTP handler registered at %s and %s in the HTTP handler registered at %s; no lock or synchronization orders the two accesses",
			y.loc, y.verb(), c.at(h.pos), x.verb(), c.at(g.pos)), addAccess(evidence, y, "in the other handler"))
		return
	}
	evidence := []report.Evidence{{Pos: g.pos, Label: "one goroutine starts"}}
	evidence = addAccess(evidence, x, "in that goroutine")
	evidence = append(evidence, report.Evidence{Pos: h.pos, Label: "another goroutine starts"})
	found(&g, &h, x, y, "", fmt.Sprintf(
		"%s is %s in the goroutine that starts at %s and %s in the goroutine that starts at %s; no lock or synchronization orders the two accesses",
		y.loc, y.verb(), c.at(h.pos), x.verb(), c.at(g.pos)), addAccess(evidence, y, "in the other goroutine"))
}

// racesWithStarter tells whether access x of the goroutine g can run at
// the same time as the later access y of the function that starts g.
func (c *checker) racesWithStarter(s *summary, g spawn, x, y access) silence {
	if surely, _ := orderedByLock(&x, &y); surely {
		return silentLock
	}
	if x.claimed.Excludes(c.claims(y.at)) == engine.Waits {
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
	if c.waitsOnEachRun(g, x, y.at) {
		return silentJoin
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
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if seen[v] {
			return
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Phi:
			d.phis[x] = true
			for _, edge := range x.Edges {
				visit(edge)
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
	if surely, _ := orderedByLock(&x, &y); surely {
		return silentLock
	}
	if x.claimed.Excludes(y.claimed) == engine.Waits || same && !g.how.several() && (c.claims(g.at).Wait == engine.Waits || repeatsOnResult(g) || c.once(g.at)) {
		return silentClaim
	}
	if excludedByOnce(s, g, h, same) || g.at != h.at && (sameOnce(g.once, y.once) || sameOnce(h.once, x.once)) {
		return silentClaim
	}
	if !same && g.at != h.at && c.stoppedBy(s, h.at, x) {
		return silentClaim
	}
	if !c.entersWithoutHearing(s, h, y, relevant(x.release, y), g) || !c.entersWithoutHearing(s, g, x, relevant(y.release, x), h) {
		return silentWait
	}
	result := c.startsAtOnce(s, g, x, h, y, same, c.hearing(s, g))
	if result == racy && c.waitsOnEachRun(g, x, h.at) {
		return silentJoin
	}
	return result
}

// startsAtOnce is the part of racesWithOther about the starts of the two goroutines. The waits that are deaf to the speaker of deaf do not
// order them.
func (c *checker) startsAtOnce(s *summary, g spawn, x access, h spawn, y access, same bool, deaf *hearing) silence {
	after := relevant(x.release, y)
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
	if !g.leaves.has(after) || !h.starts.has(after) || !s.reaches(g.at, h.at, after, x.loc.Birth(), deaf) {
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
	if !x.calleeEnter.has(after) || !g.inLibrary() && (x.bodyAt == nil || g.body == nil || !x.enter.has(after&^(bySignal|byCancel))) {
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
	if !a.calleeEnter.has(after) || !a.enter.has(after&^bySignal) || !listener.inLibrary() && (a.bodyAt == nil || listener.body == nil) {
		return false
	}
	h := c.recvHearing(s, speaker)
	return c.entersFrom(listener, a, after, func(ssa.Instruction) *hearing { return h })
}

// inLibrary reports whether a function of a different package waits or signals in the goroutine, or before it starts the goroutine.
func (g spawn) inLibrary() bool {
	return slices.ContainsFunc(g.outer, func(l launch) bool { return l.library != nil })
}

// entersFrom reports whether access a in goroutine g, and each go statement that
// leads to g, can run without a wait on the channels of after. hear returns the
// waits before an instruction that do not count.
func (c *checker) entersFrom(g spawn, a access, after channel, hear func(at ssa.Instruction) *hearing) bool {
	launches := g.outer
	if g.body != nil {
		launches = append([]launch{{fn: g.body, at: a.bodyAt}}, launches...)
	}
	for _, l := range launches {
		if l.library != nil {
			// The names of the waits do not include the locks.
			if !l.library.enter.has(after) && !(l.library.enter.has(after&byLock) && hear(a.bodyAt).deafLibrary(l.library)) {
				return false
			}
			continue
		}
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
	if len(a.held)+len(a.around) > 0 {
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
	return c.syntax.sameReturn(a, b)
}
