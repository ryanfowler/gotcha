package races

import (
	"cmp"
	"fmt"
	"go/token"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// The order check of goroutine-race knows only the kind of a wait. A wait that can be for an other goroutine hides a race, also if it is
// for something that this goroutine does not have:
//
//	go r.run()            // reads r.inst after each tick
//	r.inst = newInst(id)  // takes a lock of a different package
//
// The rule unrelated-wait-race asks the same questions again for these pairs, with the names of the objects. An operation orders two
// accesses only if both goroutines can use the same channel, lock, group, or atomic value. An object that is not known can be the same. A
// call that the search cannot follow shows an order only if it gets such an object. For a different call, the finding names the call.

// namedWaits tells which operations of a goroutine can wait for an other one, the speaker.
type namedWaits struct {
	c   *checker
	ops *engine.Signals
	*spoken
	// confined has the objects of the summarized function that no unknown code can use.
	confined *confined
	// name is the name of the speaker in an assumption, and other the name of the goroutine that waits.
	name, other string
	// callers is true if the speaker returns to code that is not known. That code can give each signal.
	callers bool
	// holds is true if the speaker possibly has a lock at its access. A lock can then stop the other goroutine until the release.
	holds bool
	// callerHolds is true if only a caller of the speaker that is not known possibly has a lock.
	callerHolds bool
	// target is the instruction that the goroutine must get to.
	target ssa.Instruction
	// calls has the calls of the goroutine that possibly wait, but that the search cannot follow.
	calls []ssa.Instruction
	// given has the waits for a channel of a different package, if the code of callers is possibly the one that gives the signal.
	given []token.Pos
	// quiet is true if one of the calls of silent possibly ends a wait, relay is true if an other goroutine does, and locked is true if the
	// lock of a caller is possibly in the way.
	quiet, relay, locked bool
}

// spoken is what a speaker can tell after its access.
type spoken struct {
	// speaker has the operations that the speaker makes after its access, and possible has more: the ones that need a call which the search
	// cannot follow.
	speaker, possible []engine.Signal
	// silent has the calls of the speaker that the search cannot follow.
	silent []ssa.Instruction
	// far has more operations: the ones of functions that other goroutines can run, and that possibly hear the speaker first. A wait
	// seldom asks for it.
	far func() []engine.Signal
}

// unrelated reports whether the code shows no order between the operations ops at pos and the speaker. instr has the operations. It is nil
// for a case of a select statement.
func (n *namedWaits) unrelated(ops []engine.Signal, instr ssa.Instruction, pos token.Pos) bool {
	if call, ok := instr.(*ssa.Call); ok && n.c.prog.NeverReturns(call) {
		return false
	}
	for _, op := range ops {
		if n.holds && op.TakesLock() || n.callers && op.Known() && (op.Blocks() && !op.Given() || op.Loads() && decides(instr, n.target)) {
			return false
		}
		n.locked = n.locked || n.callerHolds && op.TakesLock()
		own := n.confined.alias[op.Object()] != nil
		switch {
		case op.WaitsFor(n.speaker) && op.Known():
			return false
		case !op.Known():
			if op.WaitsFor(n.possible) && !slices.Contains(n.calls, instr) {
				n.calls = append(n.calls, instr)
			}
		case own:
			n.relay = n.relay || op.WaitsFor(knownOnly(n.possible))
		case op.WaitsFor(n.possible):
			n.quiet = n.quiet || len(n.silent) > 0
			n.relay = n.relay || len(n.silent) == 0
		case op.Blocks() && op.WaitsFor(n.far()):
			n.relay = true
		}
		if op.Given() && n.callers && !slices.Contains(n.given, pos) {
			n.given = append(n.given, pos)
		}
	}
	return true
}

// assumes returns the conditions of a race that the code does not show.
func (n *namedWaits) assumes() (out []string) {
	if len(n.calls) > 0 {
		out = append(out, fmt.Sprintf("No call of %s waits for %s.", n.c.callNames(n.calls), n.name))
	}
	if n.quiet {
		out = append(out, fmt.Sprintf("No call of %s gives a signal to %s.", n.c.callNames(n.silent), n.other))
	}
	if n.locked {
		out = append(out, fmt.Sprintf("No caller of %s holds a lock that %s takes.", n.name, n.other))
	}
	for _, pos := range n.given {
		out = append(out, fmt.Sprintf("The wait at %s can end before the access of %s.", n.c.at(pos), n.name))
	}
	if n.relay {
		out = append(out, fmt.Sprintf("No other goroutine passes a signal of %s on.", n.name))
	}
	return out
}

// callNames returns the names of the functions that the instructions call, in the order of the code.
func (c *checker) callNames(calls []ssa.Instruction) string {
	const shown = 3
	var names []string
	calls = slices.SortedFunc(slices.Values(calls), func(a, b ssa.Instruction) int { return cmp.Compare(a.Pos(), b.Pos()) })
	for _, instr := range calls {
		name := "the function value at " + c.at(instr.Pos())
		if call, ok := instr.(ssa.CallInstruction); ok {
			if callee := call.Common().StaticCallee(); callee != nil {
				name = callee.RelString(nil)
			} else if call.Common().IsInvoke() {
				name = call.Common().Method.FullName()
			}
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if more := len(names) - shown; more > 0 {
		names = append(names[:shown], fmt.Sprintf("%d more functions", more))
	}
	if last := len(names) - 1; last > 0 {
		return strings.Join(names[:last], ", ") + " and " + names[last]
	}
	return names[0]
}

// decides reports whether the value of instr decides if target runs.
func decides(instr, target ssa.Instruction) bool {
	v, ok := instr.(ssa.Value)
	found := false
	engine.Conditions(target, func(branch *ssa.If, _ bool) {
		found = found || ok && dependsOn(branch.Cond, v)
	})
	return found
}

// starterRacesByName is racesWithStarter for a pair that is silent because of an order. assumes has the assumptions of the report.
func (c *checker) starterRacesByName(s *summary, from *spawn, x, y access) (races bool, assumes []string) {
	g := *from
	inGoroutine, known := c.instructionsOf(x.steps)
	inStarter, knownToo := c.instructionsOf(&accessStep{at: y.step(), inner: y.steps})
	after, before := relevant(x.release, y), relevant(y.release, x)
	if len(y.held)+len(y.around) > 0 {
		before |= relevant(byLock, x) // the function or its caller releases the lock later
	}
	if !known || !knownToo || x.inLibrary || y.inLibrary || !c.knowsWaits(s, g) || !g.leaves.has(after) {
		return false, nil
	}
	// Can the starter get to y before an event after x?
	starter := c.hearingByName(s, x, c.spokenAfter(s, from, x.steps, false), "the goroutine", s.fn.Name())
	starter.named.target = y.at
	if !s.reaches(g.at, y.at, after, x.loc.Birth(), starter) || len(y.calls) == 0 && c.waitsInReturn(y, after) ||
		!y.enter.has(after) && !(c.runsFirst(y.deferred, starter) && c.enterAll(inStarter[1:], after, starter)) {
		return false, nil
	}
	if c.waitsOnEachRun(g, x, y.at) {
		return false, nil
	}
	// Can the goroutine get to x before an event after y?
	if c.entersWithoutStarter(s, g, x, before, y, after) {
		return true, starter.named.assumes()
	}
	goroutine := c.hearingByName(s, y, c.speak(s, inStarter, c.operationsAfter(inStarter...), nil), s.fn.Name(), "the goroutine")
	goroutine.named.callers = true
	races = c.enterAll(append(inGoroutine, outerOf(g)...), before, goroutine)
	return races, append(starter.named.assumes(), goroutine.named.assumes()...)
}

// othersRaceByName is starterRacesByName for access y of an other goroutine h; see racesWithOther.
func (c *checker) othersRaceByName(s *summary, first *spawn, x access, second *spawn, y access, same bool) (races bool, assumes []string) {
	g, h := *first, *second
	inG, known := c.instructionsOf(x.steps)
	inH, knownToo := c.instructionsOf(y.steps)
	if !known || !knownToo || x.inLibrary || y.inLibrary || !c.knowsWaits(s, g) || !c.knowsWaits(s, h) {
		return false, nil
	}
	const nameG, nameH = "the goroutine of the first access", "the goroutine of the second access"
	forG := c.hearingByName(s, y, c.spokenAfter(s, second, y.steps, true), nameH, nameG)
	forH := c.hearingByName(s, x, c.spokenAfter(s, first, x.steps, true), nameG, nameH)
	forH.named.target = h.at
	races = c.startsAtOnce(s, g, x, h, y, same, forH) == racy && !c.waitsOnEachRun(g, x, h.at) &&
		c.enterAll(append(inH, outerOf(h)...), relevant(x.release, y), forH) &&
		c.enterAll(append(inG, outerOf(g)...), relevant(y.release, x), forG)
	return races, append(forG.named.assumes(), forH.named.assumes()...)
}

// knowsWaits reports whether the functions of the package have all the waits of the goroutine g. A goroutine of context.AfterFunc waits
// before it starts.
func (c *checker) knowsWaits(s *summary, g spawn) bool {
	if g.body == nil || s.spawnsTruncated() || c.waitsForIdle() {
		return false
	}
	start := g.steps(engine.Location{})
	for start.inner != nil {
		start = start.inner
	}
	call, ok := start.at.(*ssa.Call)
	if !ok {
		return start.at != nil
	}
	timer := c.afterFunc(call)
	return timer == nil || timer.ctx == nil
}

// hearingByName returns the hearing for a speaker with the access a.
func (c *checker) hearingByName(s *summary, a access, tells *spoken, name, other string) *hearing {
	n := &namedWaits{c: c, ops: c.operations(), spoken: tells, confined: c.confinedIn(s.fn), name: name, other: other}
	for lock := range a.held.union(a.around) {
		n.holds = n.holds || lock != callerLock
		n.callerHolds = n.callerHolds || lock == callerLock
	}
	if entry := c.locks[s.fn]; n.callerHolds && len(entry.Entry.Locks)+len(entry.Entry.Maybe) > 0 {
		n.holds = true
	}
	return &hearing{c: c, named: n}
}

// speak returns what a speaker of s tells after the instructions steps: with its operations own, and with the ones of the relays that
// possibly hear them.
func (c *checker) speak(s *summary, steps []ssa.Instruction, own []engine.Signal, relays [][]engine.Signal) *spoken {
	out := &spoken{possible: relayed(slices.Clone(own), slices.Clone(relays)), silent: c.silentAfter(steps)}
	for i := range relays {
		relays[i] = knownOnly(relays[i])
	}
	out.speaker = relayed(knownOnly(own), relays)
	out.far = sync.OnceValue(func() []engine.Signal {
		confined := c.confinedIn(s.fn)
		heard := slices.DeleteFunc(slices.Clone(out.speaker), func(op engine.Signal) bool { return confined.alias[op.Object()] != nil })
		return relayed(heard, slices.Clone(c.farRelays()))
	})
	return out
}

func knownOnly(ops []engine.Signal) []engine.Signal {
	return slices.DeleteFunc(slices.Clone(ops), func(op engine.Signal) bool { return !op.Known() })
}

// operations returns the operations of the package with the names of their objects.
func (c *checker) operations() *engine.Signals {
	if c.named == nil {
		c.named = engine.NewOrders(c.prog, func(callee *ssa.Function) engine.Wait {
			switch rs, ok := c.orders.foreignFact(callee); {
			case ok && rs.Waits:
				return engine.Waits
			case ok && rs.Acquire != 0:
				return engine.MayWait
			}
			return engine.NoWait
		})
	}
	return c.named
}

// enterAll reports whether each function can get from its start to its instruction without a wait on the channels of m. The waits that are
// deaf to the speaker of h do not count.
func (c *checker) enterAll(instrs []ssa.Instruction, m channel, h *hearing) bool {
	return !slices.ContainsFunc(instrs, func(at ssa.Instruction) bool {
		f := c.flow(at.Parent())
		h.named.target = at
		if !f.enters(at, m, h) {
			return true
		}
		deferred, ok := at.(*ssa.Defer)
		return ok && !(c.runsFirst(deferred, h) && engine.AnyInstr(at.Parent(), func(end ssa.Instruction) bool {
			_, ok := end.(*ssa.RunDefers)
			return ok && f.reaches(at, end, m, nil, h)
		}))
	})
}

// runsFirst reports whether no deferred call that runs before the one of the statement deferred waits for the speaker of h. deferred can be
// nil.
func (c *checker) runsFirst(deferred *ssa.Defer, h *hearing) bool {
	return deferred == nil || !engine.AnyInstr(deferred.Parent(), func(instr ssa.Instruction) bool {
		later, ok := instr.(*ssa.Defer)
		return ok && later != deferred && engine.MayPrecede(deferred, later, nil) && !h.named.unrelated(h.named.ops.At(later), later, later.Pos())
	})
}

// speakerKey names a goroutine with the steps to an access; see spokenAfter.
type speakerKey struct {
	g       *spawn
	steps   *accessStep
	starter bool
}

// relayGroup holds the goroutines and the function literals of a function that have the same operations. Many goroutines are often equal here,
// so spokenAfter examines each group only once.
type relayGroup struct {
	ops        []engine.Signal
	spawnAt    ssa.Instruction // the first instruction that starts such a goroutine, or nil
	multiSpawn bool            // a different instruction also starts one
	funcs      []*ssa.Function // the functions in the frame of the function, without the function itself
}

// relayGroups returns the groups of the function of s, without the goroutines and the functions that have no operation.
func (c *checker) relayGroups(s *summary) []relayGroup {
	if groups, ok := c.namedGroups[s]; ok {
		return groups
	}
	ops := c.operations()
	if c.frameFuncs == nil {
		c.frameFuncs = make(map[*ssa.Function][]*ssa.Function)
		for _, fn := range c.prog.Funcs {
			frame := engine.Frame(fn)
			c.frameFuncs[frame] = append(c.frameFuncs[frame], fn)
		}
	}
	var groups []relayGroup
	byFirst := make(map[engine.Signal][]int)
	findOrAdd := func(r []engine.Signal) int {
		for _, idx := range byFirst[r[0]] {
			if slices.Equal(groups[idx].ops, r) {
				return idx
			}
		}
		idx := len(groups)
		groups = append(groups, relayGroup{ops: r})
		byFirst[r[0]] = append(byFirst[r[0]], idx)
		return idx
	}
	for _, h := range s.spawns {
		r := ops.At(h.at)
		if len(r) == 0 {
			continue
		}
		grp := &groups[findOrAdd(r)]
		if grp.spawnAt == nil {
			grp.spawnAt = h.at
		} else if grp.spawnAt != h.at {
			grp.multiSpawn = true
		}
	}
	for _, fn := range c.frameFuncs[engine.Frame(s.fn)] {
		if fn == s.fn {
			continue
		}
		r := ops.Of(fn)
		if len(r) == 0 {
			continue
		}
		grp := &groups[findOrAdd(r)]
		grp.funcs = append(grp.funcs, fn)
	}
	if c.namedGroups == nil {
		c.namedGroups = make(map[*summary][]relayGroup)
	}
	c.namedGroups[s] = groups
	return groups
}

// spokenAfter returns what the goroutine g of s tells after the access to which the steps lead. An other goroutine of s, or a function
// literal, can hear one of the operations and then signal too. So can the function of s, if starter is true.
func (c *checker) spokenAfter(s *summary, g *spawn, to *accessStep, starter bool) *spoken {
	key := speakerKey{g, to, starter}
	if known, ok := c.namedSpeakers[key]; ok {
		return known
	}
	steps, _ := c.instructionsOf(to)
	ops := c.operations()
	own := c.operationsAfter(steps...)
	if !g.quiet {
		own = appendNew(own, ops.At(g.at)) // the group signals at the end
	}
	var relays [][]engine.Signal
	if starter {
		if r := c.operationsAfter(g.at); len(r) > 0 {
			relays = append(relays, r)
		}
	}
	runs := c.runs(*g)
	for _, grp := range c.relayGroups(s) {
		if grp.multiSpawn || (grp.spawnAt != nil && grp.spawnAt != g.at) ||
			len(grp.funcs) > len(runs) || slices.ContainsFunc(grp.funcs, func(fn *ssa.Function) bool { return !runs[fn] }) {
			relays = append(relays, grp.ops)
		}
	}
	if c.namedSpeakers == nil {
		c.namedSpeakers = make(map[speakerKey]*spoken)
	}
	c.namedSpeakers[key] = c.speak(s, steps, own, relays)
	return c.namedSpeakers[key]
}

// silentAfter returns the calls after the instructions that the search cannot follow.
func (c *checker) silentAfter(steps []ssa.Instruction) (out []ssa.Instruction) {
	for _, at := range steps {
		engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
			_, atEnd := instr.(*ssa.Defer)
			if c.signalOf(instr).release != 0 && (atEnd || engine.MayPrecede(at, instr, nil)) &&
				slices.ContainsFunc(c.operations().At(instr), func(op engine.Signal) bool { return !op.Known() }) {
				out = append(out, instr)
			}
			return false
		})
	}
	return out
}

// relayed returns the operations and the ones of the relays that can hear them, directly or through an other relay. The result can have
// thousands of operations, so each relay examines each one of them only one time.
func relayed(out []engine.Signal, relays [][]engine.Signal) []engine.Signal {
	has := make(map[engine.Signal]bool)
	for _, op := range out {
		has[op] = true
	}
	for heard, more := 0, true; more; {
		gives := out[heard:]
		heard = len(out)
		relays = slices.DeleteFunc(relays, func(relay []engine.Signal) bool {
			hears := slices.ContainsFunc(relay, func(op engine.Signal) bool { return op.WaitsFor(gives) })
			for _, op := range relay {
				if hears && !has[op] {
					has[op] = true
					out = append(out, op)
				}
			}
			return hears
		})
		more = len(out) > heard
	}
	return out
}

// farRelays returns the functions of the package that wait and also signal, with their known operations. A goroutine that s does not know
// can run them.
func (c *checker) farRelays() [][]engine.Signal {
	if c.namedRelays == nil {
		c.namedRelays = [][]engine.Signal{}
		for _, fn := range c.prog.Funcs {
			ops := slices.DeleteFunc(slices.Clone(c.operations().Of(fn)), func(op engine.Signal) bool { return !op.Known() })
			if slices.ContainsFunc(ops, engine.Signal.Blocks) && slices.ContainsFunc(ops, func(op engine.Signal) bool { return !op.Blocks() }) {
				c.namedRelays = append(c.namedRelays, ops)
			}
		}
	}
	return c.namedRelays
}

// operationsAfter returns the operations that the functions of the instructions can make after them.
func (c *checker) operationsAfter(instrs ...ssa.Instruction) (out []engine.Signal) {
	if c.namedAfter == nil {
		c.namedAfter = make(map[ssa.Instruction][]engine.Signal)
	}
	for _, at := range instrs {
		ops, ok := c.namedAfter[at]
		if !ok {
			engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
				_, atEnd := instr.(*ssa.Defer)
				if c.signalOf(instr) != (order{}) && (atEnd || engine.MayPrecede(at, instr, nil)) {
					ops = appendNew(ops, c.operations().At(instr))
				}
				return false
			})
			c.namedAfter[at] = ops
		}
		out = appendNew(out, ops)
	}
	return out
}

// appendNew appends the operations that out does not have.
func appendNew(out, ops []engine.Signal) []engine.Signal {
	for _, op := range ops {
		if !slices.Contains(out, op) {
			out = append(out, op)
		}
	}
	return out
}

// instructionsOf returns the instructions of the step and of its inner steps. known is false if one of them is in a different package, or
// if a function of package sync calls the function of a step. It waits before that and signals after it, as sync.Once does.
func (c *checker) instructionsOf(step *accessStep) (way []ssa.Instruction, known bool) {
	for ; step != nil; step = step.inner {
		if step.at == nil || step.at.Block() == nil {
			return nil, false
		}
		if call, ok := step.at.(ssa.CallInstruction); ok && step.inner != nil && ofSync(call) {
			return nil, false
		}
		way = append(way, step.at)
	}
	return way, len(way) > 0
}

// ofSync reports whether call calls a function of package sync or golang.org/x/sync, or a function that such a function returns, as
// sync.OnceFunc does.
func ofSync(call ssa.CallInstruction) bool {
	callee := call.Common().StaticCallee()
	if made, ok := engine.Origin(call.Common().Value).(*ssa.Call); ok {
		callee = made.Call.StaticCallee()
	}
	return callee != nil && callee.Pkg != nil &&
		(callee.Pkg.Pkg.Path() == "sync" || strings.HasPrefix(callee.Pkg.Pkg.Path(), "golang.org/x/sync/"))
}

// outerOf returns the go statements that lead to the goroutine g.
func outerOf(g spawn) (out []ssa.Instruction) {
	for _, l := range g.outer {
		out = append(out, l.at)
	}
	return out
}
