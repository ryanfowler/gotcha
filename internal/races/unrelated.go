package races

import (
	"cmp"
	"fmt"
	"slices"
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
// accesses only if both goroutines can use the same channel, lock, group, or atomic value. An object that is not known can be the same.

// namedWaits tells which operations of a goroutine can wait for an other one, the speaker.
type namedWaits struct {
	ops *engine.Signals
	// speaker has the operations that the speaker makes after its access.
	speaker []engine.Signal
	// confined has the objects of the summarized function that no unknown code can use.
	confined *confined
	// started is the start of the speaker, or nil if the speaker is the function that starts the other goroutine.
	started ssa.Instruction
	// holds is true if the speaker possibly has a lock at its access. A lock can then stop the other goroutine until the release.
	holds bool
	// target is the instruction that the goroutine must get to.
	target ssa.Instruction
	// far has more operations: the ones of functions that other goroutines can run, and that possibly hear the speaker first. It is nil until
	// a wait asks for it.
	far func() []engine.Signal
	// assumes says why a wait does not wait for the speaker, if the names alone do not show it.
	assumes string
}

// unrelated reports whether none of the operations ops of instr can wait for the speaker. instr is nil for a case of a select statement.
func (n *namedWaits) unrelated(ops []engine.Signal, instr ssa.Instruction) bool {
	unknown := slices.ContainsFunc(ops, func(op engine.Signal) bool { return !op.Known() })
	if call, ok := instr.(*ssa.Call); ok && unknown && n.started != nil && n.ops.UsesOnly(call, n.madeLater) {
		ops = n.ops.OfForeign(call.Call.StaticCallee())
	}
	for _, op := range ops {
		if n.holds && op.TakesLock() {
			return false
		}
		if n.started == nil && (op.Blocks() || op.Loads() && decides(instr, n.target)) {
			return false // the callers of the speaker are not known, and they can give each signal
		}
		speaker := n.speaker
		if n.confined.alias[op.Object()] != nil {
			speaker = slices.DeleteFunc(slices.Clone(speaker), func(gives engine.Signal) bool { return !gives.Known() })
		}
		if op.WaitsFor(speaker) {
			return false
		}
		if callee := op.Trusts(); callee != nil {
			n.assumes = fmt.Sprintf("%s does not wait for the goroutine.", callee.RelString(nil))
		} else if n.confined.alias[op.Object()] == nil && op.Blocks() && op.WaitsFor(n.far()) {
			n.assumes = "No other goroutine passes a signal of the marked goroutine on."
		}
	}
	return true
}

// madeLater reports whether v is a new object that the speaker cannot have at the instruction before: a function of a different package made
// it after the start of the speaker, and only calls of such functions got it.
func (n *namedWaits) madeLater(v ssa.Value, before *ssa.Call) bool {
	made, ok := v.(*ssa.Call)
	return ok && engine.Dominates(n.started, made) && n.ops.UsesOnly(made, nil) &&
		!slices.ContainsFunc(*made.Referrers(), func(ref ssa.Instruction) bool {
			if _, ok := ref.(*ssa.DebugRef); ok || ref == before || !engine.MayPrecede(ref, before, made) {
				return false
			}
			call, ok := ref.(*ssa.Call)
			return !ok || !n.ops.UsesOnly(call, func(arg ssa.Value, _ *ssa.Call) bool { return arg == v })
		})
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

// starterRacesByName is racesWithStarter for a pair that is silent because of an order. assumes is an assumption of
// the report, or "".
func (c *checker) starterRacesByName(s *summary, g spawn, x, y access) (races bool, assumes string) {
	inGoroutine, known := c.instructionsOf(x.steps)
	inStarter, knownToo := c.instructionsOf(&accessStep{at: y.step(), inner: y.steps})
	after, before := relevant(x.release, y), relevant(y.release, x)
	if !known || !knownToo || !c.knowsWaits(s, g) || !g.leaves.has(after) {
		return false, ""
	}
	// Can the starter get to y before an event after x?
	starter := c.hearingByName(s, g, x, c.signalsAfter(s, g, inGoroutine, false))
	starter.named.target = y.at
	if !s.reaches(g.at, y.at, after, x.loc.Birth(), starter) || len(y.calls) == 0 && c.waitsInReturn(y, after) ||
		!y.enter.has(after) && !(c.runsFirst(y.deferred, starter) && c.enterAll(inStarter[1:], after, starter)) {
		return false, ""
	}
	// Can the goroutine get to x before an event after y?
	if c.entersWithoutStarter(s, g, x, before, y, after) {
		return true, starter.named.assumes
	}
	goroutine := c.hearingByName(s, spawn{}, y, c.operationsAfter(inStarter...))
	races = c.enterAll(append(inGoroutine, outerOf(g)...), before, goroutine)
	return races, cmp.Or(starter.named.assumes, goroutine.named.assumes)
}

// othersRaceByName is starterRacesByName for access y of an other goroutine h; see racesWithOther.
func (c *checker) othersRaceByName(s *summary, g spawn, x access, h spawn, y access, same bool) (races bool, assumes string) {
	inG, known := c.instructionsOf(x.steps)
	inH, knownToo := c.instructionsOf(y.steps)
	if !known || !knownToo || !c.knowsWaits(s, g) || !c.knowsWaits(s, h) {
		return false, ""
	}
	forG := c.hearingByName(s, h, y, c.signalsAfter(s, h, inH, true))
	forH := c.hearingByName(s, g, x, c.signalsAfter(s, g, inG, true))
	forH.named.target = h.at
	races = c.startsAtOnce(s, g, x, h, y, same, forH) == racy &&
		c.enterAll(append(inH, outerOf(h)...), relevant(x.release, y), forH) &&
		c.enterAll(append(inG, outerOf(g)...), relevant(y.release, x), forG)
	return races, cmp.Or(forG.named.assumes, forH.named.assumes)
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

// hearingByName returns the hearing for the speaker g, which makes the operations gives after its access a.
func (c *checker) hearingByName(s *summary, g spawn, a access, gives []engine.Signal) *hearing {
	confined := c.confinedIn(s.fn)
	return &hearing{c: c, named: &namedWaits{
		ops: c.operations(), speaker: gives, confined: confined, started: g.at, holds: len(a.held) > 0,
		far: sync.OnceValue(func() []engine.Signal {
			heard := slices.DeleteFunc(slices.Clone(gives), func(op engine.Signal) bool { return !op.Known() || confined.alias[op.Object()] != nil })
			return relayed(heard, slices.Clone(c.farRelays()))
		}),
	}}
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
		return ok && later != deferred && engine.MayPrecede(deferred, later, nil) && !h.named.unrelated(h.named.ops.At(later), later)
	})
}

// signalsAfter returns the operations with which the goroutine g of s tells that it made the access at the instructions steps. An other
// goroutine of s, or a function literal, can hear one of them and then signal too. So can the function of s, if starter is true.
func (c *checker) signalsAfter(s *summary, g spawn, steps []ssa.Instruction, starter bool) []engine.Signal {
	ops := c.operations()
	out := c.operationsAfter(steps...)
	if !g.quiet {
		out = appendNew(out, ops.At(g.at)) // the group signals at the end
	}
	var relays [][]engine.Signal
	if starter {
		relays = append(relays, c.operationsAfter(g.at))
	}
	for _, h := range s.spawns {
		if h.at != g.at {
			relays = append(relays, ops.At(h.at))
		}
	}
	own := c.runs(g)
	for _, fn := range c.prog.Funcs {
		if fn != s.fn && engine.Frame(fn) == engine.Frame(s.fn) && !own[fn] {
			relays = append(relays, ops.Of(fn))
		}
	}
	return relayed(out, relays)
}

// relayed returns the operations and the ones of the relays that can hear them, directly or through an other relay.
func relayed(out []engine.Signal, relays [][]engine.Signal) []engine.Signal {
	for i := 0; i < len(relays); i++ {
		if slices.ContainsFunc(relays[i], func(op engine.Signal) bool { return op.WaitsFor(out) }) {
			out = appendNew(out, relays[i])
			relays = slices.Delete(relays, i, i+1)
			i = -1
		}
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
// if a function of a different package calls the function of a step. It can wait before that and signal after it, as sync.Once does.
func (c *checker) instructionsOf(step *accessStep) (way []ssa.Instruction, known bool) {
	for ; step != nil; step = step.inner {
		if step.at == nil || step.at.Block() == nil {
			return nil, false
		}
		if call, ok := step.at.(ssa.CallInstruction); ok && step.inner != nil {
			if callee := call.Common().StaticCallee(); callee != nil && !c.isLocal(engine.Declared(callee)) {
				return nil, false
			}
		}
		way = append(way, step.at)
	}
	return way, len(way) > 0
}

// outerOf returns the go statements that lead to the goroutine g.
func outerOf(g spawn) (out []ssa.Instruction) {
	for _, l := range g.outer {
		out = append(out, l.at)
	}
	return out
}
