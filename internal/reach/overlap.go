package reach

import (
	"cmp"
	"iter"
	"math"
	"slices"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file answers one question for all rules: can the program make two accesses to
// one object at the same time? The answer has one of two strengths. A meeting is a
// proof: both runs start with the same object. The search in support.go is weaker.

// overlap tells how well the program shows that two accesses can be at the same time.
// use and change are the runs that make them. They are empty if the program shows no runs.
type overlap struct {
	evidence    claim.Evidence
	use, change run
	// open has the conditions that the program does not show for two runs that meet, or the assumption about a client.
	open []string
	// element is true for support if a run gets the object from a map or a slice. The other run can use a different element.
	element bool
	// gap is the missing part of the proof. It is nil for a proof.
	gap *report.Gap
}

// overlap returns the best evidence for a claim. It looks for support only if the
// claim needs it. The claim can be nil.
func (p *Program) overlap(c *claim.Claim) overlap {
	if c == nil || c.Use.Func == "" || len(c.Changes) == 0 {
		return overlap{gap: &report.Gap{Step: report.GapName, Detail: "The analysis cannot name the object of the two accesses in the whole program."}}
	}
	best := p.meet(c)
	best.gap = p.gap(c, best)
	if best.evidence != claim.Proof && c.Needs == claim.Support {
		if shown, ok := p.supported(c); ok {
			shown.gap = best.gap
			return shown
		}
	}
	return best
}

// meet looks for two runs that make the accesses of a claim. It prefers the runs with the
// best evidence, then those with the fewest open conditions, and then two requests.
func (p *Program) meet(c *claim.Claim) overlap {
	var best overlap
	least := math.MaxInt
	for _, change := range c.Changes {
		for m := range p.meetings(c.Use.Place, change.Place) {
			if c.Deadlock() && !p.sameLocks(m, c.Use, change) {
				continue
			}
			shown := p.shown(m, c.Use, change)
			doubts := p.doubts(m, c.Use, change)
			doubt := 2 * (shown.Doubts() + len(doubts))
			if shown.Evidence() == claim.None {
				doubt += 2 * len(shown) // SameInstance is a smaller doubt than all the others
			}
			if m.a.from.loop || m.b.from.loop {
				doubt++
			}
			if doubt >= least {
				continue
			}
			least = doubt
			best = overlap{evidence: shown.Evidence(), use: p.path(m.a), change: p.path(m.b), open: append(shown.Open(), doubts...)}
			if doubt == 0 {
				return best
			}
		}
	}
	return best
}

// shown tells which conditions of a race or a deadlock the program shows for two runs that
// meet. meetings already leaves out the runs that have different objects, or that cannot
// be at the same time.
func (p *Program) shown(m meeting, use, change claim.Access) claim.Shown {
	element, after := claim.HasElement(p.syms.str(m.a.path)), m.a.after
	// The rule compared the locks of the two functions. The callers can also hold a lock that the other run holds.
	excluded := m.a.held.Meets(m.b.held.With(change.Locks)) || m.b.held.Meets(use.Locks)
	if use.Also != nil {
		_, second := p.second(m.a, use)
		element, after = element || claim.HasElement(second), max(after, m.b.after)
	}
	same := p.sameInstance(m.a, m.b, p.syms.str(m.a.root))
	if use.Also != nil && same {
		root, _ := p.second(m.a, use)
		same = p.sameInstance(m.a, m.b, root)
	}
	turn := p.turns[use.Func] || p.turns[change.Func]
	// The field tells which of the two the program does, such as a mode.
	otherwise := p.testsOf(m.a.from, use).Differ(p.testsOf(m.b.from, change))
	return claim.Shown{
		claim.SameElement:  !element,
		claim.SameInstance: same,
		claim.KnownCode:    !m.a.assumed && !m.b.assumed,
		claim.SameTime:     true,
		claim.NoLock:       !excluded,
		claim.NoGate:       !(p.gated || m.a.gated && m.b.gated) || m.a.loop != loop{} || m.b.loop != loop{},
		claim.NoOrder:      !otherwise && !turn && max(after, use.After, change.After) == engine.NoWait,
	}
}

// doubts returns the assumptions about the conditions on the ways of two runs that meet to their accesses. Each run has its own way: the
// two ways do not need the same results of conditions about one request.
func (p *Program) doubts(m meeting, use, change claim.Access) []string {
	started := ""
	if _, isSure := p.startsBoth(m.a, m.b); !isSure {
		started = "The conditions around the starts of the two runs can be true together."
	}
	var out []string
	for _, text := range []string{p.syms.str(m.a.from.doubt), use.Doubt, p.syms.str(m.b.from.doubt), change.Doubt, started} {
		if text != "" && !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	if q := p.questions; q != nil && (q.about == nil || slices.ContainsFunc(out, func(text string) bool { return q.about[text] })) {
		p.ask(use)
		p.ask(change)
	}
	return out
}

// testsOf returns the results of tests that a run needs to make the access.
func (p *Program) testsOf(from origin, access claim.Access) engine.FieldTests {
	tests := access.Tests
	for {
		tests = tests.With(from.tests)
		if from.caller == 0 {
			return tests
		}
		from = p.shared[from.caller][from.from]
	}
}

// ask notes the assumption about the access, and those about all the calls that lead to its function; see questions. The program keeps
// only one run for each object of a function, but a different run possibly needs no assumption.
func (p *Program) ask(access claim.Access) {
	p.questions.asked[access.Doubt] = true
	work := []string{access.Func}
	for i := 0; i < len(work); i++ {
		fn := work[i]
		if p.questions.leading[fn] {
			continue
		}
		p.questions.leading[fn] = true
		for _, e := range p.entries {
			if e.Func == fn {
				p.questions.asked[e.Doubt] = true
			}
		}
		for _, c := range p.callsTo(fn) {
			if id, ok := p.syms.lookup(c.Caller); ok && len(p.shared[id]) > 0 {
				p.questions.asked[c.Doubt] = true
				work = append(work, c.Caller)
			}
		}
	}
}

// callsTo returns the calls and the go statements through which findShared comes to fn.
func (p *Program) callsTo(fn string) []call {
	if p.callsBy == nil {
		p.callsBy = make(map[string][]call)
		for _, calls := range p.calls {
			for _, c := range calls {
				if callee, _ := p.target(c); callee != "" && !c.Last && !c.Dead {
					p.callsBy[callee] = append(p.callsBy[callee], c)
				}
			}
		}
	}
	return p.callsBy[fn]
}

// meeting is two runs that can be at two places at the same time, with one object.
type meeting struct{ a, b arrival }

// arrival is a run that comes to a place with an object that other runs share.
type arrival struct {
	object
	from origin
}

// object is an object that requests share, and how a run gets it.
type object struct {
	root, path symID // see nearest
	// start and base name the parameter of the function: the object with which the run starts, and the path from there.
	start, base symID
	of          symID // see binding
	loop        loop
	held        claim.Locks // see binding
	after       engine.Wait // see binding
	gated       bool        // see binding
	again       bool        // see binding
	assumed     bool        // see binding
	single      bool        // see binding
	first       variableID  // see binding
	doubtful    bool        // see binding
}

// free reports whether no caller can protect the object during the run.
func (o object) free() bool { return !o.locked() && o.after != engine.Waits }

// locked reports whether a caller can hold a lock during the run.
func (o object) locked() bool { return o.held != claim.NoLocks }

// inRequest reports whether the run is a request, and not a goroutine.
func (o object) inRequest() bool { return o.loop == loop{} && !o.single }

// sameObject reports whether two runs have the same object. If its path goes through an
// element, they can have different elements.
func (a arrival) sameObject(b arrival) bool { return a.root == b.root && a.path == b.path }

// second returns the root and the path of the second lock of an access that a run makes.
func (p *Program) second(a arrival, access claim.Access) (root, path string) {
	if access.Also.Global != "" {
		return "var " + access.Also.Global, access.Also.Path
	}
	return p.nearest(p.syms.str(a.start), claim.Join(p.syms.str(a.base), access.Also.Path))
}

// sameLocks reports whether two runs that meet at one lock also have the same second lock.
func (p *Program) sameLocks(m meeting, use, change claim.Access) bool {
	useRoot, usePath := p.second(m.a, use)
	changeRoot, changePath := p.second(m.b, change)
	return useRoot == changeRoot && usePath == changePath
}

// meetings returns the runs that can be at the places a and b at the same time, with one
// object. It does not look at the locks and guards of the runs. Their order is fixed, and
// a run without a lock comes before the same run with a lock.
func (p *Program) meetings(a, b claim.Place) iter.Seq[meeting] {
	return func(yield func(meeting) bool) {
		others := p.arrivals(b)
		if len(others) == 0 {
			return
		}
		for _, x := range p.arrivals(a) {
			for _, y := range others {
				if x.sameObject(y) && p.together(x, y) && !yield(meeting{x, y}) {
					return
				}
			}
		}
	}
}

// together reports whether two runs can be at the same time.
func (p *Program) together(x, y arrival) bool {
	starts, _ := p.startsBoth(x, y)
	return starts && parallel(x.loop, y.loop) && !(x.single && y.single) &&
		!(x.first != variableID{} && x.first == y.first && p.sameInstance(x, y, p.syms.str(x.first.root)))
}

// arrivals returns the runs that come to a place with a shared object, in a fixed
// order. The caller must not change the result.
func (p *Program) arrivals(at claim.Place) []arrival {
	known, ok := p.arrived[at]
	if !ok {
		known = p.findArrivals(at)
		p.arrived[at] = known
	}
	return known
}

func (p *Program) findArrivals(at claim.Place) []arrival {
	fnID, ok := p.syms.lookup(at.Func)
	if !ok {
		return nil
	}
	bindings := p.shared[fnID]
	if len(bindings) == 0 {
		return nil
	}
	byObject := make(map[object]origin)
	for b, from := range bindings {
		o := object{of: b.of, held: b.held, after: b.after, gated: b.gated, loop: b.loop, again: b.again, single: b.single, first: b.first, assumed: b.assumed, doubtful: b.doubtful}
		var root, path string
		switch {
		case at.Object.Global != "" && b.param == noParam:
			root, path = "var "+at.Object.Global, at.Object.Path
			o.start = p.syms.id(root)
		case at.Object.Global == "" && int32(at.Object.Param) == b.param:
			o.start, o.base = b.root, b.path
			root, path = p.nearest(p.syms.str(b.root), claim.Join(p.syms.str(b.path), at.Object.Path))
		default:
			continue
		}
		o.root, o.path = p.syms.id(root), p.syms.id(path)
		order := func(from origin) string {
			return p.syms.str(from.handler) + p.syms.str(from.caller) + p.syms.str(from.doubt)
		}
		if prev, ok := byObject[o]; !ok || order(from) < order(prev) {
			byObject[o] = from
		}
	}
	out := make([]arrival, 0, len(byObject))
	for o, from := range byObject {
		out = append(out, arrival{o, from})
	}
	slices.SortFunc(out, func(a, b arrival) int {
		return cmp.Or(
			cmp.Compare(p.syms.str(a.root), p.syms.str(b.root)),
			cmp.Compare(p.syms.str(a.path), p.syms.str(b.path)),
			cmp.Compare(p.syms.str(a.of), p.syms.str(b.of)),
			cmp.Compare(p.syms.str(a.loop.fn), p.syms.str(b.loop.fn)),
			cmp.Compare(p.syms.str(a.loop.in), p.syms.str(b.loop.in)),
			falseFirst(a.locked(), b.locked()),
			cmp.Compare(a.held, b.held),
			cmp.Compare(a.after, b.after),
			falseFirst(a.gated, b.gated),
			falseFirst(a.again, b.again),
			falseFirst(a.single, b.single),
			cmp.Compare(p.syms.str(a.first.root), p.syms.str(b.first.root)),
			cmp.Compare(p.syms.str(a.first.path), p.syms.str(b.first.path)),
			falseFirst(a.assumed, b.assumed),
			falseFirst(a.doubtful, b.doubtful),
			cmp.Compare(p.syms.str(a.start), p.syms.str(b.start)),
			cmp.Compare(p.syms.str(a.base), p.syms.str(b.base)),
		)
	})
	return out
}

func falseFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}
