package reach

import (
	"cmp"
	"iter"
	"slices"

	"github.com/ryanfowler/gotcha/internal/claim"
)

// This file answers one question for all rules: can the program make two accesses to
// one object at the same time? The answer has one of two strengths. A meeting is a
// proof: both runs start with the same object. The search in support.go is weaker.

// overlap tells how well the program shows that two accesses can be at the same time.
// use and change are the runs that make them. They are empty without evidence.
type overlap struct {
	evidence    claim.Evidence
	use, change run
}

// overlap returns the best evidence for a claim. It looks for support only if the
// claim needs it.
func (p *Program) overlap(c *claim.Claim) overlap {
	if o := p.proof(c); o.evidence == claim.Proof || c.Needs != claim.Support {
		return o
	}
	if use, change, ok := p.supported(c); ok {
		return overlap{claim.Support, use, change}
	}
	return overlap{}
}

// proof looks for two runs that make the accesses of a claim to one object at the
// same time, with no lock held by a caller of the use. It prefers two requests.
func (p *Program) proof(c *claim.Claim) overlap {
	var out overlap
	for _, change := range c.Changes {
		for m := range p.meetings(c.Use.Place, change.Place) {
			if !m.a.free() || hasElement(m.a.path) {
				continue
			}
			out = overlap{claim.Proof, p.path(m.a), p.path(m.b)}
			if !out.use.goroutine && !out.change.goroutine {
				return out
			}
		}
	}
	return out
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
	root, path string
	locked     bool // see binding
	guarded    bool // see binding
	loop       loop
	again      bool // see binding
	single     bool // see binding
}

// free reports whether no caller can protect the object during the run.
func (o object) free() bool { return !o.locked && !o.guarded }

// inRequest reports whether the run is a request, and not a goroutine.
func (o object) inRequest() bool { return o.loop == loop{} && !o.single }

// sameObject reports whether two runs have the same object. If its path goes through an
// element, they can have different elements.
func (a arrival) sameObject(b arrival) bool { return a.root == b.root && a.path == b.path }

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
				if x.sameObject(y) && parallel(x.loop, y.loop) && !(x.single && y.single) && !yield(meeting{x, y}) {
					return
				}
			}
		}
	}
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
	byObject := make(map[object]origin)
	for b, from := range p.shared[at.Func] {
		o := object{root: b.root, path: join(b.path, at.Object.Path), locked: b.locked, guarded: b.guarded, loop: b.loop, again: b.again, single: b.single}
		switch {
		case at.Object.Global != "" && b.param == noParam:
			o.root, o.path = "var "+at.Object.Global, at.Object.Path
		case at.Object.Global == "" && at.Object.Param == b.param:
		default:
			continue
		}
		if prev, ok := byObject[o]; !ok || from.handler+from.caller < prev.handler+prev.caller {
			byObject[o] = from
		}
	}
	out := make([]arrival, 0, len(byObject))
	for o, from := range byObject {
		out = append(out, arrival{o, from})
	}
	slices.SortFunc(out, func(a, b arrival) int {
		return cmp.Or(cmp.Compare(a.root, b.root), cmp.Compare(a.path, b.path), cmp.Compare(a.loop.fn, b.loop.fn), cmp.Compare(a.loop.in, b.loop.in),
			falseFirst(a.locked, b.locked), falseFirst(a.guarded, b.guarded), falseFirst(a.again, b.again), falseFirst(a.single, b.single))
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
