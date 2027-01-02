package reach

import (
	"cmp"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file goes back from an access to the starts of the runs that make it. The calls between them give the object other names:
//
//	func (s *server) flush() { s.buf.reset() } // the start: a goroutine has the object s.buf
//	func (b *buffer) reset() { b.n = 0 }       // the access: the object is b
//
// Many accesses have the same way back. Each place thus keeps its runs, and the walk examines each call once for each object.

// maxImplementations is the largest number of methods that the walk follows from one
// call through an interface.
const maxImplementations = 4

// maxPaths limits the objects of one function. A recursion through many different fields has a path for each order of them.
const maxPaths = 512

// schedule knows which requests and goroutines can execute each function.
type schedule struct {
	callers map[string][]incoming
	// starters holds the functions that start each goroutine.
	starters map[string][]*call
	entries  map[string][]entry
	// withoutLock has the functions that a call without a lock leads to; see unlocked. It is nil before the first use.
	withoutLock map[string]bool
	stops       map[claim.Place]*stop // see Program.stopAt
	paths       map[string]int        // the number of stops of each function
	open        []*stop               // the places whose runs are not complete, in the order of their indices
}

// incoming is a call that runs a function. recv is the path from the first
// argument to the receiver, for a method of an embedded field.
type incoming struct {
	*call
	recv string
}

// starting is the function where a request, a goroutine, or the call of a client starts.
// object is the object of the access in the frame of that function.
type starting struct {
	fn        string
	goroutine bool
	client    bool // see client.go
	object    root
	handed    handing // of the object of a goroutine
	at        *stop
}

// route tells what happens on the way of a run from its start to a place. It must have only a few values, because the walk keeps each
// of them. A question about the names on the way, such as the tested fields, is for comesFrom.
type route struct {
	locked bool        // a caller possibly holds a lock
	after  engine.Wait // the run possibly waits
}

// covers reports whether a run with route r can do all that a run with route other can do.
func (r route) covers(other route) bool {
	return (!r.locked || other.locked) && r.after <= other.after
}

// arriving is a run that comes to a place with an object.
type arriving struct {
	starting
	route
}

// stop is a place, and the runs that come to it. Places that lead to each other, as in a recursion, are complete together: low is
// the smallest index of an open place to which the callers of the place lead.
type stop struct {
	index, low int
	complete   bool
	callers    []step
	routes     map[*starting][]route // no route from a start covers a different one
	sorted     []arriving            // see Program.runs
}

// step is a call that leads to a place.
type step struct {
	from *stop
	call *incoming
}

// runs returns the requests, the goroutines, and the calls of clients that can come to a place with an object that they start with.
// Their order is fixed, and the requests are the first. The run that is the last user of the object is not among them. The caller must
// not change the result.
func (p *Program) runs(at claim.Place) []arriving {
	s := p.stopAt(at)
	if s.sorted == nil {
		for start, routes := range s.routes {
			for _, r := range routes {
				s.sorted = append(s.sorted, arriving{*start, r})
			}
		}
		slices.SortFunc(s.sorted, compareRuns)
	}
	return s.sorted
}

func compareRuns(a, b arriving) int {
	return cmp.Or(falseFirst(a.goroutine, b.goroutine), cmp.Compare(a.fn, b.fn), cmp.Compare(a.object.Type, b.object.Type),
		cmp.Compare(a.object.Path, b.object.Path), cmp.Compare(a.object.Of, b.object.Of), falseFirst(b.client, a.client),
		cmp.Compare(a.after, b.after), falseFirst(a.locked, b.locked),
		cmp.Compare(a.handed.by, b.handed.by), falseFirst(a.handed.made, b.handed.made),
		cmp.Compare(a.handed.object.Type, b.handed.object.Type), cmp.Compare(a.handed.object.Path, b.handed.object.Path))
}

// stopAt returns the stop for a place. If the place is a part of a recursion that the walk still examines, its runs are not complete.
func (p *Program) stopAt(at claim.Place) *stop {
	w := p.runners()
	if s, ok := w.stops[at]; ok {
		return s
	}
	s := &stop{index: len(w.stops), low: len(w.stops), routes: make(map[*starting][]route)}
	w.stops[at] = s
	w.paths[at.Func]++
	first := len(w.open)
	w.open = append(w.open, s)
	p.addStarts(s, at)
	if !prepares(at.Func) {
		for i := range w.callers[at.Func] {
			c := &w.callers[at.Func][i]
			object, ok := before(*c, at.Object)
			next := claim.Place{Func: c.Caller, Object: object}
			if c.Last || !ok || recursive(object.Path) || w.stops[next] == nil && w.paths[c.Caller] >= maxPaths {
				continue
			}
			from := p.stopAt(next)
			if !from.complete {
				s.low = min(s.low, from.low)
			}
			s.callers = append(s.callers, step{from, c})
		}
	}
	if s.low < s.index {
		return s // a place that waits for this one completes it
	}
	group := w.open[first:]
	w.open = w.open[:first]
	for grows := true; grows; {
		grows = false
		for _, member := range slices.Backward(group) {
			grows = member.join() || grows
		}
	}
	for _, member := range group {
		member.complete = true
	}
	return s
}

// recursive reports whether a path takes the same field two times, such as "left.right.left". A recursion through a structure gives
// its object a longer path each time, and the shorter paths already have its runs.
func recursive(path string) bool {
	steps := strings.Split(path, ".")
	for i, step := range steps {
		if step != claim.Element && slices.Contains(steps[:i], step) {
			return true
		}
	}
	return false
}

// join adds the runs of the callers to s. It reports whether s gets a new run.
func (s *stop) join() (grows bool) {
	for _, c := range s.callers {
		for start, routes := range c.from.routes {
			for _, r := range routes {
				grows = s.add(start, route{r.locked || c.call.Locked, max(r.after, c.call.After)}) || grows
			}
		}
	}
	return grows
}

// comesFrom reports whether calls that are all possible lead from the place start to s.
func (s *stop) comesFrom(start *stop, possible func(c *incoming) bool) bool {
	seen, work := map[*stop]bool{s: true}, []*stop{s}
	for i := 0; i < len(work); i++ {
		if work[i] == start {
			return true
		}
		for _, c := range work[i].callers {
			if !seen[c.from] && possible(c.call) {
				seen[c.from] = true
				work = append(work, c.from)
			}
		}
	}
	return false
}

// add adds a run to s, and removes the runs that it covers. It reports whether no other run covers the new one.
func (s *stop) add(start *starting, r route) bool {
	routes := s.routes[start]
	if slices.ContainsFunc(routes, func(known route) bool { return known.covers(r) }) {
		return false
	}
	s.routes[start] = append(slices.DeleteFunc(slices.Clone(routes), r.covers), r)
	return true
}

// addStarts adds the runs that start in the function of the place a, and that can
// name its object. The runs of clients are among them. A goroutine is locked if a lock is
// possibly held at its start, unless the goroutine waits for events in a loop:
// the starter often waits for the end of the other goroutines, and holds the lock
// for them.
func (p *Program) addStarts(s *stop, a claim.Place) {
	add := func(run starting, locked bool, frame []root) {
		run.fn, run.at = a.Func, s
		if a.Object.Global != "" {
			run.object = root{Type: "var " + a.Object.Global, Path: a.Object.Path}
		} else if i := a.Object.Param; i < len(frame) && frame[i].Type != "" {
			run.object = root{Type: frame[i].Type, Path: claim.Join(frame[i].Path, a.Object.Path)}
		}
		if run.object.Type != "" {
			s.add(&run, route{locked: locked})
		}
	}
	for _, e := range p.runners().entries[a.Func] {
		// A goroutine is also a starter. A request can make a handler for
		// itself only.
		if !e.Loop && !p.serving[e.In] {
			add(starting{}, e.Locked, e.Frame)
		}
	}
	for _, c := range p.runners().starters[a.Func] {
		locked := !p.loops[a.Func] && (c.Locked || !p.runners().unlocked(c.Caller))
		add(starting{goroutine: true, handed: p.handedOver(c, a.Object)}, locked, c.Frame)
	}
	if typ := p.clientOf(a.Func); typ != "" && a.Object.Param == 0 && !prepares(a.Func) {
		add(starting{client: true}, false, []root{{Type: typ}})
	}
}

// before returns the object in the frame of the caller of c that is object o of
// the callee. It returns false if the caller cannot name the object, or if the
// path is too long, as in a recursive structure.
func before(c incoming, o claim.Object) (claim.Object, bool) {
	if c.Same || o.Global != "" {
		return o, true
	}
	if o.Param >= len(c.Args) || !c.Args[o.Param].Set {
		return claim.Object{}, false
	}
	from := c.Args[o.Param].Object
	if o.Param == 0 {
		from.Path = claim.Join(from.Path, c.recv)
	}
	from.Path = claim.Join(from.Path, o.Path)
	return from, !tooLong(from.Path)
}

// runners returns the schedule of the program.
func (p *Program) runners() *schedule {
	if p.schedule == nil {
		p.schedule = p.newSchedule()
	}
	return p.schedule
}

func (p *Program) newSchedule() *schedule {
	s := &schedule{
		callers:  make(map[string][]incoming),
		starters: make(map[string][]*call),
		entries:  make(map[string][]entry),
		stops:    make(map[claim.Place]*stop),
		paths:    make(map[string]int),
	}
	for _, e := range p.entries {
		s.entries[e.Func] = append(s.entries[e.Func], e)
	}
	dispatch := make(map[string][]method)
	for _, fn := range sorted(p.calls) {
		for _, c := range p.calls[fn] {
			callees := []method{{Func: c.Callee}}
			if c.Iface != "" {
				key := c.Iface + " " + c.Method
				if _, ok := dispatch[key]; !ok {
					dispatch[key] = p.implementations(c.Iface, c.Method)
				}
				callees = dispatch[key]
			}
			if c.Kept && !c.Async { // a function that gets a literal can call it under a lock
				kept := *c
				kept.Locked, kept.Holds = true, ""
				c = &kept
			}
			for _, callee := range callees {
				if callee.Func == "" {
					continue
				}
				if c.Async {
					s.starters[callee.Func] = append(s.starters[callee.Func], c)
				} else {
					s.callers[callee.Func] = append(s.callers[callee.Func], incoming{c, callee.Path})
				}
			}
		}
	}
	return s
}

// implementations returns the methods that a call through an interface can run.
// It returns nil for an interface that other modules use, such as io.Closer, and
// for an interface with many types: most of the types have no relation to the
// call.
func (p *Program) implementations(iface, name string) []method {
	if p.open(iface, 0) {
		return nil
	}
	var out []method
	for _, methods := range p.behindInterface(iface) {
		if !slices.Contains(out, methods[name]) {
			out = append(out, methods[name])
		}
		if len(out) > maxImplementations {
			return nil
		}
	}
	return out
}

// unlocked reports whether some run of fn can have no lock from its callers.
func (s *schedule) unlocked(fn string) bool {
	if s.withoutLock == nil {
		s.findUnlocked()
	}
	return s.starts(fn) || s.withoutLock[fn]
}

// starts reports whether runs start in fn: no function of the program calls it, or a goroutine or a request runs it.
func (s *schedule) starts(fn string) bool {
	return len(s.callers[fn]) == 0 || len(s.starters[fn])+len(s.entries[fn]) > 0
}

// findUnlocked follows the calls without a lock from the functions where runs start.
func (s *schedule) findUnlocked() {
	s.withoutLock = make(map[string]bool)
	calls := make(map[string][]string) // from a function that calls without a lock to its callees
	var work []string
	for fn, callers := range s.callers {
		for _, c := range callers {
			if c.Locked {
				continue
			}
			if calls[c.Caller] == nil && s.starts(c.Caller) {
				work = append(work, c.Caller)
			}
			calls[c.Caller] = append(calls[c.Caller], fn)
		}
	}
	for len(work) > 0 {
		callees := calls[work[len(work)-1]]
		work = work[:len(work)-1]
		for _, fn := range callees {
			if !s.withoutLock[fn] {
				s.withoutLock[fn] = true
				work = append(work, fn)
			}
		}
	}
}
