package reach

import (
	"cmp"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// maxImplementations is the largest number of methods that support follows from one
// call through an interface.
const maxImplementations = 4

// maxWays limits the ways to one place that runs keeps apart.
const maxWays = 8

// schedule knows which requests and goroutines can execute each function.
type schedule struct {
	callers map[string][]incoming
	// starters holds the functions that start each goroutine.
	starters map[string][]call
	entries  map[string][]entry
	known    map[runsKey][]starting
	tests    map[[2]string]string // see withTests
}

// incoming is a call that runs a function. recv is the path from the first
// argument to the receiver, for a method of an embedded field. tests has the names
// of the fields that decide if the call runs; see testNames.
type incoming struct {
	call
	recv  string
	tests string
}

type runsKey struct {
	claim.Place
	locked bool
}

// starting is the function where a request, a goroutine, or the call of a client starts.
// object is the object of the access in the frame of that function.
type starting struct {
	fn        string
	goroutine bool
	client    bool // see client.go
	object    root
	// after tells whether the run can wait on the way to the function of the access, and
	// tests names the fields whose tests decide if it gets there; see withTests. Only
	// the runs of clients depend on them.
	after  engine.Wait
	tests  string
	handed handing // of the object of a goroutine
}

// other reports whether x is a different run than s that can use the same
// object. Two paths from one shared object lead to different objects. The two
// runs can also start at different objects, such as a server and its client.
func (s starting) other(x starting) bool {
	return (s.fn != x.fn || s.goroutine != x.goroutine) &&
		(s.object.Type != x.object.Type || s.object.Path == x.object.Path)
}

// supported looks for two separate runs that make the accesses of a claim: a
// request or a goroutine that makes the use, with no lock held by a caller, and
// a different one that makes a change. Each run must get the object from the
// object that it starts with, or from a package variable. A program seldom has
// two such objects of one type. This is weaker than proof, which shows that the
// two runs start with the same object, and that they use the same element of a
// map or a slice.
//
// It gives no support if the code shows an order or a single owner:
//
//   - The function of the use can wait before it, or the value that it sees stays;
//     see claim.Access.After.
//   - The function that starts the goroutine of the use makes all the changes.
//     Such a function sets the data before the go statement.
//   - One of the runs waits for the other, which is its goroutine.
//   - The run of the change is a goroutine that starts the goroutine of the use.
//     The goroutine of the use does not wait for events in a loop.
//   - Only the last user of the object makes one of the accesses.
//   - Only the function of the use makes a change. It then often owns the data.
//   - The access is a part of the start of the program; see prepares.
//
// One of the two runs can also be the call of a client; see besideClient. The result then
// has an assumption, which replaces the one of the rule. If a run gets the object from a
// map or a slice, the finding also assumes that the two runs use the same element.
//
// If the changes are atomic operations, the run of the change can be unknown: the
// code itself tells that a different run makes it.
func (p *Program) supported(c *claim.Claim) (overlap, bool) {
	if c.Use.After == engine.Waits || len(c.Changes) == 0 {
		return overlap{}, false
	}
	var withClient overlap
	found := false
	for _, u := range p.runs(c.Use.Place, false) {
		if u.goroutine && p.runners().startedBy(u.fn, c.Writers) {
			continue
		}
		for _, w := range c.Changes {
			if w.Func == c.Use.Func {
				continue
			}
			changes := p.runs(w.Place, true)
			if w.Atomic && !u.client && !slices.ContainsFunc(changes, func(x starting) bool { return !x.client }) {
				return overlap{evidence: claim.Support, use: p.run(u.fn, u.goroutine), element: u.element()}, true
			}
			for _, x := range changes {
				if u.client || x.client {
					if found || !p.besideClient(u, c.Use, x, w) && !p.besideClient(x, w, u, c.Use) {
						continue
					}
					client, g := u, x
					if x.client {
						client, g = x, u
					}
					found = true
					withClient = overlap{evidence: claim.Support, use: u.run(p), change: x.run(p), open: []string{assumesClient(client, g)}, element: u.element() || x.element()}
					continue
				}
				if u.other(x) && !p.runners().follows(u, x, x.goroutine && !p.loops[u.fn]) && !p.runners().follows(x, u, false) {
					return overlap{evidence: claim.Support, use: p.run(u.fn, u.goroutine), change: p.run(x.fn, x.goroutine), element: u.element() || x.element()}, true
				}
			}
		}
	}
	return withClient, found
}

// element reports whether the run gets the object from a map or a slice.
func (s starting) element() bool { return claim.HasElement(s.object.Path) }

// run returns the run that starts at s.
func (s starting) run(p *Program) run {
	r := p.run(s.fn, s.goroutine)
	r.client = s.client
	return r
}

// prepares reports whether the name of a function tells that it makes an object
// or prepares it for its first use. The code that such a function calls runs
// before other code can use the object.
func prepares(fn string) bool {
	name := declared(fn)
	return engine.StartsWithWord(name[strings.LastIndex(name, ".")+1:], "init", "initialize", "initialise", "new", "start", "startup", "open")
}

// declared returns the declared function that contains the function literal fn,
// or fn itself.
func declared(fn string) string {
	name, _, _ := strings.Cut(fn, "$")
	return name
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
		starters: make(map[string][]call),
		entries:  make(map[string][]entry),
		known:    make(map[runsKey][]starting),
		tests:    make(map[[2]string]string),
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
			tests := testNames(c.Tests)
			for _, callee := range callees {
				if callee.Func == "" {
					continue
				}
				if c.Async {
					s.starters[callee.Func] = append(s.starters[callee.Func], c)
				} else {
					// A function that gets a literal can call it under a lock.
					if c.Kept {
						c.Locked, c.Holds = true, ""
					}
					s.callers[callee.Func] = append(s.callers[callee.Func], incoming{c, callee.Path, tests})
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

// startedBy reports whether each function in all, or a literal in it, starts
// goroutine fn. It is false if all is empty.
func (s *schedule) startedBy(fn string, all []string) bool {
	return len(all) > 0 && !slices.ContainsFunc(all, func(f string) bool {
		return !slices.ContainsFunc(s.starters[fn], func(c call) bool { return declared(c.Caller) == declared(f) })
	})
}

// unlocked reports whether some run of fn can have no lock from its callers.
func (s *schedule) unlocked(fn string, seen map[string]bool) bool {
	if len(s.callers[fn]) == 0 || len(s.starters[fn])+len(s.entries[fn]) > 0 {
		return true
	}
	seen[fn] = true
	return slices.ContainsFunc(s.callers[fn], func(c incoming) bool {
		return !c.Locked && !seen[c.Caller] && s.unlocked(c.Caller, seen)
	})
}

// follows reports whether run x can be the one that starts goroutine g and then
// waits for its end. Run x then does nothing else while g runs. If some callers
// of the starter are not known, x can be one of them.
//
// With always, x does not have to wait. A goroutine often runs one time for an
// object, and changes the data before it starts other goroutines. Many requests
// run at the same time, so this is not so for a request. It is also not so for a
// goroutine that waits in a loop: x can make a later change while it runs.
func (s *schedule) follows(g, x starting, always bool) bool {
	if !g.goroutine {
		return false
	}
	seen := make(map[string]bool)
	var work []string
	joined := false
	add := func(fn string) {
		if !seen[fn] {
			seen[fn] = true
			work = append(work, fn)
		}
	}
	addStarters := func(fn string) {
		for _, c := range s.starters[fn] {
			if c.Joined || always {
				joined = joined || c.Joined
				add(c.Caller)
			}
		}
	}
	addStarters(g.fn)
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		known := len(s.callers[fn])+len(s.starters[fn])+len(s.entries[fn]) > 0 || strings.HasSuffix(fn, ".main")
		if fn == x.fn || joined && !known {
			return true
		}
		addStarters(fn)
		for _, c := range s.callers[fn] {
			add(c.Caller)
		}
	}
	return false
}

// runs returns the requests and the goroutines that can make access a to an
// object that they start with, the requests first. If locked is false, a run in
// which a caller can hold a lock does not count. A run that is the last
// user of the object never counts.
func (p *Program) runs(a claim.Place, locked bool) []starting {
	s := p.runners()
	key := runsKey{a, locked}
	if out, ok := s.known[key]; ok {
		return out
	}
	var out []starting
	type step struct {
		claim.Place
		after engine.Wait
		tests string
	}
	seen := map[step]bool{{Place: a}: true}
	ways := map[claim.Place]int{a: 1}
	objects := make(map[string]int) // the number of objects by function
	work := []step{{Place: a}}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		for _, run := range p.starts(at.Place, locked) {
			run.after, run.tests = at.after, at.tests
			out = append(out, run)
		}
		if prepares(at.Func) {
			continue
		}
		for _, c := range s.callers[at.Func] {
			if c.Locked && !locked || c.Last {
				continue
			}
			from, ok := before(c, at.Object)
			next := step{claim.Place{Func: c.Caller, Object: from}, max(at.after, c.After), s.withTests(at.tests, c.tests)}
			if !ok || seen[next] || ways[next.Place] == 0 && objects[c.Caller] >= maxObjects || ways[next.Place] >= maxWays {
				continue
			}
			if ways[next.Place] == 0 {
				objects[c.Caller]++
			}
			ways[next.Place]++
			seen[next] = true
			work = append(work, next)
		}
	}
	slices.SortFunc(out, func(a, b starting) int {
		if a.goroutine != b.goroutine {
			if a.goroutine {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(a.fn, b.fn), cmp.Compare(a.object.Type, b.object.Type), cmp.Compare(a.object.Path, b.object.Path),
			cmp.Compare(a.object.Of, b.object.Of), falseFirst(b.client, a.client), cmp.Compare(a.after, b.after), cmp.Compare(a.tests, b.tests),
			cmp.Compare(a.handed.by, b.handed.by), falseFirst(a.handed.made, b.handed.made),
			cmp.Compare(a.handed.object.Type, b.handed.object.Type), cmp.Compare(a.handed.object.Path, b.handed.object.Path))
	})
	out = slices.Compact(out)
	s.known[key] = out
	return out
}

// starts returns the runs that start in the function of access a, and that can
// name its object. The runs of clients are among them. If locked is false, a goroutine does not count if a lock is
// possibly held at its start, unless the goroutine waits for events in a loop:
// the starter often waits for the end of such a goroutine, and holds the lock
// for it.
func (p *Program) starts(a claim.Place, locked bool) []starting {
	var out []starting
	add := func(run starting, frame []root) {
		run.fn = a.Func
		if a.Object.Global != "" {
			run.object = root{Type: "var " + a.Object.Global, Path: a.Object.Path}
		} else if i := a.Object.Param; i < len(frame) && frame[i].Type != "" {
			run.object = root{Type: frame[i].Type, Path: claim.Join(frame[i].Path, a.Object.Path)}
		}
		if run.object.Type != "" {
			out = append(out, run)
		}
	}
	for _, e := range p.runners().entries[a.Func] {
		// A goroutine is also a starter. A request can make a handler for
		// itself only.
		if !e.Loop && !p.serving[e.In] && (locked || !e.Locked) {
			add(starting{}, e.Frame)
		}
	}
	for _, c := range p.runners().starters[a.Func] {
		if locked || p.loops[a.Func] || !c.Locked && p.runners().unlocked(c.Caller, make(map[string]bool)) {
			add(starting{goroutine: true, handed: p.handedOver(c, a.Object)}, c.Frame)
		}
	}
	if typ := p.clientOf(a.Func); typ != "" && a.Object.Param == 0 && !prepares(a.Func) {
		add(starting{client: true}, []root{{Type: typ}})
	}
	return out
}

// before returns the object in the frame of the caller of c that is object o of
// the callee. It returns false if the caller cannot name the object, or if the
// path is too long, as in a recursive structure.
func before(c incoming, o claim.Object) (claim.Object, bool) {
	if c.Same || o.Global != "" {
		return o, true
	}
	if o.Param >= len(c.Args) || c.Args[o.Param] == nil {
		return claim.Object{}, false
	}
	from := *c.Args[o.Param]
	if o.Param == 0 {
		from.Path = claim.Join(from.Path, c.recv)
	}
	from.Path = claim.Join(from.Path, o.Path)
	return from, !tooLong(from.Path)
}
