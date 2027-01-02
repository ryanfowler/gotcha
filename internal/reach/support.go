package reach

import (
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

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
	for _, u := range p.runs(c.Use.Place) {
		if u.locked || u.goroutine && p.runners().startedBy(u.fn, c.Writers) {
			continue
		}
		for _, w := range c.Changes {
			if w.Func == c.Use.Func {
				continue
			}
			changes := p.runs(w.Place)
			if w.Atomic && !u.client && !slices.ContainsFunc(changes, func(x arriving) bool { return !x.client }) {
				return overlap{evidence: claim.Support, use: p.run(u.fn, u.goroutine), element: u.element()}, true
			}
			for _, x := range changes {
				if u.client || x.client {
					if found || !p.besideClient(u, c.Use, true, x, w) && !p.besideClient(x, w, false, u, c.Use) {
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
				if u.other(x.starting) && !p.runners().follows(u, x, x.goroutine && !p.loops[u.fn]) && !p.runners().follows(x, u, false) {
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

// startedBy reports whether each function in all, or a literal in it, starts
// goroutine fn. It is false if all is empty.
func (s *schedule) startedBy(fn string, all []string) bool {
	return len(all) > 0 && !slices.ContainsFunc(all, func(f string) bool {
		return !slices.ContainsFunc(s.starters[fn], func(c *call) bool { return declared(c.Caller) == declared(f) })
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
func (s *schedule) follows(g, x arriving, always bool) bool {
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
