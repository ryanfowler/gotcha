package reach

import (
	"cmp"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/report"
)

// maxImplementations is the largest number of methods that support follows from one
// call through an interface.
const maxImplementations = 4

// schedule knows which requests and goroutines can execute each function.
type schedule struct {
	callers map[string][]incoming
	// starters holds the functions that start each goroutine.
	starters map[string][]call
	entries  map[string][]entry
	known    map[runsKey][]starting
}

// incoming is a call that runs a function. recv is the path from the first
// argument to the receiver, for a method of an embedded field.
type incoming struct {
	call
	recv string
}

type runsKey struct {
	report.Access
	locked bool
}

// starting is the function where a request or a goroutine starts. object is the
// object of the access in the frame of that function.
type starting struct {
	fn        string
	goroutine bool
	object    root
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
// object that it starts with, or from a package variable, through fields only. A
// program seldom has two such objects of one type. This is weaker than
// concurrent, which shows that the two runs start with the same object.
//
// It gives no support if the code shows an order or a single owner:
//
//   - The function of the use can wait before it, or the value that it sees stays;
//     see report.Claim.Ordered.
//   - The function that starts the goroutine of the use makes all the changes.
//     Such a function sets the data before the go statement.
//   - One of the runs waits for the other, which is its goroutine.
//   - The run of the change is a goroutine that starts the goroutine of the use.
//     The goroutine of the use does not wait for events in a loop.
//   - Only the last user of the object makes one of the accesses.
//   - Only the function of the use makes a change. It then often owns the data.
//   - The access is a part of the start of the program; see prepares.
//
// If the changes are atomic operations, the run of the change can be unknown: the
// code itself tells that a different run makes it.
func (p *Program) supported(c *report.Claim) (use, change run, ok bool) {
	if c.Ordered {
		return run{}, run{}, false
	}
	if p.schedule == nil {
		p.schedule = p.newSchedule()
	}
	for _, u := range p.runs(c.Use, false) {
		if u.goroutine && p.schedule.startedBy(u.fn, c.Writers) {
			continue
		}
		for _, w := range c.Changes {
			if w.Func == c.Use.Func {
				continue
			}
			if c.Atomic && !p.onlyIn(u, w) {
				return run{fn: u.fn, goroutine: u.goroutine}, run{}, true
			}
			for _, x := range p.runs(w, true) {
				if u.other(x) && !p.schedule.follows(u, x, x.goroutine && !p.loops[u.fn]) && !p.schedule.follows(x, u, false) {
					return run{fn: u.fn, goroutine: u.goroutine}, run{fn: x.fn, goroutine: x.goroutine}, true
				}
			}
		}
	}
	return run{}, run{}, false
}

// onlyIn reports whether goroutine u is the only known run that makes the change.
func (p *Program) onlyIn(u starting, change report.Access) bool {
	runs := p.runs(change, true)
	return u.goroutine && len(runs) > 0 && !slices.ContainsFunc(runs, func(x starting) bool { return x.fn != u.fn || !x.goroutine })
}

// prepares reports whether the name of a function tells that it makes an object
// or prepares it for its first use. The code that such a function calls runs
// before other code can use the object.
func prepares(fn string) bool {
	name := declared(fn)
	name = strings.ToLower(name[strings.LastIndex(name, ".")+1:])
	return slices.ContainsFunc([]string{"init", "new", "start", "open"}, func(p string) bool { return strings.HasPrefix(name, p) })
}

// declared returns the declared function that contains the function literal fn,
// or fn itself.
func declared(fn string) string {
	name, _, _ := strings.Cut(fn, "$")
	return name
}

func (p *Program) newSchedule() *schedule {
	s := &schedule{
		callers:  make(map[string][]incoming),
		starters: make(map[string][]call),
		entries:  make(map[string][]entry),
		known:    make(map[runsKey][]starting),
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
			for _, callee := range callees {
				if callee.Func == "" {
					continue
				}
				if c.Async {
					s.starters[callee.Func] = append(s.starters[callee.Func], c)
				} else {
					// A function that gets a literal can call it under a lock.
					c.Locked = c.Locked || c.Kept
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
	for _, t := range sorted(p.boxed) {
		methods := p.boxed[t]
		if !slices.ContainsFunc(p.ifaces[iface], func(m string) bool { _, ok := methods[m]; return !ok }) && !slices.Contains(out, methods[name]) {
			out = append(out, methods[name])
		}
	}
	if len(out) > maxImplementations {
		return nil
	}
	return out
}

// startedBy reports whether each function in all, or a literal in it, starts
// goroutine fn.
func (s *schedule) startedBy(fn string, all []string) bool {
	return !slices.ContainsFunc(all, func(f string) bool {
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
func (p *Program) runs(a report.Access, locked bool) []starting {
	s := p.schedule
	key := runsKey{a, locked}
	if out, ok := s.known[key]; ok {
		return out
	}
	var out []starting
	seen := map[report.Access]bool{a: true}
	objects := make(map[string]int) // the number of objects by function
	work := []report.Access{a}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		out = append(out, p.starts(at, locked)...)
		if prepares(at.Func) {
			continue
		}
		for _, c := range s.callers[at.Func] {
			if c.Locked && !locked || c.Last {
				continue
			}
			from, ok := before(c, at.Object)
			if next := (report.Access{Func: c.Caller, Object: from}); ok && !seen[next] && objects[c.Caller] < maxObjects {
				seen[next] = true
				objects[c.Caller]++
				work = append(work, next)
			}
		}
	}
	slices.SortFunc(out, func(a, b starting) int {
		if a.goroutine != b.goroutine {
			if a.goroutine {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(a.fn, b.fn), cmp.Compare(a.object.Type, b.object.Type), cmp.Compare(a.object.Path, b.object.Path))
	})
	out = slices.Compact(out)
	s.known[key] = out
	return out
}

// starts returns the runs that start in the function of access a, and that can
// name its object. If locked is false, a goroutine does not count if a lock is
// possibly held at its start, unless the goroutine waits for events in a loop:
// the starter often waits for the end of such a goroutine, and holds the lock
// for it.
func (p *Program) starts(a report.Access, locked bool) []starting {
	var out []starting
	add := func(goroutine bool, frame []root) {
		run := starting{fn: a.Func, goroutine: goroutine}
		if a.Object.Global != "" {
			run.object = root{"var " + a.Object.Global, a.Object.Path}
		} else if i := a.Object.Param; i < len(frame) && frame[i].Type != "" {
			run.object = root{frame[i].Type, join(frame[i].Path, a.Object.Path)}
		}
		if run.object.Type != "" && !hasElement(run.object.Path) {
			out = append(out, run)
		}
	}
	for _, e := range p.schedule.entries[a.Func] {
		// A goroutine is also a starter. A request can make a handler for
		// itself only.
		if _, inRequest := p.requests[e.In]; !e.Loop && !inRequest {
			add(false, e.Frame)
		}
	}
	for _, c := range p.schedule.starters[a.Func] {
		if locked || p.loops[a.Func] || !c.Locked && p.schedule.unlocked(c.Caller, make(map[string]bool)) {
			add(true, c.Frame)
		}
	}
	return out
}

// before returns the object in the frame of the caller of c that is object o of
// the callee. It returns false if the caller cannot name the object, or if the
// path is too long, as in a recursive structure.
func before(c incoming, o report.Object) (report.Object, bool) {
	if c.Same || o.Global != "" {
		return o, true
	}
	if o.Param >= len(c.Args) || c.Args[o.Param] == nil {
		return report.Object{}, false
	}
	from := *c.Args[o.Param]
	if o.Param == 0 {
		from.Path = join(from.Path, c.recv)
	}
	from.Path = join(from.Path, o.Path)
	return from, strings.Count(from.Path, ".") < maxDepth
}
