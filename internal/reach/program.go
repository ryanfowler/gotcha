package reach

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/report"
)

// Limits of the search. A structure with more objects, or with a longer path,
// is recursive or too general to follow.
const (
	maxObjects = 64
	maxDepth   = 8
)

// Program is the union of the summaries of some packages.
type Program struct {
	entries []entry
	calls   map[string][]call
	ifaces  map[string][]string
	// boxed holds the methods of each type that the program converts to an
	// interface, in the order of the type names.
	boxed []map[string]method
	// having holds the elements of boxed that have a method.
	having map[string][]map[string]method
	// behind keeps the results of behindInterface.
	behind  map[string][]map[string]method
	widened map[string][]string
	pkgs    map[string]bool   // the paths of the packages
	sole    map[string]method // the results of implementation

	// requests holds the functions that a request can run, with the handler.
	requests map[string]string
	// serving holds the functions of requests, and also the functions that work on
	// one request but that no known handler calls. A handler can call them through
	// a table of functions:
	//
	//	response := routes[path](r)
	//	response.ServeHTTP(w, r) // the response is for this request only
	serving map[string]bool
	// early holds the functions that other code than a request can run, such as
	// the start of the program. It can set the variables that have no value.
	early map[string]bool
	// registrars holds the functions that give a handler to a server.
	registrars map[string]bool
	// setup holds the functions that the code calls outside of requests and of
	// goroutines. Such a call can come before the first request.
	setup map[string]bool
	// shared holds the objects that each function gets from requests.
	shared map[string]map[binding]origin
	data   []packageDatum

	// values holds the functions that the program uses as values.
	values map[string]bool
	// privacy keeps the results of private; see private.go.
	privacy *privacy
	// loops holds the functions that wait for events in a loop.
	loops map[string]bool
	// schedule tells which runs execute a function; see support.go.
	schedule *schedule
	// callers holds the calls of each function; see repeat.go.
	callers map[string][]call
}

type packageDatum struct {
	datum
	pkg string
}

// origin tells how a function gets an object.
type origin struct {
	handler string // the entry where the run starts
	loop    bool   // the handler is a goroutine
	caller  string // the function that passes the object, or "" for an entry
	from    binding
}

// binding tells that parameter param of a function is the object at path from
// the shared object root. The parameter -1 stands for the run itself.
type binding struct {
	param int
	root  string
	path  string
	// locked is true if a caller can hold a lock during the run.
	locked bool
	// guarded is true if other runs of a caller possibly cannot make this run
	// at the same time; see guards.
	guarded bool
	loop    loop
	// again is true if the goroutine of loop makes the run again and again.
	again bool
	// single is true if the run is in a goroutine that a request starts only if
	// no other such goroutine runs; see flags.
	single bool
}

// loop names the goroutine that makes a run, with the function that starts it.
// It is empty for a request.
type loop struct{ fn, in string }

// parallel reports whether the runs of two entries can be at the same time. Two
// goroutines must have the same starter: it then starts both for one object.
func parallel(a, b loop) bool {
	return a == loop{} || b == loop{} || a.in == b.in && a.fn != b.fn
}

const noParam = -1

// Join returns the program that the summaries describe.
func Join(summaries []*Summary) *Program {
	p := &Program{
		calls:      make(map[string][]call),
		ifaces:     make(map[string][]string),
		having:     make(map[string][]map[string]method),
		behind:     make(map[string][]map[string]method),
		widened:    make(map[string][]string),
		pkgs:       make(map[string]bool),
		sole:       make(map[string]method),
		requests:   make(map[string]string),
		serving:    make(map[string]bool),
		early:      make(map[string]bool),
		registrars: make(map[string]bool),
		setup:      make(map[string]bool),
		shared:     make(map[string]map[binding]origin),
		values:     make(map[string]bool),
		loops:      make(map[string]bool),
	}
	bare, made := make(map[string]bool), make(map[string]bool)
	boxed := make(map[string]map[string]method)
	for _, s := range summaries {
		for _, t := range s.Bare {
			bare[t] = true
		}
		for _, t := range s.Made {
			made[t] = true
		}
	}
	for _, s := range summaries {
		p.entries = append(p.entries, s.Entries...)
		for _, fn := range s.Values {
			p.values[fn] = true
		}
		for _, fn := range s.Loops {
			p.loops[fn] = true
		}
		p.pkgs[s.Package] = true
		for to, from := range s.Widened {
			p.widened[to] = append(p.widened[to], from...)
		}
		for _, c := range s.Calls {
			p.calls[c.Caller] = append(p.calls[c.Caller], c)
		}
		for _, d := range s.Data {
			d.Uses = slices.DeleteFunc(slices.Clone(d.Uses), func(u use) bool { return made[ownerOf(u.Filled)] && !bare[ownerOf(u.Filled)] && !bare[u.Filled] })
			p.data = append(p.data, packageDatum{d, s.Package})
		}
		for name, methods := range s.Ifaces {
			p.ifaces[name] = methods
		}
		for name, methods := range s.Boxed {
			boxed[name] = methods
		}
	}
	for _, t := range sorted(boxed) {
		p.boxed = append(p.boxed, boxed[t])
		for name := range boxed[t] {
			p.having[name] = append(p.having[name], boxed[t])
		}
	}
	for _, s := range summaries {
		for _, t := range s.OneClient {
			p.entries = slices.DeleteFunc(p.entries, func(e entry) bool {
				return len(e.Frame) > 0 && e.Frame[0].Type == t && strings.HasSuffix(e.Func, ".ServeHTTP")
			})
		}
	}
	for _, e := range p.entries {
		if !e.Loop {
			p.registrars[e.In] = true
		}
	}
	p.findRequests()
	p.findServing(summaries)
	p.findEarly()
	p.findSetup()
	p.findShared()
	return p
}

// implementation returns the method that a call through an interface runs, if
// all the types of the program that can be behind the interface share it. A
// type that embeds another type has the methods of that type.
func (p *Program) implementation(iface, name string) method {
	key := iface + " " + name
	if m, ok := p.sole[key]; ok {
		return m
	}
	var found method
	if p.open(iface, 0) {
		p.sole[key] = found
		return found
	}
	for _, methods := range p.behindInterface(iface) {
		m := methods[name]
		if found.Func != "" && found.Func != m.Func {
			found = method{}
			break
		}
		if found.Func == "" || len(m.Path) < len(found.Path) {
			found = m
		}
	}
	p.sole[key] = found
	return found
}

// behindInterface returns the methods of each boxed type that implements an
// interface, in the order of the type names.
func (p *Program) behindInterface(iface string) []map[string]method {
	if known, ok := p.behind[iface]; ok {
		return known
	}
	// Search only the types that have the rarest method of the interface.
	candidates := p.boxed
	for _, m := range p.ifaces[iface] {
		if with := p.having[m]; len(with) < len(candidates) {
			candidates = with
		}
	}
	var out []map[string]method
	for _, methods := range candidates {
		if !slices.ContainsFunc(p.ifaces[iface], func(m string) bool { _, ok := methods[m]; return !ok }) {
			out = append(out, methods)
		}
	}
	p.behind[iface] = out
	return out
}

// open reports whether code outside of the program can supply the value behind
// an interface: another module declares the interface, or the program converts a
// value of such an interface to it.
func (p *Program) open(iface string, depth int) bool {
	const maxWidenings = 4
	name, _, _ := strings.Cut(iface, "[") // the type arguments
	pkg := name[:max(strings.LastIndex(name, "."), 0)]
	return !p.pkgs[pkg] || depth > maxWidenings ||
		slices.ContainsFunc(p.widened[iface], func(from string) bool { return from != iface && p.open(from, depth+1) })
}

// target returns the function that c calls, and the path from the first
// argument to the receiver.
func (p *Program) target(c call) (fn, path string) {
	if c.Iface == "" {
		return c.Callee, ""
	}
	m := p.implementation(c.Iface, c.Method)
	return m.Func, m.Path
}

// findRequests finds the functions that a request can run.
func (p *Program) findRequests() {
	var work []string
	visit := func(fn, handler string) {
		if _, ok := p.requests[fn]; !ok && fn != "" {
			p.requests[fn] = handler
			work = append(work, fn)
		}
	}
	for _, e := range p.entries {
		if !e.Loop {
			visit(e.Func, e.Func)
		}
	}
	for len(work) > 0 {
		fn := work[0]
		work = work[1:]
		for _, c := range p.calls[fn] {
			callee, _ := p.target(c)
			visit(callee, p.requests[fn])
		}
	}
}

// findServing finds the functions that work on one request. A function that has a
// parameter for a request does, and also a function that only such functions call.
func (p *Program) findServing(summaries []*Summary) {
	callers := make(map[string][]string)
	for fn, calls := range p.calls {
		for _, c := range calls {
			callee, _ := p.target(c)
			callers[callee] = append(callers[callee], fn)
		}
	}
	var work []string
	visit := func(fn string) {
		if fn != "" && !p.serving[fn] {
			p.serving[fn] = true
			work = append(work, fn)
		}
	}
	for fn := range p.requests {
		visit(fn)
	}
	for _, s := range summaries {
		for _, fn := range s.Serving {
			visit(fn)
		}
	}
	for len(work) > 0 {
		fn := work[0]
		work = work[1:]
		for _, c := range p.calls[fn] {
			callee, _ := p.target(c)
			// Code that is not known can call a function that is also a value.
			if !p.values[callee] && !slices.ContainsFunc(callers[callee], func(fn string) bool { return !p.serving[fn] }) {
				visit(callee)
			}
		}
	}
}

// findEarly finds the functions that other code than a request can run.
func (p *Program) findEarly() {
	handlers := make(map[string]bool)
	for _, e := range p.entries {
		if !e.Loop {
			handlers[e.Func] = true
		}
	}
	var work []string
	visit := func(fn string) {
		// The code that registers a handler does not run it.
		if fn != "" && !p.early[fn] && !handlers[fn] {
			p.early[fn] = true
			work = append(work, fn)
		}
	}
	for fn := range p.calls {
		if _, ok := p.requests[fn]; !ok {
			visit(fn)
		}
	}
	for len(work) > 0 {
		fn := work[0]
		work = work[1:]
		for _, c := range p.calls[fn] {
			callee, _ := p.target(c)
			visit(callee)
		}
	}
}

// findSetup finds the functions that the code calls before it can have requests. It
// starts from the functions that no known code calls or starts, such as main.
func (p *Program) findSetup() {
	called := make(map[string]bool)
	for _, calls := range p.calls {
		for _, c := range calls {
			callee, _ := p.target(c)
			called[callee] = true
		}
	}
	for _, e := range p.entries {
		called[e.Func] = true
	}
	var work []string
	for fn := range p.calls {
		if !called[fn] {
			work = append(work, fn)
		}
	}
	for len(work) > 0 {
		fn := work[0]
		work = work[1:]
		for _, c := range p.calls[fn] {
			callee, _ := p.target(c)
			if callee != "" && !c.Async && !p.setup[callee] {
				p.setup[callee] = true
				work = append(work, callee)
			}
		}
	}
}

// knows reports whether p.shared has b for fn, or a binding that differs from b
// only in that it shows more: less protection, or more runs.
func (p *Program) knows(fn string, b binding) bool {
	for _, locked := range []bool{false, b.locked} {
		for _, guarded := range []bool{false, b.guarded} {
			for _, again := range []bool{true, b.again} {
				k := b
				k.locked, k.guarded, k.again = locked, guarded, again
				if _, ok := p.shared[fn][k]; ok {
					return true
				}
			}
		}
	}
	return false
}

// findShared follows the objects that all the requests share from the handlers
// to the functions that they call.
func (p *Program) findShared() {
	type step struct {
		fn string
		b  binding
	}
	var work []step
	bind := func(fn string, b binding, from origin) {
		if p.shared[fn] == nil {
			p.shared[fn] = make(map[binding]origin)
		}
		if p.knows(fn, b) || len(p.shared[fn]) >= maxObjects || strings.Count(b.path, ".") >= maxDepth {
			return
		}
		p.shared[fn][b] = from
		work = append(work, step{fn, b})
	}
	for _, e := range p.entries {
		var l loop
		if e.Loop {
			l = loop{e.Func, e.In}
		}
		bind(e.Func, binding{param: noParam, loop: l, locked: e.Locked}, origin{handler: e.Func, loop: e.Loop})
		// A request can make a handler for itself only. Other requests do
		// not use the objects of such a handler.
		if p.serving[e.In] {
			continue
		}
		for i, r := range e.Frame {
			if r.Type != "" {
				bind(e.Func, binding{param: i, root: r.Type, path: r.Path, loop: l, locked: e.Locked}, origin{handler: e.Func, loop: e.Loop})
			}
		}
	}
	for len(work) > 0 {
		s := work[0]
		work = work[1:]
		from := origin{p.shared[s.fn][s.b].handler, s.b.loop != loop{}, s.fn, s.b}
		for _, c := range p.calls[s.fn] {
			callee, recv := p.target(c)
			if callee == "" || c.Last {
				continue
			}
			to := s.b
			to.locked, to.guarded = to.locked || c.Kept || c.Locked && !c.Async, to.guarded || c.Guarded
			to.again = to.again || c.Again && to.loop != loop{}
			to.single = c.Single || to.single && !c.Async
			if c.Same || to.param == noParam {
				bind(callee, to, from)
			}
			if c.Same {
				continue
			}
			for i, arg := range c.Args {
				if arg == nil {
					continue
				}
				path := arg.Path
				if i == 0 {
					path = join(path, recv)
				}
				if arg.Global != "" && s.b.param == noParam {
					bind(callee, binding{i, "var " + arg.Global, path, to.locked, to.guarded, s.b.loop, to.again, to.single}, from)
				} else if arg.Global == "" && arg.Param == s.b.param {
					bind(callee, binding{i, s.b.root, join(s.b.path, path), to.locked, to.guarded, s.b.loop, to.again, to.single}, from)
				}
			}
		}
	}
}

func join(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return a + "." + b
}

// Settle decides the claims of the findings. It drops a finding that needs a
// proof or support for its claim and has none, a finding about an object that
// the program shows to be private, and a finding about repeated runs of a function
// if the program does not show them. A finding with a proven claim no longer
// depends on the assumption that its accesses are concurrent.
func (p *Program) Settle(findings []report.Finding) []report.Finding {
	type place struct {
		file         string
		line, column int
	}
	var out []report.Finding
	places, symbols := make(map[place]bool), make(map[string]bool)
	findings = slices.DeleteFunc(slices.Clone(findings), func(f report.Finding) bool {
		return f.Claim != nil && f.Claim.Private != nil && p.private(f.Claim.Private.Func, f.Claim.Private.Object.Param) ||
			f.Repeats != "" && !p.runsAgain(f.Repeats)
	})
	for _, f := range findings {
		if f.Claim == nil || f.Claim.Needs == report.NeedsNothing {
			places[place{f.File, f.Line, f.Column}] = true
		}
	}
	for _, f := range findings {
		if _, ok := p.requests[f.Func]; ok && f.Exposure == report.ExposureLibrary {
			f.Exposure = report.ExposureRequest
		}
		if c := f.Claim; c != nil {
			use, change, proven := p.concurrent(c)
			ok := proven
			if c.Needs == report.NeedsSupport && !proven {
				use, change, ok = p.supported(c)
			}
			if c.Needs != report.NeedsNothing {
				// One place, or one function, has one such finding.
				at, symbol := place{f.File, f.Line, f.Column}, f.Package+" "+f.Symbol
				if !ok || places[at] || symbols[symbol] {
					continue
				}
				places[at], symbols[symbol] = true, true
			}
			if ok {
				f.Trigger = trigger(use, change)
				if proven {
					f.Prove(f.Trigger)
				}
				if use.goroutine && f.Exposure == report.ExposureLibrary {
					f.Exposure = report.ExposureBackground
				}
			}
		}
		f.Claim, f.Func, f.Repeats = nil, "", ""
		out = append(out, f)
	}
	return out
}

// run is a run of a request handler or of a goroutine.
type run struct {
	fn        string
	goroutine bool
	started   bool     // a goroutine that the request handler fn starts
	through   []string // the functions between fn and the access
}

// path returns the run that leads to an object.
func (p *Program) path(o origin) run {
	r := run{fn: o.handler, goroutine: o.loop}
	for o.caller != "" && o.caller != o.handler {
		r.through = append(r.through, shortName(o.caller))
		o = p.shared[o.caller][o.from]
	}
	slices.Reverse(r.through)
	return r
}

func (r run) String() string {
	name := shortName(r.fn)
	if len(r.through) > 0 {
		name += " (through " + strings.Join(r.through, ", ") + ")"
	}
	if r.goroutine {
		return "the goroutine " + name
	}
	if r.started {
		return "a goroutine of the handler " + name
	}
	return "a request for the handler " + name
}

func trigger(use, change run) string {
	if use.fn == change.fn && !use.goroutine {
		return fmt.Sprintf("Two requests run the handler %s at the same time.", strings.TrimPrefix(use.String(), "a request for the handler "))
	}
	text := use.String()
	if change.fn == "" {
		return strings.ToUpper(text[:1]) + text[1:] + " runs the marked code while other code changes the data with sync/atomic."
	}
	return fmt.Sprintf("%s runs the marked code while %s changes the data.", strings.ToUpper(text[:1])+text[1:], change)
}

// shortName returns the name of a function without the directories of its
// package.
func shortName(id string) string {
	dir := strings.LastIndex(id, "/")
	if dir < 0 {
		return id
	}
	return id[:strings.IndexFunc(id, func(r rune) bool { return r != '(' && r != '*' })] + id[dir+1:]
}

// concurrent returns two runs that make the accesses of a claim to one object
// at the same time, with no lock held by a caller of the use. It prefers two
// requests. If the program does not show such runs, ok is false.
func (p *Program) concurrent(c *report.Claim) (use, change run, ok bool) {
	objects := p.objects(c.Use)
	for _, o := range sortedObjects(objects) {
		if o.locked || o.guarded || hasElement(o.path) {
			continue
		}
		for _, w := range c.Changes {
			writes := p.objects(w)
			for _, x := range sortedObjects(writes) {
				if x.root != o.root || x.path != o.path || !parallel(o.loop, x.loop) || o.single && x.single {
					continue
				}
				use, change, ok = p.path(objects[o]), p.path(writes[x]), true
				if !use.goroutine && !change.goroutine {
					return use, change, true
				}
			}
		}
	}
	return use, change, ok
}

// object is an object that requests share.
type object struct {
	root, path string
	locked     bool
	guarded    bool // see binding
	loop       loop
	again      bool // see binding
	single     bool // see binding
}

// sortedObjects returns the objects of m in a fixed order. An object that comes
// without a lock is before the same object with a lock.
func sortedObjects(m map[object]origin) []object {
	var out []object
	for o := range m {
		out = append(out, o)
	}
	order := func(flag bool) int {
		if flag {
			return 1
		}
		return 0
	}
	slices.SortFunc(out, func(a, b object) int {
		return cmp.Or(cmp.Compare(a.root, b.root), cmp.Compare(a.path, b.path), cmp.Compare(a.loop.fn, b.loop.fn), cmp.Compare(a.loop.in, b.loop.in), cmp.Compare(order(a.locked), order(b.locked)), cmp.Compare(order(a.guarded), order(b.guarded)), cmp.Compare(order(a.again), order(b.again)), cmp.Compare(order(a.single), order(b.single)))
	})
	return out
}

// objects returns the shared objects that an access can use, each with a
// handler that leads there.
func (p *Program) objects(a report.Access) map[object]origin {
	out := make(map[object]origin)
	for b, from := range p.shared[a.Func] {
		var o object
		switch {
		case a.Object.Global != "" && b.param == noParam:
			o = object{"var " + a.Object.Global, a.Object.Path, b.locked, b.guarded, b.loop, b.again, b.single}
		case a.Object.Global == "" && a.Object.Param == b.param:
			o = object{b.root, join(b.path, a.Object.Path), b.locked, b.guarded, b.loop, b.again, b.single}
		default:
			continue
		}
		if prev, ok := out[o]; !ok || from.handler+from.caller < prev.handler+prev.caller {
			out[o] = from
		}
	}
	return out
}
