package reach

import (
	"cmp"
	"fmt"
	"maps"
	"runtime/debug"
	"slices"
	"strings"
	"sync"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// maxObjects limits the search. A structure with more objects is recursive or too general
// to follow. See also maxDepth.
const maxObjects = 64

// Program is the union of the summaries of some packages.
type Program struct {
	questions *questions         // nil if no code asks for the doubts of the runs
	callsBy   map[string][]*call // the calls by callee; see callsTo
	tests     []string           // the files with code for tests
	// complete is false if packages of the program have no summary; see JoinPartial.
	complete bool
	// Unread has the names in the code that has no summary. It can be nil.
	Unread *Unread
	// Modules has the path of the module of each package. It can be nil.
	Modules map[string]string
	// whole is true if the summaries have all the code of a program: a command, and all the
	// packages of the module that it needs. The user can also name a library, or only some
	// of the packages. Other code can then have a type for an interface, for example.
	whole    bool
	syms     interner
	settings map[claim.Setting]bool // the settings that a package of the program makes

	entries []entry
	calls   map[string][]*call // by caller. All tables share the calls of the summaries, and no code of Program changes them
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
	// events holds the handlers that are goroutines for each connection or message.
	events map[string]bool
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
	// shared holds the objects that each function gets from requests. It is nil before the first use; see sharedBy.
	shared map[symID]map[binding]origin
	// arrived keeps the results of arrivals.
	arrived   map[claim.Place][]arrival
	testsAt   map[reached]engine.FieldTests // the results of testsTo
	data      []packageDatum
	lockEdges []packageLockEdge
	lockAcqs  map[string][]packageLockAcq
	funcPkg   map[string]string

	// values holds the functions that the program uses as values.
	values       map[string]bool
	dynamic      map[string]bool     // see Summary.Dynamic
	refs         map[string][]string // see Summary.Refs
	duringInit   map[string]bool     // see runsInInit; nil before the first use
	running      map[string]bool     // see runsHere; nil before the first use
	public       map[string]bool     // the functions that other modules can call; see uncalled
	calledUnread map[string]bool     // see uncalled, with names in unread files; nil before the first use
	reflected    map[string]bool     // see reflectionFinds; nil before the first use
	needs        map[string][]string // see Summary.Needs
	unreadNeeds  map[string]bool     // see needsUnread; nil before the first use
	given        map[privateKey]bool // the places in Summary.Shares
	sharing      map[privateKey]bool // see findSharing; nil before the first use
	// passed holds the functions of values that not only tests use.
	passed map[string]bool
	// makes and once tell how many objects of a type exist; see instances.go.
	makes    map[string][]making
	single   map[string]bool              // the results of oneObject
	ways     map[startKey]waysOfStart     // see Program.waysTo
	both     map[[2]symID]bothStart       // the results of startsBoth, by the two waysOfStart.id
	opposed  map[string][]opposite        // see Summary.Opposed
	runBy    map[string]commandSet        // see Program.commandsOf
	reflects bool                         // see Summary.Reflects
	exposed  map[string][]string          // see Summary.Exposed
	fields   map[string]map[string]string // see Summary.Fields
	gated    bool                         // a lock is around all the handlers; see gate
	once     map[string]bool
	initial  map[string]int // the number of calls in the initial values of package variables
	// commands holds the function main of each command.
	commands map[string]bool
	// unused holds the functions of Summary.UnusedTests.
	unused map[string]bool
	// privacy keeps the results of private; see private.go.
	privacy *privacy
	// loops holds the functions that wait for events in a loop.
	loops map[string]bool
	// schedule tells which runs execute a function; see walk.go.
	schedule *schedule
	// turns holds the functions that possibly wait in a way that their package does not show; see
	// findTurns.
	turns map[string]bool
	sets  map[string][]string // see Summary.Sets
	// before keeps the results of setBefore.
	before map[string]map[string]bool
	// callers holds the static calls of each function; see callersOf.
	callers map[string][]*call
}

type packageDatum struct {
	datum
	pkg string
}

type packageLockEdge struct {
	lockEdge
	pkg      string
	crossPkg bool // true when synthesized across an inter-package call
	assumed  bool // see binding
}

type packageLockAcq struct {
	lockAcq
	pkg     string
	assumed bool // see binding
}

// origin tells how a function gets an object.
type origin struct {
	handler symID // the entry where the run starts
	caller  symID // the function that passes the object, or 0 for an entry
	loop    bool  // the handler is a goroutine
	from    binding
	doubt   symID // the assumption with which the run comes to the function, or 0; see binding.doubtful
	// ofGift is true if doubt is about the gift of the handler to a server; see summarizer.noteGift. A doubt about the run itself tells more.
	ofGift bool
	tests  engine.FieldTests // caller needs these results to make the call; see Program.testsTo
}

// binding tells that parameter param of a function is the object at path from
// the shared object root. The parameter -1 stands for the run itself.
type binding struct {
	param int32
	root  symID
	path  symID
	of    symID // the name of the value at root, or 0; see root.Of
	loop  loop
	// held has the locks that callers can hold during the run.
	held claim.Locks
	// after tells whether other runs of a caller possibly cannot make this run
	// at the same time; see guards.
	after engine.Wait
	// gated is true if the code around the handler possibly holds a lock during the run.
	gated bool
	// again is true if the goroutine of loop makes the run again and again.
	again bool
	// single is true if the run is in a goroutine that a request starts only if
	// no other such goroutine runs; see flags.
	single bool
	// first names the variable that lets only the first run come here, or is empty; see firsts.
	first variableID
	// assumed is true if a call through an interface leads to the function, and code that has
	// no summary can have another type behind the interface.
	assumed bool
	// doubtful is true if a condition on the way to the function possibly never has the necessary result.
	doubtful bool
}

// reached is a function with one of its bindings.
type reached struct {
	fn symID
	binding
}

// loop names the goroutine that makes a run, with the function that starts it.
// It is empty for a request.
type loop struct{ fn, in symID }

// variableID names a variable: the path from an object of a type, or from a package variable.
type variableID struct{ root, path symID }

// parallel reports whether the runs of two entries can be at the same time. Two
// goroutines must have the same starter: it then starts both for one object.
func parallel(a, b loop) bool {
	return a == loop{} || b == loop{} || a.in == b.in && a.fn != b.fn
}

const noParam = -1

// Join returns the program that the summaries describe. The summaries must be those of all
// its packages; see JoinPartial.
func Join(summaries []*Summary) *Program { return newProgram(summaries, true) }

// JoinPartial returns a program of which some packages have no summary, such as those that
// do not compile. The code of these packages is not known: it can call each exported
// function with a shared object, and it can make an object without a value in a field. The
// program thus does not use the absence of such code to show that a defect is not possible.
// What the known code shows is still evidence for a defect.
func JoinPartial(summaries []*Summary) *Program { return newProgram(summaries, false) }

func newProgram(summaries []*Summary, complete bool) *Program {
	p := &Program{
		complete:   complete,
		syms:       newInterner(),
		settings:   make(map[claim.Setting]bool),
		calls:      make(map[string][]*call),
		ifaces:     make(map[string][]string),
		having:     make(map[string][]map[string]method),
		behind:     make(map[string][]map[string]method),
		widened:    make(map[string][]string),
		pkgs:       make(map[string]bool),
		sole:       make(map[string]method),
		requests:   make(map[string]string),
		events:     make(map[string]bool),
		serving:    make(map[string]bool),
		early:      make(map[string]bool),
		registrars: make(map[string]bool),
		setup:      make(map[string]bool),
		arrived:    make(map[claim.Place][]arrival),
		testsAt:    make(map[reached]engine.FieldTests),
		lockAcqs:   make(map[string][]packageLockAcq),
		funcPkg:    make(map[string]string),
		values:     make(map[string]bool),
		passed:     make(map[string]bool),
		makes:      make(map[string][]making),
		single:     make(map[string]bool),
		ways:       make(map[startKey]waysOfStart),
		both:       make(map[[2]symID]bothStart),
		opposed:    make(map[string][]opposite),
		once:       make(map[string]bool),
		initial:    make(map[string]int),
		dynamic:    make(map[string]bool),
		refs:       make(map[string][]string),
		needs:      make(map[string][]string),
		commands:   make(map[string]bool),
		unused:     make(map[string]bool),
		exposed:    make(map[string][]string),
		fields:     make(map[string]map[string]string),
		loops:      make(map[string]bool),
		sets:       make(map[string][]string),
		before:     make(map[string]map[string]bool),
		given:      make(map[privateKey]bool),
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
	dataByKey := make(map[string]*packageDatum)
	for _, s := range summaries {
		p.entries = append(p.entries, s.Entries...)
		p.tests = append(p.tests, s.TestFiles...)
		for _, fn := range s.UnusedTests {
			p.unused[fn] = true
		}
		for _, fn := range s.Values {
			p.values[fn], p.passed[fn] = true, true
		}
		for fn, params := range s.Shares {
			for _, param := range params {
				p.given[privateKey{fn, param}] = true
			}
		}
		for _, fn := range s.Tested {
			p.values[fn] = true
		}
		for _, fn := range s.Dynamic {
			p.dynamic[fn] = true
		}
		for name, refs := range s.Refs {
			join(p.refs, name, refs)
		}
		for _, fn := range s.Initial {
			p.initial[fn]++
		}
		if s.Command {
			p.commands[s.Package+".main"] = true
		}
		p.joinMakes(s.Makes)
		p.reflects = p.reflects || s.Reflects
		maps.Copy(p.fields, s.Fields)
		maps.Copy(p.sets, s.Sets)
		for name, ifaces := range s.Exposed {
			join(p.exposed, name, ifaces)
		}
		for fn, pairs := range s.Opposed {
			join(p.opposed, fn, pairs)
		}
		for _, fn := range s.Loops {
			p.loops[fn] = true
		}
		p.pkgs[s.Package] = true
		join(p.needs, s.Package, s.Needs)
		for _, setting := range s.Settings {
			p.settings[setting] = true
		}
		for to, from := range s.Widened {
			join(p.widened, to, from)
		}
		for i := range s.Calls {
			c := &s.Calls[i]
			p.calls[c.Caller] = append(p.calls[c.Caller], c)
			if s.Package != "" {
				p.funcPkg[c.Caller] = s.Package
			}
		}
		for _, d := range s.Data {
			uses := slices.Clone(d.Uses)
			if complete { // other packages can make an object without the value
				uses = slices.DeleteFunc(uses, func(u use) bool { return made[ownerOf(u.Filled)] && !bare[ownerOf(u.Filled)] && !bare[u.Filled] })
			}
			for i := range uses {
				uses[i].pkg = s.Package
			}
			key := d.Key
			if key == "" {
				key = s.Package + ":" + d.Name
			}
			merged := dataByKey[key]
			if merged == nil {
				d.Uses = uses
				d.SetIn = slices.Clone(d.SetIn)
				dataByKey[key] = &packageDatum{datum: d, pkg: s.Package}
			} else {
				merged.Uses = append(merged.Uses, uses...)
				merged.SetIn = append(merged.SetIn, d.SetIn...)
				merged.Born = merged.Born || d.Born
				merged.Consequence = report.Worse(merged.Consequence, d.Consequence)
			}
		}
		for _, o := range s.LockOrders {
			for _, held := range o.Held {
				p.lockEdges = append(p.lockEdges, packageLockEdge{lockEdge: o.Acq.edge(held), pkg: s.Package})
			}
			if s.Package != "" {
				p.funcPkg[o.Acq.Func] = s.Package
			}
		}
		for _, a := range s.LockAcqs {
			p.lockAcqs[a.Func] = append(p.lockAcqs[a.Func], packageLockAcq{lockAcq: a, pkg: s.Package})
			if s.Package != "" {
				p.funcPkg[a.Func] = s.Package
			}
		}
		for name, methods := range s.Ifaces {
			p.ifaces[name] = methods
		}
		for name, methods := range s.Boxed {
			boxed[name] = methods
		}
	}
	p.whole = complete && len(p.commands) > 0 &&
		!slices.ContainsFunc(summaries, func(s *Summary) bool {
			return slices.ContainsFunc(s.Needs, func(pkg string) bool { return !p.pkgs[pkg] })
		})
	for _, key := range sorted(dataByKey) {
		pd := dataByKey[key]
		if !slices.ContainsFunc(pd.Uses, func(u use) bool { return u.Write && !u.Locked }) {
			continue
		}
		slices.SortFunc(pd.Uses, func(a, b use) int {
			return cmp.Or(
				strings.Compare(a.pkg, b.pkg),
				strings.Compare(a.File, b.File),
				cmp.Compare(a.Line, b.Line),
				cmp.Compare(a.Column, b.Column),
				strings.Compare(a.Func, b.Func),
				strings.Compare(a.Symbol, b.Symbol),
			)
		})
		if len(pd.SetIn) > 1 {
			slices.Sort(pd.SetIn)
			pd.SetIn = slices.Compact(pd.SetIn)
		}
		p.data = append(p.data, *pd)
	}
	for _, t := range sorted(boxed) {
		p.boxed = append(p.boxed, boxed[t])
		for name := range boxed[t] {
			p.having[name] = append(p.having[name], boxed[t])
		}
	}
	oneClient := make(map[string]bool)
	for _, s := range summaries {
		for _, t := range s.OneClient {
			oneClient[t] = true
		}
	}
	if len(oneClient) > 0 {
		p.entries = slices.DeleteFunc(p.entries, func(e entry) bool {
			return len(e.Frame) > 0 && oneClient[e.Frame[0].Type] && strings.HasSuffix(e.Func, ".ServeHTTP")
		})
	}
	// Promote cross-package static async calls whose target waits in a loop
	// (recorded in another package's Summary.Loops) into goroutine entries.
	// A package already has the entries for the goroutines of its own functions. Their doubts can be those of more than one call.
	type start struct{ in, fn, sides string }
	own, promoted := make(map[start][]entry), make(map[start][]entry)
	for _, e := range p.entries {
		if e.Loop {
			k := start{e.In, e.Func, e.Sides}
			own[k] = append(own[k], e)
		}
	}
	for _, caller := range sorted(p.calls) {
		for _, c := range p.calls[caller] {
			if !c.Async || c.Dead || c.Iface != "" || c.Callee == "" || !p.loops[c.Callee] {
				continue
			}
			e := c.entry(c.Callee, c.Frame)
			e.Loop = true
			same := func(o entry) bool { return slices.Equal(o.Frame, e.Frame) && o.Tests.Equal(e.Tests) }
			k := start{e.In, e.Func, e.Sides}
			if slices.ContainsFunc(own[k], same) ||
				slices.ContainsFunc(promoted[k], func(o entry) bool { return same(o) && o.Doubt == e.Doubt && o.Open == e.Open }) {
				continue
			}
			promoted[k] = append(promoted[k], e)
			p.entries = append(p.entries, e)
		}
	}
	for _, e := range p.entries {
		if !e.Loop {
			p.registrars[e.In] = true
		}
	}
	p.gate(summaries)
	p.findTurns(summaries)
	p.findRequests()
	p.findServing(summaries)
	p.findEarly()
	p.findSetup()
	return p
}

// gate finds the handlers that the code calls only with a lock held, over package borders.
func (p *Program) gate(summaries []*Summary) {
	gates := make(map[string]bool)
	for _, s := range summaries {
		p.gated = p.gated || s.Gated
		for _, fn := range s.Gates {
			gates[fn] = true
			p.gated = p.gated || p.values[fn] // other code can give a router to it
		}
	}
	holds := func(fn string) bool { return gates[fn] }
	holders := maps.Clone(gates)
	for _, s := range summaries {
		for _, fn := range s.Holders {
			holders[fn] = true
		}
	}
	possiblyHolds := func(c caller) bool {
		return holders[c.Func] || c.Iface != "" && slices.ContainsFunc(p.behindInterface(c.Iface), func(methods map[string]method) bool {
			return holders[methods[c.Method].Func]
		})
	}
	for _, s := range summaries {
		p.gated = p.gated || slices.ContainsFunc(s.Routed, holds)
	}
	for i := range p.entries {
		e := &p.entries[i]
		e.Locked = e.Locked || slices.ContainsFunc(e.Through, holds)
		e.gated = slices.ContainsFunc(e.Within, possiblyHolds)
	}
}

// findTurns finds the functions that call an interface method which possibly waits, and the
// functions that call them. Only the whole program knows which objects are behind the interface.
// The calls do not tell their order, so the wait can also come after the other work of the function.
func (p *Program) findTurns(summaries []*Summary) {
	waits := make(map[string]bool)
	for _, s := range summaries {
		for _, fn := range s.Waits {
			waits[fn] = true
		}
	}
	p.turns = make(map[string]bool)
	if len(waits) == 0 {
		return
	}
	var work []string
	add := func(fn string) {
		if !p.turns[fn] {
			p.turns[fn] = true
			work = append(work, fn)
		}
	}
	for fn, calls := range p.calls {
		for _, c := range calls {
			// An interface of a library, such as io.Reader, is for data and not for a turn.
			if !c.Async && c.Iface != "" && c.Unknown && p.pkgs[packageOf(c.Iface)] && slices.ContainsFunc(p.behindInterface(c.Iface), func(methods map[string]method) bool {
				return waits[methods[c.Method].Func]
			}) {
				add(fn)
			}
		}
	}
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		for _, c := range p.callersOf(fn) {
			if !c.Async {
				add(c.Caller)
			}
		}
	}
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
	return !p.pkgs[packageOf(iface)] || depth > maxWidenings ||
		slices.ContainsFunc(p.widened[iface], func(from string) bool { return from != iface && p.open(from, depth+1) })
}

// packageOf returns the package of a type.
func packageOf(typ string) string {
	name, _, _ := strings.Cut(typ, "[") // the type arguments
	return name[:max(strings.LastIndex(name, "."), 0)]
}

// target returns the function that c calls, and the path from the first
// argument to the receiver.
func (p *Program) target(c *call) (fn, path string) {
	if c.Iface == "" {
		return c.Callee, ""
	}
	m := p.implementation(c.Iface, c.Method)
	return m.Func, m.Path
}

// assumes reports whether target can be wrong for the call c, because code that has no summary
// can have another type behind the interface.
func (p *Program) assumes(c *call) bool { return c.Iface != "" && !p.whole }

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
			if _, known := p.requests[e.Func]; !known || !e.Event {
				p.events[e.Func] = e.Event // a function can also be a request handler
			}
			visit(e.Func, e.Func)
		}
	}
	for i := 0; i < len(work); i++ {
		fn := work[i]
		for _, c := range p.calls[fn] {
			callee, _ := p.target(c)
			visit(callee, p.requests[fn])
		}
	}
}

// findServing finds the functions that work on one request. A function that has a
// parameter for a request does, and also a function that only such functions call.
func (p *Program) findServing(summaries []*Summary) {
	others := make(map[string]int) // the number of calls of each function for which work did not show that they serve a request
	for _, calls := range p.calls {
		for _, c := range calls {
			callee, _ := p.target(c)
			others[callee]++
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
	for i := 0; i < len(work); i++ {
		fn := work[i]
		for _, c := range p.calls[fn] {
			callee, _ := p.target(c)
			others[callee]--
			// Code that is not known can call a function that is also a value.
			if others[callee] == 0 && !p.values[callee] {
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
	for i := 0; i < len(work); i++ {
		fn := work[i]
		for _, c := range p.calls[fn] {
			callee, _ := p.target(c)
			visit(callee)
		}
	}
}

// findSetup finds the functions that the code calls before it can have requests. It
// starts from the functions that no known code calls or starts, such as main.
func (p *Program) findSetup() {
	called, entries := make(map[string]bool), make(map[string]bool)
	for _, calls := range p.calls {
		for _, c := range calls {
			callee, _ := p.target(c)
			called[callee] = true
		}
	}
	for _, e := range p.entries {
		called[e.Func], entries[e.Func] = true, true
	}
	var work []string
	for fn := range p.calls {
		if !called[fn] {
			work = append(work, fn)
		}
	}
	for i := 0; i < len(work); i++ {
		fn := work[i]
		for _, c := range p.calls[fn] {
			callee, _ := p.target(c)
			// The code that makes a function literal for a handler or a goroutine, such as a middleware, does not run it.
			if callee != "" && !c.Async && !(c.Kept && entries[callee]) && !p.setup[callee] {
				p.setup[callee] = true
				work = append(work, callee)
			}
		}
	}
}

// knows reports whether p.shared has b for fn, or a binding that differs from b
// only in that it shows more: less protection, or more runs.
func (p *Program) knows(fn symID, b binding) bool {
	known := p.shared[fn]
	if _, ok := known[b]; ok || len(known) == 0 {
		return ok
	}
	helds := []claim.Locks{claim.NoLocks, b.held}
	if b.held == claim.NoLocks {
		helds = helds[1:]
	}
	// options returns the other value first if it shows more than the value of b.
	options := func(value, more bool) []bool {
		if value == more {
			return []bool{value}
		}
		return []bool{more, value}
	}
	agains, assumes, gates, doubts := options(b.again, true), options(b.assumed, false), options(b.gated, false), options(b.doubtful, false)
	k := b
	firsts := []variableID{{}, b.first}
	if b.first == (variableID{}) {
		firsts = firsts[1:]
	}
	for _, k.held = range helds {
		for k.after = range b.after + 1 {
			for _, k.again = range agains {
				for _, k.assumed = range assumes {
					for _, k.gated = range gates {
						for _, k.doubtful = range doubts {
							for _, k.first = range firsts {
								if _, ok := known[k]; ok {
									return true
								}
							}
						}
					}
				}
			}
		}
	}
	return false
}

// sharedBy returns the objects that the function fn gets from requests. The search for them can need the names in unread files, so it runs
// only if a finding or the data of the program needs it.
func (p *Program) sharedBy(fn string) map[binding]origin {
	if p.shared == nil {
		p.shared = make(map[symID]map[binding]origin)
		p.findShared()
	}
	id, ok := p.syms.lookup(fn)
	if !ok {
		return nil
	}
	return p.shared[id]
}

// findShared follows the objects that all the requests share from the handlers
// to the functions that they call.
func (p *Program) findShared() {
	var work []reached
	bind := func(fn symID, b binding, from origin) {
		if p.shared[fn] == nil {
			p.shared[fn] = make(map[binding]origin)
		}
		if len(p.shared[fn]) >= maxObjects || tooLong(p.syms.str(b.path)) || p.knows(fn, b) {
			return
		}
		p.shared[fn][b] = from
		work = append(work, reached{fn, b})
	}
	for _, e := range p.entries {
		if p.uncalled(e.In) {
			continue // no code starts Func here
		}
		fnID, held := p.syms.id(e.Func), claim.NoLocks
		if e.Locked {
			held = ""
		}
		var l loop
		if e.Loop {
			l = loop{fnID, p.syms.id(e.In)}
			if e.InTurn {
				l.fn = p.syms.id("a goroutine of a library") // one for all of them: they are possibly never at the same time
			}
		}
		start := origin{handler: fnID, loop: e.Loop, ofGift: !e.Loop && !e.Event}
		doubt := e.Doubt
		if doubt == "" && e.OneByOne {
			doubt = claim.SameTime.String()
		}
		if doubt != "" {
			start.doubt = p.syms.id(doubt)
		}
		bind(fnID, binding{param: noParam, loop: l, held: held, gated: e.gated, again: e.Again, doubtful: doubt != ""}, start)
		// A request can make a handler for itself only. Other requests do
		// not use the objects of such a handler.
		if p.serving[e.In] {
			continue
		}
		for i, r := range e.Frame {
			if r.Type != "" {
				bind(fnID, binding{param: int32(i), root: p.syms.id(r.Type), path: p.syms.id(r.Path), of: p.syms.id(r.Of), loop: l, held: held, gated: e.gated, again: e.Again, doubtful: doubt != ""}, start)
			}
		}
	}
	for i := 0; i < len(work); i++ {
		s := work[i]
		from := origin{handler: p.shared[s.fn][s.binding].handler, caller: s.fn, loop: s.binding.loop != loop{}, from: s.binding, doubt: p.shared[s.fn][s.binding].doubt, ofGift: p.shared[s.fn][s.binding].ofGift}
		basePath := p.syms.str(s.binding.path)
		for _, c := range p.calls[p.syms.str(s.fn)] {
			callee, recv := p.target(c)
			if callee == "" || c.Last || c.Dead {
				continue
			}
			calleeID := p.syms.id(callee)
			if len(p.shared[calleeID]) >= maxObjects {
				continue
			}
			to := s.binding
			to.after = max(to.after, c.After)
			if p.turns[c.Caller] {
				to.after = max(to.after, engine.MayWait)
			}
			if c.Kept {
				to.held = ""
			} else if c.Locked && !c.Async {
				to.held = to.held.With(c.Holds)
			}
			to.again = to.again || c.Again && to.loop != loop{}
			to.single = c.Single || to.single && !c.Async
			if c.Async {
				to.first = variableID{}
			} else if v := c.First; v != nil && v.Global != "" {
				to.first = p.variable("var "+v.Global, v.Path)
			} else if v != nil && int32(v.Param) == s.binding.param {
				to.first = p.variable(p.syms.str(s.binding.root), claim.Join(basePath, v.Path))
			}
			from := from
			from.tests = c.Tests
			to.assumed = to.assumed || p.assumes(c)
			if c.Doubt != "" {
				if !to.doubtful || from.ofGift {
					to.doubtful, from.doubt, from.ofGift = true, p.syms.id(c.Doubt), false
				}
			}
			if c.Same || to.param == noParam {
				bind(calleeID, to, from)
			}
			if c.Same {
				continue
			}
			for i, arg := range c.Args {
				if !arg.Set {
					continue
				}
				path := arg.Path
				if i == 0 {
					path = claim.Join(path, recv)
				}
				if arg.Global != "" && s.binding.param == noParam {
					next := to
					next.param, next.root, next.path = int32(i), p.syms.id("var "+arg.Global), p.syms.id(path)
					bind(calleeID, next, from)
				} else if arg.Global == "" && int32(arg.Param) == s.binding.param {
					next := to
					next.param, next.path = int32(i), p.syms.id(claim.Join(basePath, path))
					bind(calleeID, next, from)
				}
			}
		}
	}
}

// variable names the variable at a path from root, if this is one variable for each object at root.
func (p *Program) variable(root, path string) variableID {
	if claim.HasElement(path) {
		return variableID{}
	}
	root, path = p.nearest(root, path)
	return variableID{p.syms.id(root), p.syms.id(path)}
}

// join adds the values to those of the key. The first values of a key stay those of their summary, without a copy: most names are in only
// one summary.
func join[T any](m map[string][]T, key string, values []T) {
	if old := m[key]; old != nil || len(values) == 0 {
		m[key] = append(old, values...)
	} else {
		m[key] = slices.Clip(values) // the next values do not change the summary
	}
}

// Prepare builds the large tables of the program at the same time, and not each one at its first use. The program must have its Unread.
// A builder reads only what the join made, and writes only its own table. For a small program, this gives no gain.
func (p *Program) Prepare() {
	if len(p.calls) < 2000 {
		return
	}
	together(
		func() { p.schedule = p.newSchedule() },
		func() { p.privacy = p.newPrivacy() },
		func() { p.callersOf("") },
		func() { p.running = p.findRunning() },
		func() { p.public = p.findPublic() },
		func() { p.calledUnread = p.findCalledUnread() },
	)
}

// together calls the functions at the same time, and returns after the last one. A panic in one of them becomes a panic of the caller,
// with the stack of the function: the caller can recover it, but not a panic in a different goroutine.
func together(functions ...func()) {
	panics := make([]any, len(functions))
	var wg sync.WaitGroup
	for i, f := range functions {
		wg.Go(func() {
			defer func() {
				if v := recover(); v != nil {
					panics[i] = fmt.Sprintf("%v\n%s", v, debug.Stack())
				}
			}()
			f()
		})
	}
	wg.Wait()
	for _, v := range panics {
		if v != nil {
			panic(v)
		}
	}
}

// Settle decides the claims of the findings. A finding for which the program does not
// give the evidence that it needs gets report.ConfidenceUnsupported: it can be a defect,
// but nothing shows this.
//
// Settle drops a finding about an object that the program shows to be private, and a
// finding that is wrong with a setting of the program. It also
// drops a finding that needs evidence if another finding is about the same place or the
// same function: one unlocked function often gives a finding for each field and for each
// rule, and one correction often removes all of them. A proven finding has priority over a
// supported one, and an unsupported finding comes last. A finding with a proven claim no
// longer depends on the assumption that its accesses are concurrent.
func (p *Program) Settle(findings []claim.Finding) []report.Finding {
	var out []report.Finding
	type place struct {
		file         string
		line, column int
	}
	places, symbols := make(map[place]bool), make(map[string]bool)
	placeOf := func(f claim.Finding) place { return place{f.File, f.Line, f.Column} }
	symbolOf := func(f claim.Finding) string { return f.Package + " " + f.Symbol }
	findings = slices.DeleteFunc(slices.Clone(findings), func(f claim.Finding) bool {
		return f.Unless != "" && p.settings[f.Unless] || f.OnlyWith != "" && !p.settings[f.OnlyWith] || f.Claim != nil && f.Claim.Private != nil && p.private(f.Claim.Private.Func, f.Claim.Private.Object.Param)
	})
	findings = slices.DeleteFunc(findings, func(f claim.Finding) bool { return f.Claim != nil && p.disjoint(f.Claim) })
	for i := range findings {
		f := &findings[i]
		if p.uncalled(f.Func) || len(f.Starters) > 0 && !slices.ContainsFunc(f.Starters, func(fn string) bool { return !p.uncalled(fn) }) {
			f.LacksSupport("Code calls the function, although gotcha finds no call.")
		} else if p.lacksCall(f) {
			if p.reflectionFinds(f.Func) {
				f.Assume("Some code calls this method; gotcha found no call.")
			} else {
				f.LacksSupport("Code calls the method, although gotcha finds no call, and no code that can find the method with reflection.")
			}
		}
	}
	repeats := func(f claim.Finding) bool { return f.Repeats == "" || p.runsAgain(f.Repeats) }
	overlaps := make([]overlap, len(findings))
	for i, f := range findings {
		if rule, _ := report.LookupRule(f.Rule); f.Claim != nil || rule.Provable {
			overlaps[i] = p.overlap(f.Claim)
		}
		if (f.Claim == nil || f.Claim.Needs == claim.None) && repeats(f) && f.Unsupported == "" {
			places[placeOf(f)] = true
		}
	}
	// One place, or one function, has one finding that needs evidence: the best one.
	chosen := make(map[int]bool)
	for _, evidence := range []claim.Evidence{claim.Proof, claim.Support} {
		for i, f := range findings {
			if overlaps[i].evidence == evidence && f.Claim.Needs != claim.None && evidence >= f.Claim.Needs && repeats(f) && f.Unsupported == "" &&
				!places[placeOf(f)] && !symbols[symbolOf(f)] {
				places[placeOf(f)], symbols[symbolOf(f)] = true, true
				chosen[i] = true
			}
		}
	}
	var open []claim.Finding // without the evidence that they need
	for i, f := range findings {
		if _, ok := p.requests[f.Func]; ok && f.Exposure == report.ExposureLibrary {
			f.Exposure = report.ExposureRequest
		}
		if f.Unless != "" && !p.whole {
			f.Assume("No other package of the program has a setting that makes this code correct.")
		}
		f.Gap = overlaps[i].gap
		if !repeats(f) || f.Unsupported != "" {
			open = append(open, f)
			continue
		}
		if c := f.Claim; c != nil {
			o := overlaps[i]
			if o.evidence < c.Needs {
				open = append(open, f)
				continue
			}
			if c.Needs != claim.None && !chosen[i] {
				continue
			}
			if o.use.fn != "" {
				text := trigger(o.use, o.change, c)
				if o.evidence == claim.Support && len(o.open) == 0 {
					f.Trigger = text // the assumption of the rule stays
				} else {
					answered := ""
					if c.Writer {
						answered = claim.AssumesWriter
					}
					f.ShowRuns(text, answered, o.open)
				}
				if o.element {
					f.Assume(claim.SameElement.String())
				}
				if o.use.goroutine && f.Exposure == report.ExposureLibrary {
					f.Exposure = report.ExposureBackground
				}
			}
		}
		out = append(out, f.Finding)
	}
	for _, f := range open {
		if !places[placeOf(f)] && !symbols[symbolOf(f)] {
			places[placeOf(f)], symbols[symbolOf(f)] = true, true
			if !repeats(f) {
				f.Assume("The program runs the function many times.")
			}
			if f.Unsupported != "" {
				f.Assume(f.Unsupported)
			}
			// The code is often correct, so nothing must change it automatically.
			f.Confidence, f.Fixes = report.ConfidenceUnsupported, nil
			out = append(out, f.Finding)
		}
	}
	return out
}

// run is a run of a request handler, of a goroutine, or of a method that a client calls.
type run struct {
	fn        string
	goroutine bool
	client    bool     // see client.go
	started   bool     // a goroutine that the request handler fn starts
	event     bool     // fn is a goroutine for each connection or message
	through   []string // the functions between fn and the access
}

// path returns the run that arrives at an object.
func (p *Program) path(a arrival) run {
	o := a.from
	r := p.run(p.syms.str(o.handler), o.loop)
	for o.caller != 0 && o.caller != o.handler {
		r.through = append(r.through, shortName(p.syms.str(o.caller)))
		o = p.shared[o.caller][o.from]
	}
	slices.Reverse(r.through)
	return r
}

// run returns the run of the function fn.
func (p *Program) run(fn string, goroutine bool) run {
	return run{fn: fn, goroutine: goroutine, event: !goroutine && p.events[fn]}
}

// name returns the name of the function, and of the functions between it and the access.
func (r run) name() string {
	name := shortName(r.fn)
	if len(r.through) > 0 {
		name += " (through " + strings.Join(r.through, ", ") + ")"
	}
	return name
}

func (r run) String() string {
	name := r.name()
	if r.goroutine {
		return "the goroutine " + name
	}
	if r.client {
		return "a client that calls " + name
	}
	if r.started {
		return "a goroutine of the handler " + name
	}
	if r.event {
		return "a connection or a message that " + name + " handles"
	}
	return "a request for the handler " + name
}

// trigger describes two runs that make the accesses of the claim c.
func trigger(use, change run, c *claim.Claim) string {
	if use.fn == change.fn && !use.goroutine {
		both := "Two requests run the handler " + use.name()
		if use.event {
			both = "The goroutines of two connections or messages run " + use.name()
		}
		if c.Deadlock() {
			both += " in opposite lock orders"
		}
		return both + " at the same time."
	}
	text := use.String()
	if change.fn == "" {
		return strings.ToUpper(text[:1]) + text[1:] + " runs the marked code while other code changes the data with sync/atomic."
	}
	action := "changes the data"
	switch {
	case c.Deadlock():
		action = "runs the opposite lock order"
	case c.Writer:
		action = "calls Lock"
	}
	return fmt.Sprintf("%s runs the marked code while %s %s.", strings.ToUpper(text[:1])+text[1:], change, action)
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
