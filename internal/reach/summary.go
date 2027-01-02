// Package reach joins the packages of a program. It finds the functions that
// requests run, and the objects that two requests share.
//
// The analysis of one package sees only a part of this: the handler, the
// service, and the store of a server are often in three packages. Each package
// gives a Summary, and a Program joins the summaries.
//
// The two halves of the package have only the data in summary.go and path.go in common:
//
//   - summarize.go and the files that it uses examine the SSA form of one package, and make
//     its Summary.
//   - program.go joins the summaries. The files overlap.go, walk.go, support.go, private.go, and
//     repeat.go answer questions about the Program, and request_race.go reports its own rules.
//     These files do not see SSA values or types; see TestProgramUsesOnlySummaries.
package reach

import (
	"maps"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Summary holds what a Program must know of one package. It is data only, so
// that a cache can keep it.
type Summary struct {
	doubts *summarizer // for Examine, or nil after it

	Entries []entry `json:"entries,omitempty"`
	Calls   []call  `json:"calls,omitempty"`
	// Ifaces holds the methods of each interface that a call uses.
	Ifaces map[string][]string `json:"ifaces,omitempty"`
	// Widened holds, for an interface, the interfaces whose values the package
	// converts to it.
	Widened map[string][]string `json:"widened,omitempty"`
	// Boxed holds the types that the package converts to an interface.
	Boxed map[string]map[string]method `json:"boxed,omitempty"`
	// OneClient holds the types whose values serve a single connection. The
	// client of the connection can avoid two requests at the same time, so the
	// code can depend on that.
	OneClient []string `json:"one_client,omitempty"`
	// Values holds the functions that code which the summaries do not show
	// can call: the functions that the package uses as values, the methods of
	// the type arguments of generic code, and the functions that code which
	// the summary skips calls.
	Values []string `json:"values,omitempty"`
	// Serving holds the functions that have a parameter for a request.
	Serving []string `json:"serving,omitempty"`
	// Loops holds the functions that wait for events in a loop.
	Loops []string `json:"loops,omitempty"`
	// Opposed holds, for each function, the pairs of sides that possibly exclude each other; see opposite.
	Opposed map[string][]opposite `json:"opposed,omitempty"`
	// Package is the path of the package of Data.
	Package string `json:"package"`
	// Command is true for a package main.
	Command bool `json:"command,omitempty"`
	// TestFiles holds the files with code for tests; see Program.WithoutTests.
	TestFiles []string `json:"test_files,omitempty"`
	// UnusedTests holds the functions in _test.go files that no code uses; see engine.Program.UnusedTests.
	UnusedTests []string `json:"unused_tests,omitempty"`
	// Needs holds the packages of its module that the package imports; see Program.whole. The
	// code that loads the packages sets it, because the analysis does not know their modules.
	Needs []string `json:"-"`
	Data  []datum  `json:"data,omitempty"`
	// Bare holds the types of other packages of which this package makes objects without
	// values, and their fields that this package leaves or sets to nil.
	Bare []string `json:"bare,omitempty"`
	// Settings holds the settings that the package makes.
	Settings []claim.Setting `json:"settings,omitempty"`
	// Made holds the types of which this package makes objects with values in some fields: those
	// of other packages, and those of the fields in Data.
	Made []string `json:"made,omitempty"`
	// Makes tells where the package makes objects of the struct types; see instances.
	Makes map[string][]making `json:"makes,omitempty"`
	// Gates names the functions that possibly hold a lock while they call the request handler
	// that they get, as middleware does. Routed names the functions that get a router, or another
	// handler that can call all the handlers. Gated is true if a function holds a lock while
	// it calls such a handler that is no parameter. Holders names the functions that possibly hold a lock
	// while they call any handler.
	Gates   []string `json:"gates,omitempty"`
	Holders []string `json:"holders,omitempty"`
	Routed  []string `json:"routed,omitempty"`
	Gated   bool     `json:"gated,omitempty"`
	// Reflects is true if the package also makes objects of types that Makes cannot tell.
	Reflects bool `json:"reflects,omitempty"`
	// Fields holds, for each struct type of the package, the types of the fields that are structs, pointers to structs with "*"
	// before the name, or interfaces with the constant behind before the name. For the content of a package variable, the key
	// is the name of the variable after "var ", and the name of the field is "".
	Fields map[string]map[string]string `json:"fields,omitempty"`
	// Exposed holds, for each type, the interfaces to which the package converts a value of the type, or a value of which it is a part.
	// The type can also be an interface. The conversions for functions that only read the value do not count. See also inPrivate.
	Exposed map[string][]string `json:"exposed,omitempty"`
	// Initial holds the function of each call in the initial value of a package variable.
	Initial []string `json:"initial,omitempty"`
	// Dynamic holds the functions that call a function value, or give one to a function of another package.
	Dynamic []string `json:"dynamic,omitempty"`
	// Refs holds, for each function, the functions and the types that its code names. For a type, it holds the methods, and the
	// types of its parts. See references.go.
	Refs map[string][]string `json:"refs,omitempty"`
	// Shares holds, for each function, the parameters with an object that other goroutines can possibly see before the
	// function returns, although the object is new when the function gets it. The calls of the function do not count.
	Shares map[string][]int `json:"shares,omitempty"`
	// Sets holds the fields and the variables to which a function possibly gives a value; see engine.PlacesSet. It has only the
	// functions that start a goroutine and then return, and those that they call.
	Sets map[string][]string `json:"sets,omitempty"`
	// Tested holds the functions that only the code for tests uses as values or calls,
	// as far as Values does not have them.
	Tested []string `json:"tested,omitempty"`
	// LockOrders holds the acquisitions in non-test, non-generated functions of
	// this package that hold other locks.
	LockOrders []lockOrder `json:"lock_orders,omitempty"`
	// LockAcqs holds canonical locks acquired in non-test, non-generated
	// functions of this package, used to compose transitive cross-package
	// lock-order edges.
	LockAcqs []lockAcq `json:"lock_acqs,omitempty"`
	// Waits holds the functions after which their caller possibly has its turn, if it calls them
	// through an interface; see engine.Program.TakesTurn.
	Waits []string `json:"waits,omitempty"`
}

// lockAcq records one canonical lock acquired in a function of this package.
type lockAcq struct {
	Lock   string     `json:"id"`
	Name   string     `json:"n"`
	Excl   bool       `json:"x,omitempty"`
	Func   string     `json:"f"`
	Symbol string     `json:"s"`
	File   string     `json:"file"`
	Line   int        `json:"l"`
	Column int        `json:"c"`
	Gates  []lockGate `json:"g,omitempty"`
	// At is the lock in the frame of Func, or nil if it has no name there, or if Func also
	// takes the lock at a place with other gates.
	At    *claim.Object     `json:"at,omitempty"`
	After engine.Wait       `json:"r,omitempty"`  // see claim.Access
	Tests engine.FieldTests `json:"ts,omitempty"` // the acquisition needs these results
}

// lockOrder is an acquisition of a function that holds other locks. It gives one lockEdge for each lock of Held. A function with many
// nested locks has very many edges, so the summary has only the acquisitions.
type lockOrder struct {
	Acq  lockAcq    `json:"a"`
	Held []lockGate `json:"h"` // the locks that the function itself took; Acq.Gates can have more
}

// lockEdge is one site where a function acquires To while it holds From.
type lockEdge struct {
	From, To         string
	FromName, ToName string
	FromExcl, ToExcl bool
	Func, Symbol     string
	File             string
	Line, Column     int
	// Gates are the other locks that the function holds at the site. They can contain From, but not To: the edges of one site share them.
	Gates []lockGate
	// Held and Taken are the locks From and To in the frame of Func, or nil.
	Held, Taken *claim.Object
	After       engine.Wait       // see claim.Access
	Tests       engine.FieldTests // see lockAcq
}

// edge returns the edge from held, a lock that the function holds at the acquisition a.
func (a lockAcq) edge(held lockGate) lockEdge {
	return lockEdge{
		From:     held.ID,
		To:       a.Lock,
		FromName: held.Name,
		ToName:   a.Name,
		FromExcl: held.Excl,
		ToExcl:   a.Excl,
		Func:     a.Func,
		Symbol:   a.Symbol,
		File:     a.File,
		Line:     a.Line,
		Column:   a.Column,
		Gates:    a.Gates,
		Held:     held.At,
		Taken:    a.At,
		After:    a.After,
		Tests:    a.Tests,
	}
}

// lockGate is an additional lock held at a lock acquisition or call site.
type lockGate struct {
	ID   string `json:"id"`
	Name string `json:"n,omitempty"`
	Excl bool   `json:"x,omitempty"`
	// At is the lock in the frame of the caller, for a lock that is held at a call. It is
	// nil if the caller holds two locks with this ID.
	At *claim.Object `json:"at,omitempty"`
}

// entry is a function that a server runs for each request, or a goroutine that
// runs for a long time.
type entry struct {
	Func string `json:"f"`
	// Frame holds the object behind each parameter. All the requests share
	// these objects.
	Frame []root `json:"t,omitempty"`
	In    string `json:"in"` // the function that registers or starts Func
	// Sides names the if statements around the place that registers or starts Func; see sidesOf.
	Sides string `json:"si,omitempty"`
	// Tests are the results of the tests of fields and variables that the code needs to do this.
	Tests engine.FieldTests `json:"ts,omitempty"`
	Loop  bool              `json:"l,omitempty"`
	// Event is true if Func is a goroutine for each connection or message that a server gets.
	Event bool `json:"c,omitempty"`
	// Again is true if a goroutine of Loop calls Func again and again.
	Again bool `json:"g,omitempty"`
	// InTurn is true if the goroutine is one of a library, which can also run the functions of other entries, one after the
	// other.
	InTurn bool `json:"r,omitempty"`
	// Locked is true if the code calls Func only with a lock held.
	Locked bool `json:"k,omitempty"`
	// OneByOne is true if a server possibly runs the handler Func for one request after the other; see engine.Serving.
	OneByOne bool `json:"o,omitempty"`
	// Doubt is the assumption with which the code starts the goroutine Func, or with which the middleware around the handler Func calls
	// it. It is "" if a run surely does.
	Doubt string `json:"d,omitempty"`
	// Through names the functions of other packages that get Func before it gets requests. One
	// of them can hold a lock; see Summary.Gates.
	Through []string `json:"th,omitempty"`
	// Within names the functions that get or call Func and do not surely hold a lock; see summarizer.lock.
	Within []caller `json:"w,omitempty"`
	// gated is true if one of them possibly holds a lock; see Program.gate.
	gated bool
	// at names the places of the doubt for Summary.Examine: the start of the goroutine Func, or each gift of Func to other code; see
	// noteGift. Each number is from summarizer.note. Without a number, a run surely gets to Func.
	at    []int
	Open  bool `json:"od,omitempty"` // see call.Open
	index int  // in Summary.Entries, for summarizer.enter
}

// caller names a function, or a method of an interface.
type caller struct {
	Func   string `json:"f,omitempty"`
	Iface  string `json:"i,omitempty"`
	Method string `json:"m,omitempty"`
}

// root names a shared object by the type of a parameter that leads to it. An
// empty type stands for an object that has no name. A program seldom has two
// such objects of one type: request handlers are methods of a server, and not
// of the elements of a collection.
type root struct {
	Type string `json:"t,omitempty"`
	Path string `json:"p,omitempty"`
	// Of names the value that Path starts from, in the function that registers or starts
	// the run; see names.value. Two roots with the same Of are one object for each call of
	// that function. It is empty if the value has no name.
	Of string `json:"o,omitempty"`
}

// callArg is one argument of a call. Set is false if the argument has no name
// in the caller.
type callArg struct {
	claim.Object
	Set bool
}

// call is one call, or the creation of a function literal.
type call struct {
	Caller string `json:"c"`
	// Sides names the if statements around the call; see sidesOf.
	Sides  string `json:"si,omitempty"`
	Callee string `json:"f,omitempty"`
	Iface  string `json:"i,omitempty"` // for a call of Method through an interface
	Method string `json:"m,omitempty"`
	// Tests are the results of the tests of fields that the call needs.
	Tests engine.FieldTests `json:"ts,omitempty"`
	// Doubt is the assumption with which Caller makes the call, or "" if a run surely does; see package outcome. Dead is true if no run
	// makes the call.
	Doubt string `json:"d,omitempty"`
	Dead  bool   `json:"x,omitempty"`
	// Open is true if Doubt is not an answer of package outcome, but only possible; see Summary.Examine.
	Open bool `json:"od,omitempty"`
	at   int  // names the instruction for Summary.Examine, or is 0
	// Args holds the objects that the call passes, by the index of the
	// parameter. An entry with Set == false is an object that has no name in the caller.
	Args []callArg `json:"a,omitempty"`
	// Same is true for a function literal, which uses the frame of Caller.
	Same bool `json:"s,omitempty"`
	// Async is true if the callee runs in a goroutine of its own.
	Async bool `json:"as,omitempty"`
	// Joined is true if Caller can wait for the end of the goroutine.
	Joined bool `json:"j,omitempty"`
	// Last is true for a call that only the last user of an object makes: the
	// caller first removed itself from the count of the users. No other run uses
	// the object during the call.
	Last bool `json:"z,omitempty"`
	// Single is true if only one run of the goroutine can exist at a time; see flags.
	Single bool `json:"o,omitempty"`
	// First names the variable that lets only the first run of the program make the call; see firsts.
	First *claim.Object `json:"fr,omitempty"`
	// Frame holds the object behind each parameter of a goroutine.
	Frame []root `json:"r,omitempty"`
	// Kept is true for a function literal that Caller does not call, and for a function that the goroutine of a library calls with a
	// lock. Other code can call the literal, with any lock held.
	Kept bool `json:"k,omitempty"`
	// Locked is true if Caller can hold a lock during the call, or when it
	// starts the goroutine.
	Locked bool `json:"l,omitempty"`
	// Holds names the locks that Caller can hold if Locked is true. It is empty if they have no names.
	Holds claim.Locks `json:"ln,omitempty"`
	// After tells whether other runs of Caller possibly cannot make the call at
	// the same time; see guards.
	After engine.Wait `json:"b,omitempty"`
	// Unknown is true if a method of a different package can be behind the interface, and possibly
	// waits; see findTurns.
	Unknown bool `json:"u,omitempty"`
	// Again is true for a call in a loop.
	Again bool `json:"g,omitempty"`
	// Many is true for a call in a loop that does not have a small constant number of iterations.
	Many bool `json:"y,omitempty"`
	// Often is true if a library makes the call, and it can make it more than one time.
	Often bool `json:"of,omitempty"`
	// New holds the indices of the arguments that are new objects, which no
	// other goroutine can see yet. A go or defer statement has none.
	New []int `json:"n,omitempty"`
	// Born holds, for a go statement, the indices of the arguments that are new objects until the goroutine starts.
	Born []int `json:"b0,omitempty"`
	// Leaves is true if Caller can return after the call without a wait for other goroutines. It is set only for a call that
	// possibly starts a goroutine, and not for one that only the last user of an object makes. Results then tells how Caller
	// returns the results of the call, and Returned how it returns the arguments that are new objects.
	Leaves bool `json:"lv,omitempty"`
	// Fails is true if Caller returns objects, but only nil after the call. It then often cleans up:
	//
	//	s.Close()
	//	return nil, err
	Fails    bool         `json:"fa,omitempty"`
	Results  []handedBack `json:"rs,omitempty"`
	Returned []handedBack `json:"rt,omitempty"`
	// Fwd holds the indices of the arguments that are parameters of Caller, as
	// Args names them, and that are still new at the call if Caller got a new
	// object there.
	Fwd []int `json:"w,omitempty"`
	// Held holds canonical must-held locks at a synchronous call site, used for
	// transitive cross-package lock-order edges and caller gate propagation.
	Held []lockGate `json:"hl,omitempty"`
}

// entry returns the entry for the function fn, which runs because of the call. frame has the objects behind the parameters of fn. Each entry
// comes from here, because all of them need what the call knows about its place.
func (c call) entry(fn string, frame []root) entry {
	return entry{Func: fn, Frame: frame, In: c.Caller, Sides: c.Sides, Tests: c.Tests, Doubt: c.Doubt, Open: c.Open}
}

// handedBack tells how a function returns an object: as a result, or in the field Path of a new object that it returns. Type is the type of
// the object that the caller gets. In is the index of the object, among the arguments or the results of a call. Out is the index of the result.
type handedBack struct {
	In   int    `json:"i,omitempty"`
	Out  int    `json:"o,omitempty"`
	Type string `json:"t,omitempty"` // of the object itself if Path is "", or "" if it is the type that the callee tells
	Path string `json:"p,omitempty"`
}

// within names the object o for the caller that gets the result.
func (h handedBack) within(o root) root {
	if h.Type == "" {
		return o
	}
	return root{Type: h.Type, Path: claim.Join(h.Path, o.Path)}
}

// method is a method of a type that the package converts to an interface.
type method struct {
	Func string `json:"f"`
	Path string `json:"p,omitempty"` // the embedded fields that lead to the receiver
}

// datum is a field or a package variable that some code of its package changes
// without a lock. That is correct if one goroutine at a time uses the object.
type datum struct {
	// Key is the package-path-qualified canonical identity of the field or
	// variable, used to merge accesses across packages.
	Key  string `json:"k,omitempty"`
	Name string `json:"n"`
	// Consequence is what two accesses at the same time can do.
	Consequence string `json:"q"`
	Uses        []use  `json:"u"`
	// SetIn holds the functions that give the field a value that is not nil, also if the
	// object is still private there. They do this on each path that continues.
	SetIn []string `json:"t,omitempty"`
	// Born is true if code gives the datum a value before a request can use it: in an object that a function makes, in the
	// declaration of a package variable, or in a function init. It is also true if other code gets the address of the datum.
	// The value is possibly nil.
	Born bool `json:"b,omitempty"`
}

// use is one read or write of a datum.
type use struct {
	claim.Access // tells who uses what
	// Locked is true if the function possibly holds any lock. The lock of a caller does
	// not count: the calls tell which callers hold one.
	Locked bool   `json:"k,omitempty"`
	Symbol string `json:"s"` // the declared function, without the path of the package
	// Map is true for a change of the elements of a map.
	Map bool `json:"m,omitempty"`
	// Append is true for a call of append that does not assign its result to the
	// same slice. It writes behind the last element of the slice.
	Append bool `json:"a,omitempty"`
	// Again is true for a write in a loop.
	Again bool `json:"g,omitempty"`
	// Lazy is true for a write that occurs only if a variable has no value yet.
	Lazy bool `json:"z,omitempty"`
	// Keeps is true for a write after which the datum surely has a value. A map without elements is a value.
	Keeps bool `json:"kp,omitempty"`
	// Renews is true for a write that depends on the old value, such as one that replaces a value that is not usable any more.
	Renews bool `json:"rn,omitempty"`
	// NotZero is true if Renews is true, and the write possibly does not run for the zero value.
	NotZero bool `json:"nz,omitempty"`
	// Filled is a field that is nil when the use runs, but the package makes no object
	// without a value in this field. The use does not run if this is true for all packages, and
	// one of them makes objects; see births.
	Filled string `json:"v,omitempty"`
	File   string `json:"file"`
	Line   int    `json:"l"`
	Column int    `json:"c"`

	// completes has the channel fields that the function of a write closes; see
	// completedBy.
	completes []string
	// at is the index in data.instrs of the instruction that makes the use.
	at   int
	Open bool `json:"od,omitempty"` // see call.Open
	// unset holds the variables that are nil when a lazy write runs.
	unset []string
	// pkg is the package path of the summary that recorded this use (populated
	// when joining summaries into a Program; not serialized).
	pkg string
}

// rule returns the rule that reports the write u. A lazy write has its own rule,
// because code that sets the value before the first request makes it correct.
func (u use) rule() string {
	if u.Lazy {
		return report.RuleLazyInitRace
	}
	return report.RuleRequestRace
}

// Ignore removes the writes and lock-order edges that an ignore directive covers.
func (s *Summary) Ignore(covered func(file string, line int, rule string) bool) {
	for i := range s.Data {
		for j := range s.Data[i].Uses {
			if u := &s.Data[i].Uses[j]; u.Write && !u.Locked && covered(u.File, u.Line, u.rule()) {
				u.Locked = true // as if the code were correct
			}
		}
	}
	s.LockOrders = slices.DeleteFunc(s.LockOrders, func(o lockOrder) bool {
		return covered(o.Acq.File, o.Acq.Line, report.RuleLockOrder)
	})
	s.LockAcqs = slices.DeleteFunc(s.LockAcqs, func(a lockAcq) bool {
		return covered(a.File, a.Line, report.RuleLockOrder)
	})
}

// Examine adds the doubts to the summary: the conditions on the ways to the calls and to the uses of data. findings are those of the
// package, and finish must look for the findings of a program that has only this package.
//
// An answer for each call needs too much time. Thus each call under a condition first has a doubt that is not decided. Examine asks package
// outcome only about the doubts on the runs of a possible finding, until such runs have no other ones, and about the doubts in asked. Only
// the complete program shows the runs that go through several packages: Undecided then tells which doubts matter for its findings.
//
// A summary without a call of Examine has no doubts, and is thus only for rules that do not use them. The summary keeps the code of the
// package until Examine or ForgetCode returns.
func (s *Summary) Examine(findings []claim.Finding, asked map[string]bool, finish func(p *Program)) {
	doubts := s.doubts
	if s.doubts = nil; doubts == nil {
		return
	}
	doubts.markDoubts(s.relevant(findings))
	doubts.decideDoubts(asked)
	if len(s.Entries) == 0 {
		return // no run starts in this package
	}
	for range maxRounds {
		p := JoinPartial([]*Summary{s})
		p.questions = &questions{all: make(map[askedAccess]bool)}
		finish(p)
		if !doubts.decideDoubts(p.askRecorded(nil)) {
			return
		}
	}
}

// ForgetCode frees the code of the package, if the summary does not need a call of Examine.
func (s *Summary) ForgetCode() { s.doubts = nil }

// askedAccess identifies the function and doubt of an access that Program.ask needs.
type askedAccess struct {
	fn, doubt string
}

// questions collects the doubts on the runs of possible findings; see Program.ask.
type questions struct {
	asked   map[string]bool
	leading map[string]bool // the functions whose runs asked has
	// One of all (for Examine) or byDoubt (for Undecided) is non-nil while
	// recording calls to Program.doubts; each one is there only once.
	all     map[askedAccess]bool
	byDoubt map[string]map[askedAccess]bool
}

func (q *questions) record(out []string, use, change claim.Access) {
	u, ch := askedAccess{use.Func, use.Doubt}, askedAccess{change.Func, change.Doubt}
	if q.all != nil {
		q.all[u] = true
		q.all[ch] = true
		return
	}
	for _, text := range out {
		set := q.byDoubt[text]
		if set == nil {
			set = make(map[askedAccess]bool)
			q.byDoubt[text] = set
		}
		set[u] = true
		set[ch] = true
	}
}

// RecordDoubts records the doubts seen during Finish so Undecided can reuse this Program.
func (p *Program) RecordDoubts() {
	p.questions = &questions{byDoubt: make(map[string]map[askedAccess]bool)}
}

// askRecorded calls p.ask for each recorded access matching about (or all
// recorded accesses when about is nil) and returns the collected doubts.
func (p *Program) askRecorded(about map[string]bool) map[string]bool {
	q := p.questions
	p.questions = &questions{asked: make(map[string]bool), leading: make(map[string]bool)}
	if about == nil {
		for a := range q.all {
			p.ask(a)
		}
		return p.questions.asked
	}
	for text := range about {
		for a := range q.byDoubt[text] {
			p.ask(a)
		}
	}
	return p.questions.asked
}

// Undecided returns the doubts that no code decided yet, and that can change one of the
// findings of this Program. RecordDoubts must have been called before the finish pass.
func (p *Program) Undecided(summaries []*Summary, findings []report.Finding) map[string]bool {
	all, open := make(map[string]bool), make(map[string]bool)
	for _, s := range summaries {
		s.eachDoubt(func(doubt string, isOpen bool) {
			all[doubt] = true
			if isOpen {
				open[doubt] = true
			}
		})
	}
	if len(open) == 0 || p.questions == nil {
		return nil
	}
	about := make(map[string]bool)
	for _, f := range findings {
		if f.Confidence != report.ConfidenceUnsupported {
			for _, assumption := range f.Assumptions {
				if all[assumption] {
					about[assumption] = true
				}
			}
		}
	}
	if len(about) == 0 {
		return nil
	}
	asked := p.askRecorded(about)
	maps.DeleteFunc(asked, func(doubt string, _ bool) bool { return !open[doubt] })
	return asked
}

// IsAsked reports whether the summary has one of the doubts in asked, and no code decided it yet.
func (s *Summary) IsAsked(asked map[string]bool) bool {
	found := false
	s.eachDoubt(func(doubt string, isOpen bool) { found = found || isOpen && asked[doubt] })
	return found
}

// eachDoubt calls visit for each doubt of the summary. isOpen is true if no code decided it.
func (s *Summary) eachDoubt(visit func(doubt string, isOpen bool)) {
	for _, c := range s.Calls {
		if c.Doubt != "" {
			visit(c.Doubt, c.Open)
		}
	}
	for _, e := range s.Entries {
		if e.Doubt != "" {
			visit(e.Doubt, e.Open)
		}
	}
	for _, d := range s.Data {
		for _, u := range d.Uses {
			if u.Doubt != "" {
				visit(u.Doubt, u.Open)
			}
		}
	}
}

// maxRounds is the number of times that Examine looks for the runs of the findings.
const maxRounds = 8

// relevant returns the functions that can lead to a use of data, to a lock, to the code of a finding, or to a function that the package
// does not know.
func (s *Summary) relevant(findings []claim.Finding) map[string]bool {
	relevant := make(map[string]bool)
	var work []string
	add := func(fn string) {
		if fn != "" && !relevant[fn] {
			relevant[fn] = true
			work = append(work, fn)
		}
	}
	for _, d := range s.Data {
		for _, u := range d.Uses {
			if u.free() {
				add(u.Func)
			}
		}
	}
	for _, o := range s.LockOrders {
		add(o.Acq.Func)
	}
	for _, a := range s.LockAcqs {
		add(a.Func)
	}
	for _, f := range findings {
		if f.Claim != nil {
			for _, access := range append(slices.Clone(f.Claim.Changes), f.Claim.Use) {
				add(access.Func)
			}
		}
	}
	callers := make(map[string][]string)
	for _, c := range s.Calls {
		callers[c.Callee] = append(callers[c.Callee], c.Caller)
	}
	for callee := range callers {
		if pkg := packageOfFunc(callee); pkg != s.Package && (!engine.IsStdlibPkg(pkg) || engine.IsStdlibPkg(s.Package)) {
			add(callee)
		}
	}
	for _, caller := range callers[""] { // through an interface
		add(caller)
	}
	for i := 0; i < len(work); i++ {
		for _, caller := range callers[work[i]] {
			add(caller)
		}
	}
	return relevant
}

// packageOfFunc returns the path of the package of the function with the name fn; see claim.FuncID. The path can have dots, but the name of
// a function or of a type has none. So fn must not be the path of a package.
func packageOfFunc(fn string) string {
	if method, ok := strings.CutPrefix(fn, "("); ok {
		fn, _, _ = strings.Cut(strings.TrimPrefix(method, "*"), ")") // the type of the receiver
	}
	return packageOf(fn)
}

// free reports whether nothing in the function of the use can protect it.
func (u use) free() bool { return !u.Locked && u.After != engine.Waits }

// ownerOf returns the type of the field that variableName names.
func ownerOf(field string) string { return field[:max(strings.LastIndex(field, "."), 0)] }
