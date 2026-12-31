// Package claim names accesses to memory in a form that all packages of a program
// share, and states what a finding needs from the whole program.
//
// The analysis of one package has better names for memory: an engine.LockKey, an
// engine.Location, or the SSA value itself. These have no meaning outside of the
// analysis. An Access is data only, so a cache can keep it, and package reach can
// compare the accesses of two packages.
package claim

import (
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Object names an object in the frame of a function: a parameter or a package
// variable, and the fields that lead from there to the object. The zero value names the
// first parameter itself, so a function that can find no object must tell this in another way.
type Object struct {
	Param  int    `json:"p,omitempty"`
	Global string `json:"g,omitempty"` // the package variable, or "" for a parameter
	// Path has the names of the fields, with dots between them. With ObjectOf, the step
	// "[*]" also leads to an element of a map or a slice.
	Path string `json:"o,omitempty"`
}

// Place is an object as one function sees it.
type Place struct {
	Func   string `json:"f"` // see FuncID
	Object Object `json:"at"`
}

// Access is one read or write of an object. No lock of its function protects it from the
// other accesses of a claim. The lock of a caller can do this: package reach finds it.
type Access struct {
	Place
	// Also is set for an order of two locks only. The access gets one of the locks while
	// it holds the other one. Object is one lock, and Also is the other one. They are in
	// the same order for all the accesses of a claim. Also is global if Object is global.
	Also  *Object `json:"also,omitempty"`
	Write bool    `json:"w,omitempty"`
	// Atomic is true for an atomic operation. The author of such a change expects
	// that other goroutines use the data.
	Atomic bool `json:"a,omitempty"`
	// After tells whether the function shows that the other access of a claim possibly
	// cannot come at the same time: it can wait before the access, for example. Only an
	// access with engine.NoWait is a proof, and one with engine.Waits gives no support.
	After engine.Wait `json:"r,omitempty"`
	// Tests are the results of the tests of fields that the function needs to make the access.
	// If the other access needs a different result, one program possibly makes only one of them.
	Tests engine.FieldTests `json:"ts,omitempty"`
	// Doubt is the assumption with which the function makes the access, or "" if a run surely does; see package outcome.
	Doubt string `json:"d,omitempty"`
	// Locks has the locks that the function possibly holds during the access. A caller of the other access can hold one of them.
	Locks Locks `json:"lk,omitempty"`
}

// FuncID names a function in the whole program: its full name, with the path of
// the package. All instances of a generic function have one name.
func FuncID(fn *ssa.Function) string {
	return engine.Declared(fn).RelString(nil)
}

// ObjectAt returns the object that has the key.
func ObjectAt(key engine.LockKey) Object {
	if key.IsGlobal() {
		return Object{Global: key.PkgPath + "." + key.Symbol, Path: key.FieldPath}
	}
	return Object{Param: key.ParamIdx, Path: key.FieldPath}
}

// PlaceOf names the object that v points to in fn, also an element of a map or a slice; see ObjectOf.
func PlaceOf(fn *ssa.Function, v ssa.Value) (Place, bool) {
	object, ok := ObjectOf(v, fn)
	return Place{Func: FuncID(fn), Object: object}, ok
}

// PlaceAt returns the object that has the key in fn.
func PlaceAt(fn *ssa.Function, key engine.LockKey) Place {
	return Place{Func: FuncID(fn), Object: ObjectAt(key)}
}

// Evidence tells how well the whole program shows that two accesses can happen at
// the same time. A larger value is better evidence.
type Evidence int

const (
	None Evidence = iota
	// Support: two separate runs of the program, such as a request and a goroutine,
	// make the two accesses. A run is one execution of a handler or of a goroutine.
	Support
	// Proof: two such runs do this for the same object, or for objects of one type with
	// which they start. Shown tells whether the finding still has an assumption.
	Proof
)

// Condition is one of the conditions with which two accesses compete: they are a race, or
// they block each other.
type Condition int

const (
	// SameElement: both runs use one element, if they get the object from a map or a slice.
	SameElement Condition = iota
	// SameInstance: both runs start with one object, and not with two objects of one type.
	SameInstance
	// KnownCode: the analyzed code is all the code that can be behind the interfaces on the
	// way to the accesses.
	KnownCode
	// SameTime: one run can make its access during the other run.
	SameTime
	// NoLock: no lock of a caller protects the use.
	NoLock
	// NoGate: no code around the request handlers, such as middleware, holds a lock while it
	// calls them. Such a lock lets only one of two requests run.
	NoGate
	// NoOrder: no other event puts one access after the other one.
	NoOrder

	conditions
)

// Shown tells which conditions the program shows. The zero value shows nothing, so code
// that does not know a condition cannot make a proof.
type Shown [conditions]bool

// Doubts returns the number of conditions that the program does not show.
func (s Shown) Doubts() int {
	n := 0
	for _, shown := range s {
		if !shown {
			n++
		}
	}
	return n
}

// String returns the text of the assumption that the condition is true.
func (c Condition) String() string {
	return [conditions]string{
		SameElement:  "The two runs use the same element of a map or a slice.",
		SameInstance: "The two runs start with the same object, although the program can make more than one object of this type.",
		KnownCode:    "No other type is behind an interface that leads to the marked code. The analysis does not have all the code of the program.",
		SameTime:     "The two runs can be at the same time.",
		NoLock:       "No caller of the marked code holds a lock that protects it.",
		NoGate:       "No middleware holds a lock while it calls the two handlers.",
		NoOrder:      "Nothing else puts the two accesses in an order, such as an operation on a channel.",
	}[c]
}

// Open returns the text of each assumption that is left, one for each condition that the
// program does not show.
func (s Shown) Open() []string {
	var out []string
	for c, shown := range s {
		if !shown {
			out = append(out, Condition(c).String())
		}
	}
	return out
}

// Evidence returns how well two runs that meet show the defect. SameInstance, NoGate and
// KnownCode can be open: a program seldom has two objects of one type with which runs start, a
// lock around its handlers, or a type that only code outside of the analysis uses. The finding
// then has an assumption, but a rule that needs a proof reports it.
func (s Shown) Evidence() Evidence {
	s[SameInstance], s[NoGate], s[KnownCode] = true, true, true
	if s.Doubts() == 0 {
		return Proof
	}
	return None
}

// Claim states that code uses an object while other code changes it.
type Claim struct {
	Use     Access   `json:"use"`
	Changes []Access `json:"changes,omitempty"` // one of them is sufficient
	// Writers names all the functions that change the data after its object is
	// complete. Changes holds only the changes that agree on a lock.
	Writers []string `json:"writers,omitempty"`
	// Needs is the evidence without which the finding is not reported.
	Needs Evidence `json:"needs,omitempty"`
	// Private names a parameter of a function, without a path. The use happens
	// before the object that the function gets there can reach another goroutine. If
	// every call of the function in the program passes a new object there, the use
	// cannot race, and the finding is wrong.
	Private *Place `json:"private,omitempty"`
	// Writer is true if the claim is about a lock, and not about data: the use gets a read lock that its run already holds, and
	// each change is a call of Lock. A proof then answers the assumption AssumesWriter.
	Writer bool `json:"writer,omitempty"`
}

// AssumesWriter is the assumption that two read locks in one goroutine block each other. A call of Lock that waits between them
// lets no other reader in.
const AssumesWriter = "Another goroutine can call Lock between the two read locks."

// LockOrder is a place where a function takes one lock while it holds another one.
type LockOrder struct {
	Func        string // see FuncID
	Held, Taken Object
	After       engine.Wait       // see Access
	Tests       engine.FieldTests // see Access
	Locks       Locks             // see Access
}

// OneRoot reports whether one object of the function leads to both locks, apart from package
// variables. The run of the function then tells which two locks it takes.
func (o LockOrder) OneRoot() bool {
	return o.Held.Global != "" || o.Taken.Global != "" || o.Held.Param == o.Taken.Param
}

// OppositeOrders returns the claim that two runs take the same two locks at the same time,
// one of them in the order use and the other one in the order change. The lock that one run
// holds is the lock that the other one takes. The result is nil if the names of the locks
// cannot show that: two parameters lead to the locks of one function, or only one of the
// functions gets to a lock through a package variable.
func OppositeOrders(use, change LockOrder) *Claim {
	global := func(o Object) bool { return o.Global != "" }
	if !use.OneRoot() || !change.OneRoot() || global(use.Taken) != global(change.Held) || global(use.Held) != global(change.Taken) {
		return nil
	}
	useFirst, useSecond, changeFirst, changeSecond := use.Taken, use.Held, change.Held, change.Taken
	if global(useFirst) {
		useFirst, useSecond, changeFirst, changeSecond = useSecond, useFirst, changeSecond, changeFirst
	}
	return &Claim{
		Use:     Access{Place: Place{Func: use.Func, Object: useFirst}, Also: &useSecond, After: use.After, Tests: use.Tests, Locks: use.Locks},
		Changes: []Access{{Place: Place{Func: change.Func, Object: changeFirst}, Also: &changeSecond, After: change.After, Tests: change.Tests, Locks: change.Locks}},
	}
}

// Deadlock reports whether the claim is about two opposite lock orders, and not about data.
func (c *Claim) Deadlock() bool { return c.Use.Also != nil }

// NeedSupport returns the claim c for a finding that is reported only with
// support, as for a rule with the selection report.IfSupported. A nil claim gives a
// claim that nothing can support.
func NeedSupport(c *Claim) *Claim {
	if c == nil {
		c = &Claim{}
	}
	c.Needs = max(c.Needs, Support)
	return c
}

// Finding is a finding of one package, with the questions that only the whole
// program can answer; see reach.Program.Settle.
type Finding struct {
	report.Finding
	// Func is the FuncID of the declared function that has the defect, or "".
	Func string `json:"func,omitempty"`
	// Starters has the FuncIDs of the functions that start the runs of the defect, such as a goroutine or a handler. A run needs a call of
	// one of them. It is empty if Func itself has the defect.
	Starters []string `json:"starters,omitempty"`
	// Claim is what the program can prove. It can be nil.
	Claim *Claim `json:"claim,omitempty"`
	// Repeats is the FuncID of a function that the program must run many times for
	// the defect, or "".
	Repeats string `json:"repeats,omitempty"`
	// Unless is a setting with which the code is correct, or "". The finding is wrong if any package of the program has it.
	Unless Setting `json:"unless,omitempty"`
	// OnlyWith is a setting without which the code is correct, or "". The finding is wrong if no package of the program has it.
	OnlyWith Setting `json:"onlyWith,omitempty"`
	// Unsupported is an assumption that the finding needs and for which the code has no evidence, or "".
	Unsupported string `json:"unsupported,omitempty"`
	// OwnMethod is true if Func is an exported method, and no interface of a library that its type implements has it. See
	// reach.MarkOwnMethods.
	OwnMethod bool `json:"ownMethod,omitempty"`
}

// LacksSupport tells that the finding needs the assumption, and that the code has no evidence for it. A nil finding is correct.
func (f *Finding) LacksSupport(assumption string) {
	if f != nil {
		f.Unsupported = assumption
	}
}

// Guess tells that the finding depends on the meaning of name, or does nothing if name is "". The author of the code selected the name,
// so it is no evidence for a defect. But a name can prevent each finding. A nil finding is correct.
func (f *Finding) Guess(name string) {
	if name != "" {
		f.LacksSupport("The name " + name + " tells what the code does.")
	}
}

// Setting names a part of the configuration of a program that changes what its code does.
type Setting string

// FiberCopies is the setting `Immutable` of fiber, with which the texts of a request are copies.
const FiberCopies Setting = "fiber-copies"

// The attribute SameSite of a cookie tells whether a browser sends the cookie with the requests of other sites. The current
// browsers send only a cookie that has the value None.
const (
	// SameSiteCookies tells that a cookie has a different value than None, or that the options of the sessions have none.
	SameSiteCookies Setting = "same-site-cookies"
	// CrossSiteCookies tells that a cookie has the value None.
	CrossSiteCookies Setting = "cross-site-cookies"
	// CrossSiteSessions tells that a cookie has the value None, or that the sessions of gorilla/sessions have it as the default.
	CrossSiteSessions Setting = "cross-site-sessions"
)

// Result is implemented by module analyzer results that return findings.
type Result interface {
	AllFindings() []Finding
}

// Of returns the finding f with the claim c, which can be nil.
func Of(f report.Finding, c *Claim) Finding { return Finding{Finding: f, Func: f.Func, Claim: c} }

// Final reports whether the program cannot remove the finding because evidence is
// missing.
func (f *Finding) Final() bool {
	return (f.Claim == nil || f.Claim.Needs == None) && f.Repeats == "" && f.Unsupported == ""
}
