package reach

import (
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
)

// This file finds the claims whose accesses can never be at the same time, because of the goroutines that make them:
//
//   - Only init functions change the data. They end before the program uses the data.
//   - One goroutine makes all the accesses. It is the main goroutine, or the only one that the code starts for the object.
//   - The program never runs one of the accesses.
//
// The other files look for two runs that meet. This file must know all the runs. Thus, it uses only functions for which the
// program shows all the callers.

// thread is the goroutine in which a function runs.
type thread struct {
	// fn is the function that a go statement starts, initThread, or mainThread.
	fn     string
	object claim.Object // in the frame of fn, or unnamed
}

// unnamed is the object of an access that has no name in the frame of a function.
var unnamed = claim.Object{Param: noParam}

// initThread runs the init functions and the initial values of the package variables, before the function main.
// mainThread runs the function main.
const initThread, mainThread = "init", "main"

// maxCallers limits the number of functions that threads examines.
const maxCallers = 256

// threads holds the goroutines that can make an access, with the objects of the access in the frame of the goroutine.
type threads map[thread]bool

// all reports whether all the goroutines start with one of the functions fns.
func (t threads) all(fns ...string) bool {
	for thread := range t {
		if !slices.Contains(fns, thread.fn) {
			return false
		}
	}
	return true
}

// disjoint reports whether the program shows that no change of a claim can be at the same time as the use.
func (p *Program) disjoint(c *claim.Claim) bool {
	if !p.whole || c.Use.Func == "" || len(c.Changes) == 0 {
		return false
	}
	changes, uses := make(threads), make(threads)
	known := make(map[string]bool)
	for _, change := range c.Changes {
		known[change.Func] = true
		if !p.addThreads(change.Place, changes) {
			return false
		}
	}
	for _, fn := range c.Writers {
		if !known[fn] && !p.addThreads(claim.Place{Func: fn, Object: unnamed}, changes) {
			return false
		}
	}
	usesKnown := p.addThreads(c.Use.Place, uses)
	switch {
	case len(changes) == 0 || usesKnown && len(uses) == 0:
		return true // the program does not run one of the two
	case changes.all(initThread):
		return !p.startsInInit()
	case !usesKnown:
		return false
	case changes.all(initThread, mainThread) && uses.all(initThread, mainThread):
		return true
	}
	first := ""
	for _, all := range []threads{changes, uses} {
		for t := range all {
			if first == "" {
				first = t.fn
			}
			if t.fn != first || !p.oneRun(t) {
				return false
			}
		}
	}
	return true
}

// startsInInit reports whether an init function possibly starts a goroutine. This goroutine can run together with other init
// functions.
func (p *Program) startsInInit() bool {
	if p.startsEarly == nil {
		early := false
		for _, starts := range p.runners().starters {
			early = early || slices.ContainsFunc(starts, func(start call) bool {
				from := make(threads)
				p.addThreads(claim.Place{Func: start.Caller, Object: unnamed}, from)
				return from[thread{fn: initThread}]
			})
		}
		p.startsEarly = &early
	}
	return *p.startsEarly
}

// addThreads adds the goroutines that can come to a place with an object that other goroutines possibly know. It returns false if
// the program does not show all of them.
func (p *Program) addThreads(at claim.Place, out threads) bool {
	if p.privacy == nil {
		p.privacy = p.newPrivacy()
	}
	s := p.runners()
	seen := map[claim.Place]bool{at: true}
	work := []claim.Place{at}
	for i := 0; i < len(work); i++ {
		at := work[i]
		if len(work) > maxCallers {
			return false
		}
		if p.values[at.Func] || p.privacy.hidden[at.Func] {
			return false // code that is not known can call it
		}
		switch {
		case isInit(at.Func) || p.initial[at.Func] > 0:
			out[thread{fn: initThread}] = true
		case p.commands[at.Func]:
			out[thread{fn: mainThread}] = true
		case len(s.starters[at.Func]) > 0:
			out[thread{at.Func, at.Object}] = true
		case len(s.callers[at.Func]) == 0 && !p.onlyHere(at.Func):
			return false // a different program can call it
		}
		for _, c := range s.callers[at.Func] {
			if at.Object.Global == "" && p.passesNew(c, at.Func, at.Object.Param) {
				continue
			}
			if c.Kept {
				return false // code that is not known calls the literal
			}
			from := unnamed
			if at.Object != unnamed {
				if object, ok := before(c, at.Object); ok {
					from = object
				}
			}
			if next := (claim.Place{Func: c.Caller, Object: from}); !seen[next] {
				seen[next] = true
				work = append(work, next)
			}
		}
	}
	return true
}

// shares reports whether the function gives the object of a parameter to another goroutine, also with the functions that it calls.
// Then the function can use a new object while the other goroutine uses it.
func (p *Program) shares(at privateKey) bool {
	if known, ok := p.sharing[at]; ok {
		return known
	}
	p.sharing[at] = false // for a recursive call
	p.sharing[at] = p.given[at] || slices.ContainsFunc(p.calls[at.fn], func(c call) bool {
		if c.Same {
			return c.Async || c.Kept || p.shares(privateKey{c.Callee, at.param})
		}
		for i, arg := range c.Args {
			if arg != nil && arg.Global == "" && arg.Param == at.param && (c.Async || p.shares(privateKey{c.Callee, i})) {
				return true
			}
		}
		return false
	})
	return p.sharing[at]
}

// passesNew reports whether the call c of the function callee passes a new object as parameter param, which no other goroutine
// sees before the callee returns.
func (p *Program) passesNew(c incoming, callee string, param int) bool {
	if c.Same || param < 0 || p.shares(privateKey{callee, param}) {
		return false
	}
	if slices.Contains(c.New, param) {
		// The summary does not tell which new object another call gets, and which call is the first one.
		return !slices.ContainsFunc(p.calls[c.Caller], func(other call) bool {
			return slices.ContainsFunc(other.New, func(i int) bool { return p.shares(privateKey{other.Callee, i}) })
		})
	}
	if !slices.Contains(c.Fwd, param) || param >= len(c.Args) || c.Args[param] == nil {
		return false
	}
	from := c.Args[param].Param
	return p.private(c.Caller, from) && !p.shares(privateKey{c.Caller, from})
}

// oneRun reports whether the code starts the goroutine t only one time for each object.
func (p *Program) oneRun(t thread) bool {
	starters := p.runners().starters[t.fn]
	if len(starters) != 1 || starters[0].Often {
		return false
	}
	start, param := starters[0], t.object.Param
	if !start.Again && p.runsOnce(start.Caller) {
		return true
	}
	if t.object.Global != "" || param < 0 || t.object.Path != "" { // a new object can have parts that are not new
		return false
	}
	if slices.Contains(start.Born, param) {
		return true
	}
	if start.Again {
		return false
	}
	if start.Same {
		return p.private(start.Caller, param)
	}
	return param < len(start.Args) && start.Args[param] != nil && start.Args[param].Global == "" && start.Args[param].Path == "" && p.private(start.Caller, start.Args[param].Param)
}

// onlyHere reports whether only the program itself can call the function fn, and it calls it by its name. Other programs can call an
// exported function of a package that is not internal. Libraries can find an exported method with reflection, as those for
// commands and templates do. C code calls the functions that cgo makes, whose names start with "_".
func (p *Program) onlyHere(fn string) bool {
	name := declared(fn)
	base := name[strings.LastIndex(name, ".")+1:]
	switch {
	case base[0] == '_':
		return false
	case base[:1] != strings.ToUpper(base[:1]):
		return true
	case strings.HasPrefix(name, "("):
		return false
	}
	pkg := packageOf(name)
	return p.commands[pkg+".main"] || slices.Contains(strings.Split(pkg, "/"), "internal")
}
