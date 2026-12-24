package reach

import "strings"

// runsOnce reports whether the program runs the function fn at most one time: each function
// from main or an init function to fn has one call, and no call is in a loop. It is false if
// code that the summaries do not show can call one of the functions, or if no known code calls
// it.
//
// The program is the set of analyzed packages. Code that is not in this set, such as an
// importer of a library, can call fn again.
func (p *Program) runsOnce(fn string) bool {
	if p.callers == nil {
		p.callers = p.findCallers()
	}
	seen := make(map[string]bool)
	for !p.mains[fn] && !strings.Contains(fn, ".init#") { // SSA adds the number to each init function
		if seen[fn] || p.values[fn] || p.atInit[fn] || len(p.callers[fn]) != 1 {
			return false
		}
		seen[fn] = true
		c := p.callers[fn][0]
		if c.Again || c.Kept {
			return false
		}
		fn = c.Caller
	}
	return true
}

// findCallers returns the calls that can run each function. For a call through an interface,
// these are the methods of all the types that have the methods of the interface. A server or
// an event loop that runs a function gives a call that repeats.
func (p *Program) findCallers() map[string][]call {
	callers := make(map[string][]call)
	for _, fn := range sorted(p.calls) {
		for _, c := range p.calls[fn] {
			if c.Iface == "" {
				callers[c.Callee] = append(callers[c.Callee], c)
			}
		}
	}
	// Other modules can also call a method through an interface.
	for _, methods := range p.boxed {
		for _, m := range methods {
			callers[m.Func] = append(callers[m.Func], call{Again: true})
		}
	}
	for _, e := range p.entries {
		if !e.Loop {
			callers[e.Func] = append(callers[e.Func], call{Again: true})
		}
	}
	return callers
}
