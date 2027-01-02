package reach

import "slices"

// runsAgain reports whether the program shows that it runs the function fn many times: a call in
// a loop without a small constant number of iterations, or a server that runs a function for each request, leads to fn.
//
// The program is the set of analyzed packages. A call through an interface or a function value
// shows nothing, because the code that makes it can stand for other functions.
func (p *Program) runsAgain(fn string) bool {
	seen := map[string]bool{fn: true}
	work := []string{fn}
	for i := 0; i < len(work); i++ {
		if slices.ContainsFunc(p.runners().entries[work[i]], func(e entry) bool { return !e.Loop }) {
			return true
		}
		for _, c := range p.callersOf(work[i]) {
			if c.Many {
				return true
			}
			if !seen[c.Caller] {
				seen[c.Caller] = true
				work = append(work, c.Caller)
			}
		}
	}
	return false
}

// callersOf returns the static calls of the function fn, in no fixed order.
func (p *Program) callersOf(fn string) []*call {
	if p.callers == nil {
		p.callers = p.findCallers()
	}
	return p.callers[fn]
}

func (p *Program) findCallers() map[string][]*call {
	callers := make(map[string][]*call)
	for _, calls := range p.calls {
		for _, c := range calls {
			if c.Callee != "" {
				callers[c.Callee] = append(callers[c.Callee], c)
			}
		}
	}
	return callers
}
