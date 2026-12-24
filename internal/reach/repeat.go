package reach

// runsAgain reports whether the program shows that it runs the function fn many times: a call in
// a loop without a small constant number of iterations, or a server that runs a function for each request, leads to fn.
//
// The program is the set of analyzed packages. A call through an interface or a function value
// shows nothing, because the code that makes it can stand for other functions.
func (p *Program) runsAgain(fn string) bool {
	if p.callers == nil {
		p.callers = p.findCallers()
	}
	seen := map[string]bool{fn: true}
	for work := []string{fn}; len(work) > 0; work = work[1:] {
		for _, c := range p.callers[work[0]] {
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

// findCallers returns the known calls of each function. A server that runs a function for each
// request gives a call that repeats.
func (p *Program) findCallers() map[string][]call {
	callers := make(map[string][]call)
	for _, calls := range p.calls {
		for _, c := range calls {
			if c.Iface == "" {
				callers[c.Callee] = append(callers[c.Callee], c)
			}
		}
	}
	for _, e := range p.entries {
		if !e.Loop {
			callers[e.Func] = append(callers[e.Func], call{Many: true})
		}
	}
	return callers
}
