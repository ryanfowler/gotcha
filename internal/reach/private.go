package reach

import (
	"slices"
	"strings"
)

// privacy knows which parameters get only new objects in the whole program.
type privacy struct {
	// calledBy holds the static calls of each function.
	calledBy map[string][]call
	// hidden holds the functions that code which the summaries do not show
	// can call: the entries, and the methods of the types that the program converts to an
	// interface, or uses as type arguments, and of the parts of these types.
	hidden map[string]bool
	known  map[privateKey]bool
}

type privateKey struct {
	fn    string
	param int
}

// private reports whether every call of fn in the program passes, at parameter
// param, a new object that no other goroutine can see yet. An argument can also
// be a parameter of the caller that is private in the same way, if the caller
// has not given it away before the call.
//
// fn must have at least one call, and only the calls that the summaries show
// can run it: fn is not a value, an entry, or a method that the program
// converts to an interface. The result is always false for a partial program: a
// package without a summary can call an exported function. Calls in code that a
// summary skips, such as tests, only make their callees hidden.
//
// As in the analysis of one package, a plain call does not give an object
// away: the callee can keep the object, but code seldom does this before the
// object is complete.
func (p *Program) private(fn string, param int) bool {
	if !p.complete {
		return false
	}
	if p.privacy == nil {
		p.privacy = p.newPrivacy()
	}
	key := privateKey{fn, param}
	if ok, done := p.privacy.known[key]; done {
		return ok
	}
	p.privacy.known[key] = false // a recursive call proves nothing
	ok := p.findPrivate(fn, param)
	p.privacy.known[key] = ok
	return ok
}

func (p *Program) findPrivate(fn string, param int) bool {
	calls := p.privacy.calledBy[fn]
	if len(calls) == 0 || p.values[fn] || p.privacy.hidden[fn] {
		return false
	}
	for _, c := range calls {
		if slices.Contains(c.New, param) {
			continue
		}
		if slices.Contains(c.Fwd, param) && param >= 0 && param < len(c.Args) && c.Args[param] != nil && p.private(c.Caller, c.Args[param].Param) {
			continue
		}
		return false
	}
	return true
}

func (p *Program) newPrivacy() *privacy {
	v := &privacy{
		calledBy: make(map[string][]call),
		hidden:   make(map[string]bool),
		known:    make(map[privateKey]bool),
	}
	for _, calls := range p.calls {
		for _, c := range calls {
			if c.Callee != "" {
				v.calledBy[c.Callee] = append(v.calledBy[c.Callee], c)
			}
		}
	}
	for _, e := range p.entries {
		v.hidden[e.Func] = true
	}
	for _, methods := range p.boxed {
		for _, m := range methods {
			v.hidden[m.Func] = true
		}
	}
	// hide does not follow the results of the methods: only a template calls a method of the result of a method.
	var hide func(names []string)
	hide = func(names []string) {
		for _, name := range names {
			if strings.HasPrefix(name, ofType) && !v.hidden[name] {
				v.hidden[name] = true
				hide(p.refs[name])
				for _, method := range p.refs[name] {
					v.hidden[strings.TrimPrefix(method, outside)] = true // also the methods of the parts of a value, which reflection can find
				}
			}
		}
	}
	for _, fn := range p.functions(func(string) bool { return true }) {
		hide(p.refs[fn])
	}
	return v
}
