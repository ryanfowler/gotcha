package reach

import (
	"slices"
	"strings"
)

// privacy knows which parameters get only new objects in the whole program.
type privacy struct {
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
	known := p.passing().known
	key := privateKey{fn, param}
	if ok, done := known[key]; done {
		return ok
	}
	known[key] = false // a recursive call proves nothing
	ok := p.findPrivate(fn, param)
	known[key] = ok
	return ok
}

func (p *Program) findPrivate(fn string, param int) bool {
	calls := p.callersOf(fn)
	if len(calls) == 0 || p.values[fn] || p.isHidden(fn) {
		return false
	}
	for _, c := range calls {
		if slices.Contains(c.New, param) {
			continue
		}
		if slices.Contains(c.Fwd, param) && param >= 0 && param < len(c.Args) && c.Args[param].Set && p.private(c.Caller, c.Args[param].Param) {
			continue
		}
		return false
	}
	return true
}

// passing returns the privacy of the program.
func (p *Program) passing() *privacy {
	if p.privacy == nil {
		p.privacy = p.newPrivacy()
	}
	return p.privacy
}

// isHidden reports whether code that the summaries do not show can call fn; see privacy.
func (p *Program) isHidden(fn string) bool { return p.passing().hidden[fn] }

func (p *Program) newPrivacy() *privacy {
	v := &privacy{
		hidden: make(map[string]bool),
		known:  make(map[privateKey]bool),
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
