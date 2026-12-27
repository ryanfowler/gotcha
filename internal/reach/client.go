package reach

import (
	"fmt"
	"go/token"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the runs of a client. A client is code outside of the program that uses an exported type of a library:
//
//	func NewCache() *Cache { c := &Cache{}; go c.clean(); return c }
//
//	func (c *Cache) Len() int { return c.n }
//
// The program does not contain the call of Len. But the goroutine clean runs when a client gets the object, so one call is
// sufficient for two runs at the same time. Two calls of clients at the same time are no such evidence: the author possibly does
// not permit them.

// maxStarts limits the calls that handedOver follows from the start of a goroutine to exported code.
const maxStarts = 8

// handing tells how a client gets the object of a goroutine that runs. The zero value stands for no client.
type handing struct {
	by string // the exported function that starts the goroutine
	// made is true if by also makes the object. Each call of a client then comes after the start. If it is false, a client
	// possibly calls some of the methods only before the start, as for an option.
	made bool
	// object is the object of the goroutine as the client names it: a path from the object that the client has.
	object root
}

// clientOf returns the type of the receiver of the method fn if a client can call it, or "".
func (p *Program) clientOf(fn string) string {
	typ, name, isMethod := strings.Cut(strings.TrimLeft(fn, "(*"), ").")
	base, _, _ := strings.Cut(typ, "[") // without the type parameters
	if !isMethod || declared(fn) != fn || !token.IsExported(name) || !p.offers(base) {
		return ""
	}
	return typ
}

// calledByClient reports whether a client can call fn, a function or a method.
func (p *Program) calledByClient(fn string) bool {
	return p.clientOf(fn) != "" || !strings.HasPrefix(fn, "(") && declared(fn) == fn && p.offers(fn)
}

// offers reports whether code of other modules can use the name of a type or of a function.
func (p *Program) offers(name string) bool {
	dot := strings.LastIndex(name, ".")
	if dot < 0 || !token.IsExported(name[dot+1:]) {
		return false
	}
	pkg := name[:dot]
	return p.pkgs[pkg] && !p.commands[pkg+".main"] && !slices.Contains(strings.Split(pkg, "/"), "internal")
}

// handedOver tells how a client gets the object o of the function that c starts, while the goroutine runs. Each
// function between the start and the client must return without a wait, because it possibly waits for the goroutine.
func (p *Program) handedOver(c call, o claim.Object) handing {
	seen := make(map[string]bool)
	var find func(c call, o claim.Object) handing
	find = func(c call, o claim.Object) handing {
		if !c.Leaves || p.turns[c.Caller] || len(seen) == maxStarts {
			return handing{}
		}
		for _, r := range c.Returned {
			if r.In == o.Param && !c.Same {
				return p.givenBy(c.Caller, r.Out, r.within(root{Path: o.Path}), make(map[string]bool))
			}
		}
		o, ok := before(incoming{call: c}, o)
		if !ok || o.Global != "" || seen[c.Caller] {
			return handing{}
		}
		seen[c.Caller] = true
		var best handing
		if recv := p.clientOf(c.Caller); recv != "" && o.Param == 0 {
			best = handing{by: c.Caller, object: root{Type: recv, Path: o.Path}}
		}
		for _, in := range p.runners().callers[c.Caller] {
			if in.recv != "" {
				continue
			}
			if h := find(in.call, o); h.by != "" && (best.by == "" || h.made && !best.made) {
				best = h
			}
		}
		return best
	}
	return find(c, o)
}

// givenBy returns the handing of the new object o that fn returns with its result out: a client calls fn, or a function that returns
// the result of fn.
func (p *Program) givenBy(fn string, out int, o root, seen map[string]bool) handing {
	if p.calledByClient(fn) {
		return handing{by: fn, made: true, object: o}
	}
	seen[fn] = true
	for _, in := range p.runners().callers[fn] {
		if !in.Leaves || p.turns[in.Caller] || seen[in.Caller] || len(seen) >= maxStarts {
			continue
		}
		for _, r := range in.Results {
			if r.In != out {
				continue
			}
			if h := p.givenBy(in.Caller, r.Out, r.within(o), seen); h.by != "" {
				return h
			}
		}
	}
	return handing{}
}

// besideClient reports whether a call of a client can make its access while the goroutine g makes the other one, with the
// object that the client got from the code that started g.
func (p *Program) besideClient(client starting, access claim.Access, g starting, other claim.Access) bool {
	if !client.client || !g.goroutine || g.handed.by == "" || client.fn == g.handed.by || client.object != g.handed.object {
		return false
	}
	// A method such as Close often waits for the end of the goroutine. The goroutine can also wait for the client.
	if max(client.after, access.After) != engine.NoWait || max(g.after, other.After) == engine.Waits || p.turns[access.Func] || p.turns[other.Func] {
		return false
	}
	// If the code before the call of the client sets a field that the method tests, the method possibly does nothing.
	if tests := p.runners().withTests(client.tests, testNames(access.Tests)); tests != "" && (!g.handed.made || p.setsAny(g.handed.by, strings.Split(tests, "\n"))) {
		return false
	}
	// The lock of the client, or its atomic operation, tells that its call is not only for the time before the start.
	return g.handed.made || access.Atomic || access.Write && access.Locks != claim.NoLocks
}

// testNames returns the names of the fields of tests in order, one on each line.
func testNames(tests engine.FieldTests) string { return strings.Join(sorted(tests), "\n") }

// withTests joins two results of testNames. The ways to one place join the same tests again and again, so the schedule keeps the results.
func (s *schedule) withTests(a, b string) string {
	if a == "" || a == b {
		return b
	}
	if b == "" {
		return a
	}
	key := [2]string{a, b}
	joined, ok := s.tests[key]
	if !ok {
		all := append(strings.Split(a, "\n"), strings.Split(b, "\n")...)
		slices.Sort(all)
		joined = strings.Join(slices.Compact(all), "\n")
		s.tests[key] = joined
	}
	return joined
}

// setsAny reports whether fn, or a function that it calls before it returns, possibly gives a value to one of the places.
func (p *Program) setsAny(fn string, places []string) bool {
	set, ok := p.before[fn]
	if !ok {
		set = make(map[string]bool)
		p.before[fn] = set
		seen, work := map[string]bool{fn: true}, []string{fn}
		for i := 0; i < len(work); i++ {
			for _, place := range p.sets[work[i]] {
				set[place] = true
			}
			for _, c := range p.calls[work[i]] {
				callees := []method{{Func: c.Callee}}
				if c.Iface != "" {
					callees = p.implementations(c.Iface, c.Method)
				}
				for _, callee := range callees {
					if !c.Async && !c.Fails && !seen[callee.Func] {
						seen[callee.Func] = true
						work = append(work, callee.Func)
					}
				}
			}
		}
	}
	return slices.ContainsFunc(places, func(place string) bool { return set[place] })
}

// assumesClient returns the assumption about a call of a client while the goroutine g runs.
func assumesClient(client, g starting) string {
	return fmt.Sprintf("A client calls %s while the goroutine that %s started still runs.", shortName(client.fn), shortName(g.handed.by))
}
