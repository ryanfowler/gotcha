package races

import (
	"fmt"
	"go/ast"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkGoroutines reports the races between the goroutines that the
// function of s and its callees start, and between these goroutines and
// the function itself.
func (c *checker) checkGoroutines(s *summary) {
	if s == nil || len(s.spawns) == 0 {
		return
	}
	for _, g := range s.spawns {
		for i, x := range g.accesses {
			g.accesses[i].release = s.relayed(x.release)
		}
	}
	self := make([]access, 0, len(s.accesses))
	entry := c.locks[s.fn]
	for _, y := range s.accesses {
		// The caller of fn can signal after fn returns.
		y.release |= s.after[y.at] | byCancel | bySignal
		if entry != nil && (len(entry.Entry.Locks) > 0 || len(entry.Entry.Maybe) > 0 || entry.Entry.Unknown) {
			y.held = y.held.union(heldLocks{callerLock: true})
		}
		if len(s.ctx) > 0 {
			// The memory can be that of a caller, and so can the lock.
			y.held = y.held.union(heldLocks{unknownLock: true})
		}
		self = append(self, y)
	}

	// done holds an access to the memory that has a finding: one for each
	// variable is enough.
	var done []access
	found := func(x, y access, msg string, evidence []report.Evidence) {
		done = append(done, x)
		// Another function can call the same code and see the same race.
		pair := [2]token.Pos{min(x.pos, y.pos), max(x.pos, y.pos)}
		if !c.pairs[pair] {
			c.pairs[pair] = true
			rule := report.RuleGoroutineRace
			if x.use == useChannel {
				rule = report.RuleCloseRace
			}
			c.emit(s.fn, rule, y.pos, x.loc.String(), msg, evidence)
		}
	}
	conflict := func(x, y access) bool {
		return x.use == y.use && (x.write || y.write) && !(x.atomic && y.atomic) && x.loc.Overlaps(y.loc) &&
			!slices.ContainsFunc(done, func(d access) bool {
				return d.use == x.use && (d.loc.Overlaps(x.loc) || d.loc.Overlaps(y.loc))
			})
	}
	for _, g := range s.spawns {
		if g.parallelSubtest {
			continue
		}
		for _, x := range g.accesses {
			for _, y := range self {
				if !conflict(x, y) || !c.racesWithStarter(s, g, x, y) {
					continue
				}
				evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
				evidence = addAccess(evidence, x, "in the goroutine")
				evidence = addAccess(evidence, y, "after the goroutine starts")
				found(x, y, fmt.Sprintf(
					"%s is %s here and %s at %s in the goroutine that starts at %s; no lock or synchronization orders the two accesses",
					y.loc, y.verb(), x.verb(), c.at(x.pos), c.at(g.pos)), evidence)
			}
		}
	}
	c.checkTestEnd(s)
	for i, g := range s.spawns {
		for j, h := range s.spawns {
			if g.parallelSubtest != h.parallelSubtest {
				continue
			}
			for _, x := range g.accesses {
				for _, y := range h.accesses {
					if conflict(x, y) && c.racesWithOther(s, g, x, h, y, i == j) {
						// Report at a write: that is the access to change.
						if y.write {
							reportPair(c, g, h, x, y, i == j, found)
						} else {
							reportPair(c, h, g, y, x, i == j, found)
						}
					}
				}
			}
		}
	}
}

// checkTestEnd reports the goroutines of a test that can use the test
// after it ends. Such a use panics, and can stop another test.
func (c *checker) checkTestEnd(s *summary) {
	if !c.isTestBody(s.fn) {
		return
	}
	test := engine.Location{Root: s.fn.Params[0]}
	for _, g := range s.spawns {
		if g.parallelSubtest {
			continue
		}
		for _, x := range g.accesses {
			// A use under a condition, such as an error report, or after
			// a wait, can be one that does not happen late.
			if x.use != useTest || !x.loc.Same(test) || x.maybe || !x.enter.has(byAny) {
				continue
			}
			late := func(ret *ssa.Return) bool { return s.reaches(g.at, ret, x.release, nil, c.hearing(s, g)) }
			if !g.leaves.has(x.release) || !slices.ContainsFunc(s.returns(), late) {
				continue
			}
			if x.release != 0 && c.hasCleanup(s.fn) {
				continue
			}
			evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
			c.emit(s.fn, report.RuleTestEnd, x.pos, x.loc.String(), fmt.Sprintf(
				"%s is used in the goroutine that starts at %s, and the test can end before that; the use then panics",
				x.loc, c.at(g.pos)), addAccess(evidence, x, "in the goroutine"))
			break
		}
	}
}

// addAccess adds the calls that lead to an access, and the access, to an
// evidence chain.
func addAccess(evidence []report.Evidence, a access, where string) []report.Evidence {
	for _, pos := range a.calls {
		evidence = append(evidence, report.Evidence{Pos: pos, Label: "call " + where})
	}
	return append(evidence, report.Evidence{Pos: a.pos, Label: fmt.Sprintf("%s %s %s", a.loc, a.verb(), where)})
}

// reportPair reports a race between two goroutines, or between several
// that one statement starts.
func reportPair(c *checker, g, h spawn, x, y access, same bool, found func(x, y access, msg string, evidence []report.Evidence)) {
	if same {
		evidence := []report.Evidence{{Pos: g.pos, Label: "the loop starts several goroutines here"}}
		if x.pos != y.pos {
			evidence = addAccess(evidence, x, "in one goroutine")
		}
		found(x, y, fmt.Sprintf(
			"%s is %s by several goroutines that the loop starts at %s; no lock or synchronization orders the accesses",
			y.loc, y.verb(), c.at(g.pos)), addAccess(evidence, y, "in each goroutine"))
		return
	}
	evidence := []report.Evidence{{Pos: g.pos, Label: "one goroutine starts"}}
	evidence = addAccess(evidence, x, "in that goroutine")
	evidence = append(evidence, report.Evidence{Pos: h.pos, Label: "another goroutine starts"})
	found(x, y, fmt.Sprintf(
		"%s is %s in the goroutine that starts at %s and %s in the goroutine that starts at %s; no lock or synchronization orders the two accesses",
		y.loc, y.verb(), c.at(h.pos), x.verb(), c.at(g.pos)), addAccess(evidence, y, "in the other goroutine"))
}

// racesWithStarter reports whether access x of the goroutine g can run at
// the same time as the later access y of the function that starts g.
func (c *checker) racesWithStarter(s *summary, g spawn, x, y access) bool {
	if x.held.excludes(y.held) {
		return false
	}
	if x.claimed && c.claims(y.at) {
		return false
	}
	// Can an event after x be seen before y?
	after := relevant(x.release, y)
	if !g.leaves.has(after) || !y.enter.has(after) || !s.reaches(g.at, y.at, after, x.loc.Birth(), c.hearing(s, g)) {
		return false
	}
	if len(y.calls) == 0 && c.waitsInReturn(y, after) {
		return false
	}
	// Can an event after y be seen before x?
	return x.enter.has(relevant(y.release, x))
}

// racesWithOther reports whether access x of the goroutine g can run at
// the same time as access y of the goroutine h, which starts later. same
// is true if one statement in a loop starts both.
func (c *checker) racesWithOther(s *summary, g spawn, x access, h spawn, y access, same bool) bool {
	if x.held.excludes(y.held) {
		return false
	}
	if x.claimed && y.claimed || same && c.claims(g.at) {
		return false
	}
	birth := x.loc.Birth()
	after := relevant(x.release, y)
	if !c.entersWithoutHearing(s, h, y, after, g) || !c.entersWithoutHearing(s, g, x, relevant(y.release, x), h) {
		return false
	}
	if same {
		for _, a := range []access{x, y} {
			if a.split {
				return false
			}
			for _, l := range a.splitOn {
				// A value that all the goroutines share does not
				// divide the work.
				if !s.reaches(g.at, g.at, 0, l.Birth(), nil) {
					return false
				}
			}
		}
	}
	if g.at == h.at && !same {
		// One call or go statement starts both. The check of the callee
		// knows in which order.
		return false
	}
	return g.leaves.has(after) && h.starts.has(after) && s.reaches(g.at, h.at, after, birth, c.hearing(s, g))
}

// entersWithoutHearing reports whether access a in listener can run without
// waiting on any signal in after that can come from speaker.
func (c *checker) entersWithoutHearing(s *summary, listener spawn, a access, after channel, speaker spawn) bool {
	if a.enter.has(after) {
		return true
	}
	if a.bodyAt == nil || listener.body == nil || !a.calleeEnter.has(after) || !a.enter.has(after&^bySignal) {
		return false
	}
	f := c.flow(listener.body)
	return f != nil && f.enters(a.bodyAt, after, c.recvHearing(s, speaker))
}

// relevant returns the channels that can order an access a after an event
// that is signaled on the given channels.
//
// A goroutine that holds a lock at an access took the lock for the access
// itself, and not to wait for another goroutine. Such a lock counts only
// if both goroutines hold it; see excludes.
func relevant(release channel, a access) channel {
	if len(a.held) > 0 {
		release &^= byLock
	}
	return release
}

// waitsInReturn reports whether y is part of a return statement that also
// waits for the goroutine, as in
//
//	return results, group.Wait()
//
// The language does not specify whether the variable is read before the
// call. The gc compiler reads it after the call, and much code relies on
// that. SSA form shows the other order.
func (c *checker) waitsInReturn(y access, after channel) bool {
	instrs := y.at.Block().Instrs
	for _, instr := range instrs[slices.Index(instrs, y.at)+1:] {
		if c.orders.of(instr).acquire&after != 0 && c.sameReturn(y.pos, instr.Pos()) {
			return true
		}
	}
	return false
}

// sameReturn reports whether one return statement contains both
// positions.
func (c *checker) sameReturn(a, b token.Pos) bool {
	found := false
	for _, file := range c.pass.Files {
		if a < file.FileStart || file.FileEnd < a {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil || found || a < n.Pos() || n.End() <= a {
				return false
			}
			if ret, ok := n.(*ast.ReturnStmt); ok {
				found = ret.Pos() <= b && b < ret.End()
			}
			return true
		})
	}
	return found
}
