package races

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// relay updates the release signals of each spawned goroutine access in s
// with signals relayed by s itself. Both diagnostic checking and fact
// export rely on these updated release masks.
func (c *checker) relay(s *summary) {
	if s == nil || len(s.spawns) == 0 {
		return
	}
	for _, g := range s.spawns {
		for i, x := range g.accesses {
			g.accesses[i].release = s.relayed(x.release)
		}
	}
}

// checkGoroutines reports the races between the goroutines that the
// function of s and its callees start, and between these goroutines and
// the function itself.
func (c *checker) checkGoroutines(s *summary) {
	if s == nil || len(s.spawns) == 0 {
		return
	}
	c.relay(s)
	self := make([]access, 0, len(s.accesses))
	entry := c.locks[s.fn]
	for _, y := range s.accesses {
		// The caller of fn can signal after fn returns.
		y.release |= s.afterAt(y.at) | byCancel | bySignal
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
			rule, title := report.RuleGoroutineRace, fmt.Sprintf("data race on %s", x.loc)
			switch x.use {
			case useChannel:
				rule, title = report.RuleCloseRace, fmt.Sprintf("channel %s is closed while another goroutine can use it", x.loc)
			case useWaitGroup:
				rule, title = report.RuleWGAddInGoroutine, fmt.Sprintf("%s.Wait can run before %s.Add", x.loc, x.loc)
			}
			c.emit(s.fn, rule, y.pos, x.loc.String(), title, msg, evidence)
		}
	}
	conflict := func(x, y access) bool {
		return x.use == y.use && (x.write || y.write) && !(x.atomic && y.atomic) && x.loc.Overlaps(y.loc) &&
			!slices.ContainsFunc(done, func(d access) bool {
				return d.use == x.use && (d.loc.Overlaps(x.loc) || d.loc.Overlaps(y.loc))
			})
	}
	for _, g := range s.spawns {
		if g.parallelSubtest || g.parallelBench {
			continue
		}
		for _, x := range g.accesses {
			for _, y := range self {
				if !conflict(x, y) {
					continue
				}
				if x.use == useWaitGroup {
					if !c.wgAddRacesWithWait(s, g, x, y) {
						continue
					}
					evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
					evidence = addAccess(evidence, x, "in the goroutine")
					evidence = addAccess(evidence, y, "after the goroutine starts")
					found(x, y, fmt.Sprintf(
						"%s.Add is called at %s in the goroutine that starts at %s, and %s.Wait can run here before Add; call Add before the go statement",
						y.loc, c.at(x.pos), c.at(g.pos), y.loc), evidence)
					continue
				}
				if !c.racesWithStarter(s, g, x, y) {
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
	c.checkTestFatal(s)
	c.checkTestEnd(s)
	for i, g := range s.spawns {
		for j, h := range s.spawns {
			if g.parallelSubtest != h.parallelSubtest || g.parallelBench != h.parallelBench {
				continue
			}
			if g.parallelBench && i != j {
				// RunParallel blocks until all its workers finish, so distinct
				// RunParallel calls in the same function do not overlap.
				continue
			}
			for _, x := range g.accesses {
				if x.use == useWaitGroup {
					continue
				}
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

// checkTestFatal reports goroutines that call Fatal, Fatalf, FailNow, Skip,
// Skipf, or SkipNow on the enclosing test's *testing.T or *testing.B.
func (c *checker) checkTestFatal(s *summary) {
	if !c.cfg.enabled(report.RuleTestFatal) || !c.isTestBody(s.fn) {
		return
	}
	test := engine.Location{Root: s.fn.Params[0]}
	for _, g := range s.spawns {
		for _, x := range g.accesses {
			if x.use != useTestFatal || !x.loc.Same(test) {
				continue
			}
			startLabel := "goroutine starts"
			if g.parallelBench {
				startLabel = "b.RunParallel starts goroutines"
			} else if g.parallelSubtest {
				startLabel = "parallel subtest starts"
			}
			evidence := []report.Evidence{{Pos: g.pos, Label: startLabel}}
			c.emit(s.fn, report.RuleTestFatal, x.pos, x.loc.String(),
				fmt.Sprintf("%s calls Fatal/FailNow/Skip from a non-test goroutine", x.loc),
				fmt.Sprintf("%s calls Fatal, FailNow, or Skip in the goroutine that starts at %s; call it from the test goroutine instead",
					x.loc, c.at(g.pos)),
				addAccess(evidence, x, "in the goroutine"))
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
		if g.parallelSubtest || g.parallelBench {
			continue
		}
		for _, x := range g.accesses {
			// A use under a condition, such as an error report, or after
			// a wait, can be one that does not happen late.
			if (x.use != useTest && x.use != useTestFatal) || !x.loc.Same(test) || x.maybe || !x.enter.has(byAny) {
				continue
			}
			late := func(ret *ssa.Return) bool { return s.reaches(g.at, ret, x.release, nil, c.hearing(s, g)) }
			if !g.leaves.has(x.release) || !slices.ContainsFunc(s.returns(), late) {
				continue
			}
			if x.release != 0 && c.hasCleanup(s.fn, x.release) {
				continue
			}
			evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
			c.emit(s.fn, report.RuleTestEnd, x.pos, x.loc.String(), fmt.Sprintf("%s is used after the test can end", x.loc), fmt.Sprintf(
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
		evidence = append(evidence, report.Evidence{Pos: pos, Label: "call " + where, Kind: report.StepCall})
	}
	return append(evidence, report.Evidence{Pos: a.pos, Label: fmt.Sprintf("%s %s %s", a.loc, a.verb(), where), Kind: report.StepConflict})
}

// reportPair reports a race between two goroutines, or between several
// that one statement starts.
func reportPair(c *checker, g, h spawn, x, y access, same bool, found func(x, y access, msg string, evidence []report.Evidence)) {
	if same {
		startLabel := "the loop starts several goroutines here"
		startWhat := "the loop"
		if g.parallelBench {
			startLabel = "b.RunParallel starts several goroutines here"
			startWhat = "b.RunParallel"
		}
		evidence := []report.Evidence{{Pos: g.pos, Label: startLabel}}
		if x.pos != y.pos {
			evidence = addAccess(evidence, x, "in one goroutine")
		}
		found(x, y, fmt.Sprintf(
			"%s is %s by several goroutines that %s starts at %s; no lock or synchronization orders the accesses",
			y.loc, y.verb(), startWhat, c.at(g.pos)), addAccess(evidence, y, "in each goroutine"))
		return
	}
	evidence := []report.Evidence{{Pos: g.pos, Label: "one goroutine starts"}}
	evidence = addAccess(evidence, x, "in that goroutine")
	evidence = append(evidence, report.Evidence{Pos: h.pos, Label: "another goroutine starts"})
	found(x, y, fmt.Sprintf(
		"%s is %s in the goroutine that starts at %s and %s in the goroutine that starts at %s; no lock or synchronization orders the two accesses",
		y.loc, y.verb(), c.at(h.pos), x.verb(), c.at(g.pos)), addAccess(evidence, y, "in the other goroutine"))
}

// wgAddRacesWithWait reports whether wg.Add (x) inside goroutine g can race
// with wg.Wait (y) in the starter function s.fn. To guarantee zero false
// positives, g.at must be a direct go statement in s.fn, and wg must be a
// closed-world local WaitGroup in s.fn with no wg.Go and no wg.Add outside
// the goroutines that s.fn starts directly with go.
func (c *checker) wgAddRacesWithWait(s *summary, g spawn, x, y access) bool {
	if !x.write || y.write || x.maybe || x.loc.Path != "" {
		return false
	}
	if _, isGo := g.at.(*ssa.Go); !isGo {
		return false
	}
	alloc, ok := x.loc.Root.(*ssa.Alloc)
	if !ok || alloc.Parent() != s.fn {
		return false
	}
	if !c.closedWorldGoroutineOnlyAdd(s.fn, alloc) {
		return false
	}
	return c.racesWithStarter(s, g, x, y)
}

// closedWorldGoroutineOnlyAdd reports whether every use of the local WaitGroup
// alloc is a direct Add/Done/Wait (or capture/go-arg leading only to those),
// with no wg.Go anywhere and no wg.Add inside starter itself.
func (c *checker) closedWorldGoroutineOnlyAdd(starter *ssa.Function, alloc *ssa.Alloc) bool {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		if v.Referrers() == nil {
			return false
		}
		for _, ref := range *v.Referrers() {
			switch r := ref.(type) {
			case *ssa.DebugRef, *ssa.BinOp:
			case *ssa.ChangeType:
				if !visit(r) {
					return false
				}
			case *ssa.UnOp:
				if !isLoad(r) || !visit(r) {
					return false
				}
			case *ssa.Store:
				if r.Addr == v {
					continue
				}
				if val, sole := engine.SoleValue(r.Addr); sole && val == v {
					if !visit(r.Addr) {
						return false
					}
					continue
				}
				return false
			case *ssa.MakeClosure:
				fn, ok := r.Fn.(*ssa.Function)
				if !ok || !c.isLocal(fn) {
					return false
				}
				for i, b := range r.Bindings {
					if b == v && (i >= len(fn.FreeVars) || !visit(fn.FreeVars[i])) {
						return false
					}
				}
			case *ssa.Go:
				callee := r.Call.StaticCallee()
				if callee == nil || r.Call.IsInvoke() || !c.isLocal(callee) || len(r.Call.Args) != len(callee.Params) {
					return false
				}
				for i, arg := range r.Call.Args {
					if arg == v && !visit(callee.Params[i]) {
						return false
					}
				}
			case *ssa.Call, *ssa.Defer:
				common := r.(ssa.CallInstruction).Common()
				callee := common.StaticCallee()
				if callee == nil || common.IsInvoke() || len(common.Args) == 0 || common.Args[0] != v {
					return false
				}
				m, ok := callee.Object().(*types.Func)
				if !ok || !isWaitGroupMethod(m) {
					return false
				}
				switch m.Name() {
				case "Wait", "Done":
				case "Add":
					if r.Parent() == starter {
						return false
					}
				default: // including "Go"
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return visit(alloc)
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
	if x.claimed && y.claimed || same && !g.parallelBench && c.claims(g.at) {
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
				// divide the work. For b.RunParallel, every location
				// visible in s is shared by all worker goroutines.
				if !g.parallelBench && !s.reaches(g.at, g.at, 0, l.Birth(), nil) {
					return false
				}
			}
		}
		if g.parallelBench {
			return true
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
