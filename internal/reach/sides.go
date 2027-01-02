package reach

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file answers one question: can the program start two runs, or does it select one of them?
//
//	if *local {
//		go s.refresh()
//	} else {
//		http.HandleFunc("/get", s.get)
//	}
//
// Code that runs again can select the other run the next time. Thus only code that runs once counts.

// sidesOf names the if statements around instr whose result the instruction needs, such as "3+,7-": the number of the block and the result.
// A statement in a loop has more than one result.
func (s *summarizer) sidesOf(instr ssa.Instruction) string {
	var sides []string
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		if s.prog.InLoop(branch) {
			return
		}
		sides = append(sides, side(branch, holds))
		if s.branches[instr.Parent()] == nil {
			s.branches[instr.Parent()] = make(map[*ssa.If]bool)
		}
		s.branches[instr.Parent()][branch] = true
	})
	return strings.Join(sides, ",")
}

func side(branch *ssa.If, holds bool) string {
	if holds {
		return strconv.Itoa(branch.Block().Index) + "+"
	}
	return strconv.Itoa(branch.Block().Index) + "-"
}

// opposite is two sides of different if statements that possibly exclude each other:
//
//	if *local {
//		go s.refresh()
//	}
//	if !*local {
//		http.HandleFunc("/get", s.get)
//	}
type opposite [2]string

// opposed returns the pairs of opposite sides in each function. A long function can have very many pairs, thus the result has only the
// pairs that mayContradict can need.
func (s *summarizer) opposed() map[string][]opposite {
	starts := s.startSides()
	all := make(map[string][]opposite)
	for fn, branches := range s.branches {
		id := claim.FuncID(fn)
		if len(starts[id]) < 2 {
			continue // mayContradict compares two places
		}
		needed := make(map[string]bool)
		for sides := range starts[id] {
			for _, side := range strings.Split(sides, ",") {
				needed[side] = true
			}
		}
		inOrder := slices.SortedFunc(maps.Keys(branches), func(a, b *ssa.If) int { return a.Block().Index - b.Block().Index })
		for i, a := range inOrder {
			for _, b := range inOrder[:i] {
				for _, holds := range [][2]bool{{true, true}, {true, false}, {false, true}, {false, false}} {
					pair := opposite{side(a, holds[0]), side(b, holds[1])}
					if needed[pair[0]] && needed[pair[1]] && s.outcomes.MayExclude(a.Cond, holds[0], b.Cond, holds[1]) {
						all[id] = append(all[id], pair)
					}
				}
			}
		}
	}
	return all
}

// startSides returns, for each function, the different results of sidesOf for the places that waysTo can use: those that start a run,
// and the calls that possibly lead to one. A call of the standard library leads to none.
func (s *summarizer) startSides() map[string]map[string]bool {
	starts := make(map[string]map[string]bool)
	callsOf := make(map[string][]call)
	var work []string // the functions that lead to a start
	add := func(fn, sides string) {
		if starts[fn] == nil {
			starts[fn] = make(map[string]bool)
			work = append(work, fn)
		}
		starts[fn][sides] = true
	}
	for _, e := range s.Entries {
		add(e.In, e.Sides)
	}
	for _, c := range s.Calls {
		pkg := packageOfFunc(c.Callee)
		if c.Async || pkg != s.Package && (!engine.IsStdlibPkg(pkg) || engine.IsStdlibPkg(s.Package)) {
			add(c.Caller, c.Sides)
		} else {
			callsOf[c.Callee] = append(callsOf[c.Callee], c)
		}
	}
	for len(work) > 0 {
		fn := work[len(work)-1]
		work = work[:len(work)-1]
		for _, c := range callsOf[fn] {
			add(c.Caller, c.Sides)
		}
	}
	return starts
}

// contradict reports whether two results of sidesOf for one function need different results of one if statement.
func contradict(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	others := strings.Split(b, ",")
	return slices.ContainsFunc(strings.Split(a, ","), func(side string) bool {
		opposite := strings.TrimSuffix(side, "+") + "-"
		if strings.HasSuffix(side, "-") {
			opposite = strings.TrimSuffix(side, "-") + "+"
		}
		return slices.Contains(others, opposite)
	})
}

// mayContradict reports whether two results of sidesOf for the function fn possibly need different results of related if statements. A side
// of both does not count, because each of the two has it together with its other sides.
func (p *Program) mayContradict(fn, a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	first, second := strings.Split(a, ","), strings.Split(b, ",")
	apart := func(x, y string) bool {
		return slices.Contains(first, x) && slices.Contains(second, y) && !slices.Contains(first, y) && !slices.Contains(second, x)
	}
	return slices.ContainsFunc(p.opposed[fn], func(pair opposite) bool { return apart(pair[0], pair[1]) || apart(pair[1], pair[0]) })
}

// startKey names the entries that can start a run.
type startKey struct {
	handler symID
	loop    loop
}

func startOf(a arrival) startKey { return startKey{a.from.handler, a.loop} }

// way is how the program starts a run.
type way struct {
	in string // the function that registers the handler or starts the goroutine
	// sides has the if statements around each function that runs once: in, and those that lead to it.
	sides map[string]string
	tests engine.FieldTests // the results of tests that this needs, in all these functions
	// value is the function that leads to all the functions of sides, if the program uses it as a value. The code does not show how often it
	// runs, as for the function of a command. The functions of sides run once for each of its runs. It is "" if the program runs them once.
	value string
}

// startsBoth tells if one run of the program can start both of the runs a and b. doubt is the assumption that this needs, or "".
func (p *Program) startsBoth(a, b arrival) (can bool, doubt string) {
	ones, others := p.waysTo(startOf(a)), p.waysTo(startOf(b))
	key := [2]symID{ones.id, others.id}
	both, ok := p.both[key]
	if !ok {
		both = p.fitAny(ones.ways, others.ways)
		p.both[key] = both
	}
	return both.can, both.doubt
}

// bothStart is a result of startsBoth.
type bothStart struct {
	can   bool
	doubt string
}

// fitAny is startsBoth for the ways to start two runs.
func (p *Program) fitAny(ones, others []way) bothStart {
	var best bothStart
	for _, x := range ones {
		for _, y := range others {
			fits, needs := p.fit(x, y)
			if fits && needs == "" {
				return bothStart{can: true}
			}
			if fits && !best.can {
				best = bothStart{true, needs}
			}
		}
	}
	return best
}

// fit is startsBoth for two ways to start a run.
func (p *Program) fit(a, b way) (can bool, doubt string) {
	if a.in != b.in && !p.commandsOf(a.in).meets(p.commandsOf(b.in)) {
		return false, ""
	}
	isSure := !a.tests.Differ(b.tests)
	for fn, sides := range a.sides {
		if contradict(sides, b.sides[fn]) {
			if a.value == "" {
				return false, ""
			}
			return true, "The program runs the function " + shortName(a.value) + " more than one time."
		}
		isSure = isSure && !p.mayContradict(fn, sides, b.sides[fn])
	}
	switch {
	case p.isOption(a.value) && p.isOption(b.value) && !around(a.value, b.value) && !around(b.value, a.value):
		return true, "One run of the program runs the two functions " + shortName(min(a.value, b.value)) + " and " + shortName(max(a.value, b.value)) + "."
	case !isSure:
		return true, "The conditions around the starts of the two runs can be true together."
	}
	return true, ""
}

// isOption reports whether the program possibly selects the function value from others, such as the function of a command. The program usually
// calls a method of an interface for each of its objects.
func (p *Program) isOption(value string) bool { return value != "" && !p.privacy.hidden[value] }

// around reports whether literal is the function fn, or a function literal in it.
func around(fn, literal string) bool { return fn == literal || strings.HasPrefix(literal, fn+"$") }

// waysOfStart has the ways to start a run. Two values with the same contents have the same id.
type waysOfStart struct {
	ways []way
	id   symID
}

// waysTo returns the ways to start a run.
func (p *Program) waysTo(start startKey) waysOfStart {
	if known, ok := p.ways[start]; ok {
		return known
	}
	var entries []entry
	for _, e := range p.entries {
		if e.Func == p.syms.str(start.handler) && e.Loop == (start.loop != loop{}) && (!e.Loop || e.In == p.syms.str(start.loop.in)) {
			entries = append(entries, e)
		}
	}
	var out []way
	for _, e := range here(p, entries, func(e entry) string { return e.In }) {
		w := way{in: e.In, sides: make(map[string]string)}
		isKnown := false
		w.value, isKnown = p.valueBehind(e.In)
		for fn, sides, tests := e.In, e.Sides, e.Tests; isKnown; {
			w.sides[fn], w.tests = sides, w.tests.With(tests)
			calls := p.callsOf(fn)
			if len(calls) == 0 || fn == w.value {
				break
			}
			fn, sides, tests = calls[0].Caller, calls[0].Sides, calls[0].Tests
		}
		out = append(out, w)
	}
	known := waysOfStart{out, p.syms.id(fmt.Sprintf("%q", out))}
	p.ways[start] = known
	return known
}

// valueBehind returns the function that leads to fn and that the program uses as a value or a method of an interface; see way. ok is false if the
// code shows that fn possibly runs again, or does not show who calls it.
func (p *Program) valueBehind(fn string) (value string, ok bool) {
	for seen := make(map[string]bool); !seen[fn]; {
		if p.runsOnce(fn) {
			return value, true
		}
		seen[fn] = true
		calls := p.callsOf(fn)
		isKept := len(calls) == 1 && calls[0].Kept
		isValue := p.passed[fn] || p.privacy.hidden[fn] || isKept
		if isValue && value == "" {
			value = fn
		}
		switch known := len(calls) + p.initial[fn]; {
		case known > 1 || len(calls) == 1 && (calls[0].Again || calls[0].Often):
			return "", false
		case len(calls) == 0 || isKept:
			return value, isValue && !p.runsAgain(value)
		}
		fn = calls[0].Caller
	}
	return "", false
}

// commandSet is a set of commands of the program. All the commands after the first ones have one element.
type commandSet [4]uint64

const maxCommands = len(commandSet{}) * 64

func setOf(i int) (s commandSet) {
	i = min(i, maxCommands-1)
	s[i/64] = 1 << (i % 64)
	return s
}

// add adds the commands of other. It returns false if s already has them.
func (s *commandSet) add(other commandSet) (isNew bool) {
	for i, bits := range other {
		isNew = isNew || bits&^s[i] != 0
		s[i] |= bits
	}
	return isNew
}

// meets reports whether one program can have both functions. A function that no command of the program runs is for other programs.
func (s commandSet) meets(other commandSet) bool {
	if s == (commandSet{}) || other == (commandSet{}) {
		return true
	}
	for i, bits := range other {
		if s[i]&bits != 0 {
			return true
		}
	}
	return false
}

// commandsOf returns the commands that can run the function fn. An init function can be in all of them.
func (p *Program) commandsOf(fn string) commandSet {
	if p.runBy == nil {
		p.runBy = make(map[string]commandSet)
		mark := func(root string, commands commandSet) {
			for work := []string{root}; len(work) > 0; {
				fn := work[len(work)-1]
				work = work[:len(work)-1]
				known := p.runBy[fn]
				if known.add(commands) {
					p.runBy[fn] = known
					work = append(work, p.refs[fn]...)
				}
			}
		}
		var all commandSet
		for i, main := range sorted(p.commands) {
			all.add(setOf(i))
			mark(main, setOf(i))
		}
		for _, init := range p.functions(isInit) {
			mark(init, all)
		}
	}
	return p.runBy[fn]
}
