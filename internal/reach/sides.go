package reach

import (
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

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
func sidesOf(prog *engine.Program, instr ssa.Instruction) string {
	var sides []string
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		if prog.InLoop(branch) {
			return
		}
		side := "-"
		if holds {
			side = "+"
		}
		sides = append(sides, strconv.Itoa(branch.Block().Index)+side)
	})
	return strings.Join(sides, ",")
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
}

// selects reports whether the program starts at most one of the runs a and b.
func (p *Program) selects(a, b arrival) bool {
	ways := p.waysTo(startOf(b))
	return !slices.ContainsFunc(p.waysTo(startOf(a)), func(x way) bool {
		return slices.ContainsFunc(ways, func(y way) bool { return p.fit(x, y) })
	})
}

// fit reports whether one run of the program can start two runs in these ways.
func (p *Program) fit(a, b way) bool {
	for fn, sides := range a.sides {
		if contradict(sides, b.sides[fn]) {
			return false
		}
	}
	return a.in == b.in || p.commandsOf(a.in).meets(p.commandsOf(b.in))
}

// waysTo returns the ways to start a run.
func (p *Program) waysTo(start startKey) []way {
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
		w := way{e.In, make(map[string]string)}
		for fn, sides := e.In, e.Sides; p.runsOnce(fn); {
			w.sides[fn] = sides
			calls := p.callsOf(fn)
			if len(calls) == 0 {
				break
			}
			fn, sides = calls[0].Caller, calls[0].Sides
		}
		out = append(out, w)
	}
	p.ways[start] = out
	return out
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
