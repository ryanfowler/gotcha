package races

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// doubt is a reason why possibly no run makes an access: the access needs the step open. See
// package outcome. If open is nil, a function of another package makes the access under a condition.
type doubt struct{ open *outcome.Open }

// doubtKey selects a known answer of doubtAt or doubtOfStart: the block of the instruction, and the path of the memory. A wait has no
// effect on the start of a goroutine.
type doubtKey struct {
	block   *ssa.BasicBlock
	path    string
	isStart bool
}

// doubtAt returns the doubt about the run of instr in its function, or nil. instr leads to an access of the memory at loc.
func (c *checker) doubtAt(instr ssa.Instruction, loc engine.Location) *doubt {
	return c.knownDoubt(instr, loc, false)
}

func (c *checker) knownDoubt(instr ssa.Instruction, loc engine.Location, isStart bool) *doubt {
	if c.outcomes == nil || instr.Block() == nil {
		return nil
	}
	key, free := doubtKey{instr.Block(), "", isStart}, func(*ssa.If, bool) bool { return false }
	if c.testsField(instr.Parent()) {
		key.path, free = loc.Path, c.testsFirstUse(loc)
	}
	if known, ok := c.doubts[key]; ok {
		return known
	}
	var d *doubt
	var found bool
	if isStart {
		var open *outcome.Open
		if open, found = c.outcomes.WayInto(instr, free); open != nil {
			d = &doubt{open}
		}
	} else {
		d, found = c.doubtOfWay(nil, instr, free)
	}
	if !found {
		d = neverRuns
	}
	c.doubts[key] = d
	return d
}

// doubtOfWay returns the doubt that a run gets from the instruction from, or from the start of the function, to the instruction
// to, and does not wait before that under a condition:
//
//	if several {
//		<-done
//	}
//	n++
//
// The search for races knows that a wait that always runs does not order the accesses. It finds a race if one path has no wait, but
// possibly no run takes this path. from can be nil. found is false if there is no way.
func (c *checker) doubtOfWay(from, to ssa.Instruction, free func(branch *ssa.If, holds bool) bool) (d *doubt, found bool) {
	var open *outcome.Open
	if from == nil {
		open, found = c.outcomes.WayInto(to, free)
	} else {
		open, found = c.outcomes.WayTo(from, to, nil, free)
	}
	if open == nil && found && len(to.Parent().Blocks) > 1 {
		waits := func(instr ssa.Instruction) bool {
			return c.orders.of(instr).acquire != 0 && !alwaysBetween(from, instr, to)
		}
		if !engine.AnyInstr(to.Parent(), waits) {
			return nil, true
		}
		if open, found = c.outcomes.WayTo(from, to, waits, free); !found {
			return waitsFirst, true
		}
	}
	if open == nil {
		return nil, found
	}
	return &doubt{open}, true
}

// alwaysBetween reports whether each path from the instruction from, or from the start of the function, to the instruction to goes
// through instr.
func alwaysBetween(from, instr, to ssa.Instruction) bool {
	return engine.Dominates(instr, to) ||
		from != nil && !engine.Reaches(from, to, func(other ssa.Instruction) bool { return other == instr }, nil)
}

// noRun is the doubt about two steps that no run of the function does together. Two runs with the same object can do them.
var noRun = &doubt{}

// neverRuns is the doubt about dead code: the code of the package gives a condition around it always the other result.
var neverRuns = &doubt{}

// waitsFirst is the doubt about code in which each path has a wait, but not the same one.
var waitsFirst = &doubt{}

// doubtOfSteps returns the doubt that a run of the function does start and then other, or nil. If anyOrder is true, or if
// other is a defer statement, other can also be the first step. other leads to an access of the memory at loc.
func (c *checker) doubtOfSteps(start, other ssa.Instruction, anyOrder bool, loc engine.Location) *doubt {
	if c.outcomes == nil {
		return nil
	}
	firstUse := c.testsFirstUse(loc)
	d, found := c.doubtOfWay(start, other, firstUse)
	if _, isDefer := other.(*ssa.Defer); !found && (anyOrder || isDefer) {
		d, found = c.doubtOfWay(other, start, firstUse)
	}
	if !found {
		return noRun
	}
	return d
}

// doubtOfStart returns the doubt that a run of the summarized function starts the goroutine g, or nil. The goroutine makes an access of
// the memory at loc. g can be nil.
func (c *checker) doubtOfStart(g *spawn, loc engine.Location) *doubt {
	if g == nil {
		return nil
	}
	at := g.at
	if g.deferred != nil {
		at = g.deferred
	}
	return cmp.Or(c.knownDoubt(at, loc, true), g.doubt)
}

// startedIn returns the goroutine g of a called function with the doubt that the function starts it.
func (c *checker) startedIn(g spawn) *doubt {
	return c.doubtOfStart(&g, engine.Location{})
}

// doubtOfClaim returns the assumption with which a run makes the access instr of a claim, or "".
func (c *checker) doubtOfClaim(instr ssa.Instruction) string {
	if c.outcomes == nil {
		return ""
	}
	text, _ := c.outcomes.DoubtAt(instr)
	return text
}

// isDead reports whether no run makes the access instr.
func (c *checker) isDead(instr ssa.Instruction) bool {
	if c.outcomes == nil {
		return false
	}
	_, found := c.outcomes.DoubtAt(instr)
	return !found
}

// inVariable reports whether the memory at loc is a part of a variable of fn. Memory behind a pointer or in a slice is not:
// it can be from outside.
func inVariable(loc engine.Location, fn *ssa.Function) bool {
	alloc, ok := loc.Root.(*ssa.Alloc)
	return ok && alloc.Parent() == fn && !strings.ContainsAny(loc.Path, "*[")
}

// step returns the instruction of the function that decides if the access runs: a defer statement for an access at the end
// of the function.
func (a *access) step() ssa.Instruction {
	if _, atEnd := a.at.(*ssa.RunDefers); atEnd && a.deferred != nil {
		return a.deferred
	}
	return a.at
}

// testsFirstUse returns a function that reports whether a condition asks if the memory at loc is still nil, as in the first
// use of a value. The memory has this value at first, if no other code of the package gives the field a value:
//
//	srv := &server{token: newToken()}
//	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
//		if srv.token == nil { // possibly never true
//			srv.token = newToken()
//		}
//	})
func (c *checker) testsFirstUse(loc engine.Location) func(branch *ssa.If, holds bool) bool {
	return func(branch *ssa.If, holds bool) bool {
		field, ok := engine.NilField(branch.Cond, holds)
		if !ok || c.setElsewhere(field) {
			return false
		}
		// The caller can know a longer path to the same memory.
		tested, ok := c.locator().Locate(field)
		return ok && strings.HasSuffix(loc.Path, tested.Path)
	}
}

// testsField reports whether a condition of fn compares a field with nil, and testsFirstUse can thus be true.
func (c *checker) testsField(fn *ssa.Function) bool {
	tests, ok := c.fieldTests[fn]
	if !ok {
		tests = engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			branch, ok := instr.(*ssa.If)
			if !ok {
				return false
			}
			_, isNil := engine.NilField(branch.Cond, true)
			_, isNotNil := engine.NilField(branch.Cond, false)
			return isNil || isNotNil
		})
		c.fieldTests[fn] = tests
	}
	return tests
}

// setElsewhere reports whether a function of the package possibly gives a field a value. The function of the address field does
// not count.
func (c *checker) setElsewhere(field *ssa.FieldAddr) bool {
	key, ok := engine.ResolveFieldKey(field)
	if !ok {
		return true // possibly
	}
	if c.setters == nil {
		c.setters = make(map[engine.FieldKey][]*ssa.Function)
		for _, fn := range collectAllPkgFuncs(c.prog) {
			set := func(addr ssa.Value) {
				if field, ok := addr.(*ssa.FieldAddr); ok {
					if key, ok := engine.ResolveFieldKey(field); ok {
						c.setters[key] = append(c.setters[key], fn)
					}
				}
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if store, ok := instr.(*ssa.Store); ok && !engine.IsNilConst(store.Val) {
						set(store.Addr)
					}
					engine.TakenAddresses(instr, set)
				}
			}
		}
	}
	return slices.ContainsFunc(c.setters[key], func(fn *ssa.Function) bool { return fn != field.Parent() })
}

// text returns the assumption of a finding that needs the access.
func (d *doubt) text(c *checker) string {
	switch d {
	case noRun:
		return "Two calls of the function work with the same object at the same time."
	case waitsFirst:
		return "The code does not wait for the other access before this one."
	}
	if d.open == nil {
		return "The called function makes the access, which has a condition."
	}
	if d.open.Call != nil {
		return outcome.Doubt(c.pass.Fset, d.open)
	}
	if field, ok := engine.NilField(d.open.Branch.Cond, d.open.Holds); ok {
		if key, ok := engine.ResolveFieldKey(field); ok {
			return fmt.Sprintf("The field %s can be nil when the goroutine runs.", key)
		}
	}
	return outcome.Doubt(c.pass.Fset, d.open)
}
