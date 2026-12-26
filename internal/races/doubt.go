package races

import (
	"fmt"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/outcome"
)

// doubt is a reason why possibly no run makes an access: the access needs the result holds of the condition of open. See
// package outcome. If open is nil, a function of another package makes the access under a condition.
type doubt struct {
	open  *ssa.If
	holds bool
}

// doubtKey selects a known answer of doubtAt: the block of the instruction, and the path of the memory.
type doubtKey struct {
	block *ssa.BasicBlock
	path  string
}

// doubtAt returns the doubt about the run of instr in its function, or nil. instr leads to an access of the memory at loc.
func (c *checker) doubtAt(instr ssa.Instruction, loc engine.Location) *doubt {
	if c.outcomes == nil || instr.Block() == nil {
		return nil
	}
	key := doubtKey{instr.Block(), loc.Path}
	if known, ok := c.doubts[key]; ok {
		return known
	}
	var d *doubt
	if open, holds, _ := c.outcomes.WayTo(nil, instr, c.testsFirstUse(loc)); open != nil {
		d = &doubt{open, holds}
	}
	c.doubts[key] = d
	return d
}

// noRun is the doubt about two steps that no run of the function does together. Two runs with the same object can do them.
var noRun = &doubt{}

// doubtOfSteps returns the doubt that a run of the function does start and then other, or nil. If anyOrder is true, or if
// other is a defer statement, other can also be the first step. other leads to an access of the memory at loc.
func (c *checker) doubtOfSteps(start, other ssa.Instruction, anyOrder bool, loc engine.Location) *doubt {
	if c.outcomes == nil {
		return nil
	}
	firstUse := c.testsFirstUse(loc)
	open, holds, found := c.outcomes.WayTo(start, other, firstUse)
	if _, isDefer := other.(*ssa.Defer); !found && (anyOrder || isDefer) {
		open, holds, found = c.outcomes.WayTo(other, start, firstUse)
	}
	switch {
	case !found:
		return noRun
	case open == nil:
		return nil
	}
	return &doubt{open, holds}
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
// use of a value. The memory has this value at first.
func (c *checker) testsFirstUse(loc engine.Location) func(branch *ssa.If, holds bool) bool {
	return func(branch *ssa.If, holds bool) bool {
		field, ok := engine.NilField(branch.Cond, holds)
		if !ok {
			return false
		}
		// The caller can know a longer path to the same memory.
		tested, ok := c.locator().Locate(field)
		return ok && strings.HasSuffix(loc.Path, tested.Path)
	}
}

// text returns the assumption of a finding that needs the access.
func (d *doubt) text(c *checker) string {
	if d == noRun {
		return "Two calls of the function work with the same object at the same time."
	}
	if d.open == nil {
		return "The called function makes the access, which has a condition."
	}
	if field, ok := engine.NilField(d.open.Cond, d.holds); ok {
		if key, ok := engine.ResolveFieldKey(field); ok {
			return fmt.Sprintf("The field %s can be nil when the goroutine runs.", key)
		}
	}
	return outcome.Doubt(c.pass.Fset, d.open, d.holds)
}
