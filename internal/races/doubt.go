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
	if open, holds := c.outcomes.OpenCondition(instr, c.testsFirstUse(loc)); open != nil {
		d = &doubt{open, holds}
	}
	c.doubts[key] = d
	return d
}

// doubtOfSecond returns the doubt that one run does both a and b, which start a goroutine in the same function, or nil.
func (c *checker) doubtOfSecond(a, b ssa.Instruction) *doubt {
	if engine.MayPrecede(b, a, nil) && !engine.Dominates(a, b) {
		a, b = b, a
	}
	return c.doubtAfter(a, b, engine.Location{})
}

// doubtAfter returns the doubt about the run of instr after start, in the function of start, or nil. A run that gets to
// start already has the results of the conditions around start. instr leads to an access of the memory at loc.
func (c *checker) doubtAfter(start, instr ssa.Instruction, loc engine.Location) *doubt {
	if c.outcomes == nil {
		return nil
	}
	known := make(map[*ssa.If]bool)
	engine.Conditions(start, func(branch *ssa.If, holds bool) { known[branch] = holds })
	firstUse := c.testsFirstUse(loc)
	open, holds := c.outcomes.OpenCondition(instr, func(branch *ssa.If, holds bool) bool {
		before, ok := known[branch]
		return ok && before == holds || firstUse(branch, holds)
	})
	if open == nil {
		return nil
	}
	return &doubt{open, holds}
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
