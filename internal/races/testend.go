package races

import (
	"cmp"
	"fmt"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkTestFatal reports goroutines that call Fatal, Fatalf, FailNow, Skip,
// Skipf, or SkipNow on the enclosing test's *testing.T or *testing.B.
func (c *checker) checkTestFatal(s *summary) {
	if !c.cfg.enabled(report.RuleTestFatal) {
		return
	}
	var test engine.Location
	if c.isTestBody(s.fn) || c.isSynctestBody(s.fn) {
		test = engine.Location{Root: s.fn.Params[0]}
	} else if loc, ok := c.testCleanupTarget(s.fn); ok {
		test = loc
	} else {
		return
	}
	for _, g := range s.spawns {
		for _, x := range g.accesses {
			if x.use != useTestFatal || !x.loc.Same(test) {
				continue
			}
			startLabel := "goroutine starts"
			if g.how == byRunParallel {
				startLabel = "b.RunParallel starts goroutines"
			} else if g.how == byParallelSubtest {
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

// directTestFatalAccess returns a useTestFatal access for a direct goroutine
// spawn of a fatal testing method (`go t.Fatal(...)`, `go t.FailNow()`,
// `wg.Go(t.FailNow)`, `f := t.FailNow; go f()`).
func (c *checker) directTestFatalAccess(call ssa.CallInstruction, value ssa.Value, enter signals) (access, bool) {
	if !c.cfg.enabled(report.RuleTestFatal) {
		return access{}, false
	}
	if goInstr, isGo := call.(*ssa.Go); isGo {
		m, recv := testMethod(goInstr)
		if m == nil {
			m, recv = customTestMethod(goInstr)
		}
		if m != nil && isFatalTestMethodName(m.Name()) {
			if l, ok := c.locator().Locate(recv); ok {
				return access{at: call, pos: call.Pos(), loc: l, use: useTestFatal, enter: enter}, true
			}
		}
	}
	v := value
	if load, ok := v.(*ssa.UnOp); ok && isLoad(load) {
		if sole, ok := engine.SoleValue(load.X); ok {
			v = sole
		}
	}
	mc, ok := v.(*ssa.MakeClosure)
	if !ok || len(mc.Bindings) == 0 {
		return access{}, false
	}
	fn, ok := mc.Fn.(*ssa.Function)
	if !ok || !strings.HasPrefix(fn.Synthetic, "bound method") {
		return access{}, false
	}
	m, ok := fn.Object().(*types.Func)
	if !ok || m.Pkg() == nil || m.Pkg().Path() != "testing" || !isFatalTestMethodName(m.Name()) {
		return access{}, false
	}
	recv := mc.Bindings[0]
	if f, ok := recv.(*ssa.FieldAddr); ok {
		recv = f.X
	}
	l, ok := c.locator().Locate(recv)
	if !ok {
		return access{}, false
	}
	return access{at: call, pos: call.Pos(), loc: l, use: useTestFatal, enter: enter}, true
}

// checkTestEnd reports the goroutines of a test that can use the test
// after it ends. Such a use panics, and can stop another test.
func (c *checker) checkTestEnd(s *summary) {
	if !c.isTestBody(s.fn) {
		return
	}
	test := engine.Location{Root: s.fn.Params[0]}
	for _, g := range s.spawns {
		if !g.how.besideParent() {
			continue
		}
		for _, x := range g.accesses {
			// A use under a condition, such as an error report, or after
			// a wait, can be one that does not happen late.
			if (x.use != useTest && x.use != useTestFatal) || !x.loc.Same(test) || x.maybe || !x.enter.has(byAny) {
				continue
			}
			late := slices.DeleteFunc(s.returns(), func(ret *ssa.Return) bool { return !s.reaches(g.at, ret, x.release, nil, c.hearing(s, g)) })
			if !g.leaves.has(x.release) || len(late) == 0 {
				continue
			}
			if x.release != 0 && c.hasCleanup(s.fn, x.release) {
				continue
			}
			start := c.doubtOf(g.steps(x.loc))
			if start == neverRuns {
				continue
			}
			evidence := []report.Evidence{{Pos: g.pos, Label: "goroutine starts"}}
			f := c.emit(s.fn, report.RuleTestEnd, x.pos, x.loc.String(), fmt.Sprintf("%s is used after the test can end", x.loc), fmt.Sprintf(
				"%s is used in the goroutine that starts at %s, and the test can end before that; the use can then panic",
				x.loc, c.at(g.pos)), addAccess(evidence, x, "in the goroutine"))
			for _, d := range []*doubt{start, c.doubtOfEnd(g.at, late)} {
				if f != nil && d != nil {
					f.Assume(d.text(c))
				}
			}
			break
		}
	}
}

// doubtOfEnd returns the doubt that a run gets from start to one of the return statements, or nil. There is at least one.
func (c *checker) doubtOfEnd(start ssa.Instruction, returns []*ssa.Return) *doubt {
	var first *doubt
	for _, ret := range returns {
		d, found := c.doubtOfWay(start, ret, nil)
		if found && d == nil {
			return nil
		}
		first = cmp.Or(first, d)
	}
	return cmp.Or(first, noRun)
}
