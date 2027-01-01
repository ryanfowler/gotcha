package races

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// hasCleanup reports whether the test of s can run code after it returns that possibly waits for a signal of release: a function that the
// test, or a function that gets the test, gives to Cleanup.
func (c *checker) hasCleanup(s *summary, release channel) bool {
	t := engine.Location{Root: s.fn.Params[0]}
	search := &cleanupSearch{c: c, s: s, release: release, seen: make(map[ssa.Value]bool)}
	return engine.AnyInstr(s.fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if _, isGo := instr.(*ssa.Go); !ok || isGo {
			return false
		}
		m, _ := testMethod(call)
		if m == nil {
			m, _ = testMethodValue(call.Common().Value)
		}
		if m != nil {
			return m.Name() == "Cleanup" && search.waits(call)
		}
		for i, arg := range call.Common().Args {
			if l, ok := c.locator().Locate(arg); ok && l.Same(t) && search.passed(call, i) {
				return true
			}
		}
		return false
	})
}

// cleanupSearch follows a test through the functions that get it. Each method reports true if it finds a cleanup that possibly waits for a
// signal of release, or a use of the test that it cannot follow.
type cleanupSearch struct {
	c       *checker
	s       *summary // of the test
	release channel
	seen    map[ssa.Value]bool
}

// waits examines a call of Cleanup.
func (f *cleanupSearch) waits(call ssa.CallInstruction) bool {
	args := call.Common().Args
	cb, ok := f.c.resolve(args[len(args)-1], nil)
	return !ok || f.c.orders.function(cb.fn).acquire&f.release != 0
}

// passed examines the function that gets the test as the argument i of the call.
func (f *cleanupSearch) passed(call ssa.CallInstruction, i int) bool {
	callee := f.c.callee(call)
	if callee == nil || len(callee.Blocks) == 0 || len(callee.Params) != len(call.Common().Args) {
		return true
	}
	return f.held(callee.Params[i])
}

// held examines the uses of v, which is the test, an interface that contains it, or the address of a variable that holds one of them.
func (f *cleanupSearch) held(v ssa.Value) bool {
	if f.seen[v] {
		return false
	}
	f.seen[v] = true
	return slices.ContainsFunc(*v.Referrers(), func(instr ssa.Instruction) bool { return f.used(v, instr) })
}

// used examines one use of v; see held.
func (f *cleanupSearch) used(v ssa.Value, instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Go, *ssa.BinOp, *ssa.DebugRef:
		return false // the end of the test does not wait for a cleanup that a goroutine adds
	case *ssa.UnOp, *ssa.FieldAddr, *ssa.Phi, *ssa.MakeInterface, *ssa.ChangeInterface:
		return f.held(x.(ssa.Value)) // most methods of T come from an embedded struct
	case *ssa.Store:
		if x.Addr == v {
			return false
		}
		variable, ok := x.Addr.(*ssa.Alloc)
		return !ok || f.held(variable)
	case *ssa.MakeClosure:
		if m, _ := testMethodValue(x); m != nil {
			return m.Name() == "Cleanup"
		}
		fn := x.Fn.(*ssa.Function)
		if slices.ContainsFunc(f.s.spawns, func(g spawn) bool { return g.body == fn }) {
			return false
		}
		for i, bound := range x.Bindings {
			if bound == v && f.held(fn.FreeVars[i]) {
				return true
			}
		}
		return false
	case ssa.CallInstruction:
		return f.called(v, x)
	}
	return true
}

// called examines a call that has v as its receiver or as an argument.
func (f *cleanupSearch) called(v ssa.Value, call ssa.CallInstruction) bool {
	m, _ := testMethod(call)
	if common := call.Common(); m == nil && common.IsInvoke() && common.Value == v {
		m = common.Method // the code has its own interface for a test
	}
	if m != nil {
		return m.Name() == "Cleanup" && f.waits(call)
	}
	for i, arg := range call.Common().Args {
		if arg == v && f.passed(call, i) {
			return true
		}
	}
	return false
}
