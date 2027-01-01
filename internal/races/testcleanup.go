package races

import (
	"slices"

	"golang.org/x/tools/go/ssa"
)

// hasCleanup reports whether the test of s can run code after it returns that possibly waits for a signal of release: a function that the
// test, or other code that gets the test, gives to Cleanup.
func (c *checker) hasCleanup(s *summary, release channel) bool {
	inGoroutine := &cleanupSearch{c: c, s: s, release: release, seen: make(map[ssa.Value]bool)}
	inGoroutine.inGoroutine = inGoroutine
	search := &cleanupSearch{c: c, s: s, release: release, unknown: true, inGoroutine: inGoroutine, seen: make(map[ssa.Value]bool)}
	return search.held(s.fn.Params[0])
}

// cleanupSearch follows a test through the code that gets it. Each method reports true if it finds a cleanup that possibly waits for a
// signal of release.
type cleanupSearch struct {
	c       *checker
	s       *summary // of the test
	release channel
	// unknown is the answer for a use of the test that the search cannot follow, such as a field that holds the test.
	unknown bool
	// inGoroutine is the search for the code of other goroutines. They can add a cleanup before the test ends, and then tell the test. But
	// most of their unknown uses are assertions, so unknown is false there.
	inGoroutine *cleanupSearch
	seen        map[ssa.Value]bool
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
		return f.unknown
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
	case *ssa.BinOp, *ssa.DebugRef:
		return false
	case *ssa.UnOp, *ssa.FieldAddr, *ssa.Phi, *ssa.MakeInterface, *ssa.ChangeInterface:
		return f.held(x.(ssa.Value)) // most methods of T come from an embedded struct
	case *ssa.Store:
		if x.Addr == v {
			return false
		}
		if variable, ok := x.Addr.(*ssa.Alloc); ok {
			return f.held(variable)
		}
	case *ssa.MakeClosure:
		if m, _ := testMethodValue(x); m != nil {
			return m.Name() == "Cleanup"
		}
		fn := x.Fn.(*ssa.Function)
		if f.c.onlyInGoroutine(x) {
			f = f.inGoroutine
		}
		for i, bound := range x.Bindings {
			if bound == v && f.held(fn.FreeVars[i]) {
				return true
			}
		}
		return false
	case *ssa.Go:
		return f.inGoroutine.called(v, x)
	case ssa.CallInstruction:
		return f.called(v, x)
	}
	return f.unknown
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

// onlyInGoroutine reports whether only goroutines other than the one that makes the closure run it. A subtest does not count: it can prepare
// the test of its parent.
func (c *checker) onlyInGoroutine(closure *ssa.MakeClosure) bool {
	return !slices.ContainsFunc(*closure.Referrers(), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.Go:
			return x.Call.Value != closure // an argument can run in any place
		case *ssa.Call:
			if fn, ok := groupFunc(x); ok {
				return fn != closure
			}
			return c.afterFunc(x) == nil
		}
		return true
	})
}
