package races

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// runsAfterReturn reports whether code of the test fn possibly waits for a signal of release after fn returns, and before the test ends:
// a function that the code gives to Cleanup, or a parallel subtest, which the test waits for.
//
// The search does not examine the code of other goroutines. The test ends without their cleanups, unless it waits until they exist. The
// order of the signals shows such a wait.
func (c *checker) runsAfterReturn(fn *ssa.Function, release channel) bool {
	return c.searchTest(fn.Params[0], map[string]func(ssa.Value) bool{
		"Cleanup": func(function ssa.Value) bool {
			cb, ok := c.resolve(function, nil)
			return !ok || c.orders.function(cb.fn).acquire&release != 0
		},
		"Run": func(function ssa.Value) bool {
			cb, ok := c.resolve(function, nil)
			return !ok || c.subtestWaits(cb.fn, release) && c.mayBeParallel(cb.fn)
		},
	})
}

// subtestWaits reports whether the subtest fn possibly waits for a signal of release. Of the methods of a test, only those that get a
// function can do this: Parallel waits for the end of the function of the parent, and Log for an internal lock.
func (c *checker) subtestWaits(fn *ssa.Function, release channel) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if call, ok := instr.(*ssa.Call); ok {
			if m, _ := testMethod(call); m != nil && m.Name() != "Cleanup" && m.Name() != "Run" {
				return false
			}
		}
		return c.orders.of(instr).acquire&release != 0
	})
}

// mayBeParallel reports whether the subtest fn possibly calls Parallel.
func (c *checker) mayBeParallel(fn *ssa.Function) bool {
	return len(fn.Blocks) == 0 || len(fn.Params) == 0 || c.searchTest(fn.Params[len(fn.Params)-1], map[string]func(ssa.Value) bool{
		"Parallel": func(ssa.Value) bool { return true },
	})
}

// searchTest follows the test t through the code that gets it. It reports whether a function of finds accepts a call of the method with its
// name, or whether the code uses t in a way that the search cannot follow, such as a field that holds t. The functions get the last argument
// of the call, or nil.
func (c *checker) searchTest(t ssa.Value, finds map[string]func(ssa.Value) bool) bool {
	return (&testSearch{c: c, finds: finds, seen: make(map[ssa.Value]bool)}).held(t)
}

// testSearch is the state of searchTest. Each method reports true if the search is successful.
type testSearch struct {
	c     *checker
	finds map[string]func(ssa.Value) bool
	// method is the name of the method if the search follows a method value, or "" if it follows the test.
	method string
	seen   map[ssa.Value]bool
}

// accepts examines a call of the method with the name.
func (f *testSearch) accepts(name string, call ssa.CallInstruction) bool {
	find := f.finds[name]
	if find == nil {
		return false
	}
	var last ssa.Value
	if args := call.Common().Args; len(args) > 0 {
		last = args[len(args)-1]
	}
	return find(last)
}

// passed examines the function that gets the test as the argument i of the call.
func (f *testSearch) passed(call ssa.CallInstruction, i int) bool {
	callee := f.c.callee(call)
	if callee == nil || len(callee.Blocks) == 0 || len(callee.Params) != len(call.Common().Args) {
		return true
	}
	return f.held(callee.Params[i])
}

// held examines the uses of v, which is the test, an interface that contains it, its method value, or the address of a variable that
// holds one of them.
func (f *testSearch) held(v ssa.Value) bool {
	if f.seen[v] {
		return false
	}
	f.seen[v] = true
	return slices.ContainsFunc(*v.Referrers(), func(instr ssa.Instruction) bool { return f.used(v, instr) })
}

// used examines one use of v; see held.
func (f *testSearch) used(v ssa.Value, instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Go, *ssa.BinOp, *ssa.DebugRef:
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
			value := *f
			value.method = m.Name()
			return f.finds[m.Name()] != nil && value.held(x)
		}
		fn := x.Fn.(*ssa.Function)
		if f.c.onlyInGoroutine(x) {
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

// called examines a call that has v as its function, its receiver, or an argument.
func (f *testSearch) called(v ssa.Value, call ssa.CallInstruction) bool {
	if common := call.Common(); common.Value == v && !common.IsInvoke() {
		return f.accepts(f.method, call) // v is a method value
	}
	m, _ := testMethod(call)
	if common := call.Common(); m == nil && common.IsInvoke() && common.Value == v {
		m = common.Method // the code has its own interface for a test
	}
	if m != nil {
		return f.accepts(m.Name(), call)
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
