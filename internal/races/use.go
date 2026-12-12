package races

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/goguard/internal/engine"
)

// use is the kind of object that an access uses. Two accesses can only
// race if they have the same kind.
type use uint8

const (
	// useMemory is a load or a store.
	useMemory use = iota
	// useChannel is a send (a read) or a close (a write). The two must be
	// ordered: a send on a closed channel panics.
	useChannel
	// useTest is a call such as t.Log (a read). The end of the test is the
	// write: such a call panics after it.
	useTest
)

func (a access) verb() string {
	switch {
	case a.use == useTest:
		return "used"
	case a.use == useChannel && a.write:
		return "closed"
	case a.use == useChannel:
		return "sent to"
	}
	verb := "read"
	if a.write {
		verb = "written"
	}
	if a.atomic {
		verb += " atomically"
	}
	return verb
}

// channelUses returns the sends and the closes of an instruction.
func (c *checker) channelUses(instr ssa.Instruction) []access {
	var out []access
	add := func(ch ssa.Value, closes bool) {
		if l, ok := c.locator().Locate(ch); ok {
			a := access{at: instr, pos: instr.Pos(), loc: l, use: useChannel, write: closes}
			if !closes {
				a.release = bySignal // the receiver can continue
			}
			out = append(out, a)
		}
	}
	switch x := instr.(type) {
	case *ssa.Send:
		add(x.Chan, false)
	case *ssa.Select:
		for _, st := range x.States {
			if st.Dir == types.SendOnly {
				add(st.Chan, false)
				if n := len(out); n > 0 && st.Pos.IsValid() {
					out[n-1].pos = st.Pos
				}
			}
		}
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" {
			add(x.Call.Args[0], true)
		}
	case *ssa.Defer:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" {
			add(x.Call.Args[0], true)
		}
	}
	return out
}

// testUse returns the use of a *testing.T, *testing.B, testing.TB, or custom
// TestingT interface (resolved via VTA to package testing) that a call such
// as t.Log makes. The call panics if the test has ended.
func (c *checker) testUse(instr ssa.Instruction) (access, bool) {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return access{}, false
	}
	m, recv := testMethod(call)
	if m == nil {
		m, recv = c.customTestMethod(call)
	}
	if m == nil {
		return access{}, false
	}
	switch m.Name() {
	case "Log", "Logf", "Error", "Errorf", "Fail", "FailNow", "Fatal", "Fatalf":
	default:
		return access{}, false
	}
	l, ok := c.locator().Locate(recv)
	return access{at: instr, pos: instr.Pos(), loc: l, use: useTest}, ok
}

// customTestMethod recognizes an interface call (e.g. a custom TestingT
// logger interface) with a testing.TB log/error/fatal method name. checkTestEnd
// only reports a finding when the receiver traces back to the test's *testing.T
// or *testing.B parameter.
func (c *checker) customTestMethod(call *ssa.Call) (*types.Func, ssa.Value) {
	if !call.Call.IsInvoke() || call.Call.Method == nil {
		return nil, nil
	}
	switch call.Call.Method.Name() {
	case "Log", "Logf", "Error", "Errorf", "Fail", "FailNow", "Fatal", "Fatalf":
		return call.Call.Method, call.Call.Value
	}
	return nil, nil
}

// testMethod returns the method of package testing that a call runs, and
// the *testing.T or the interface that the code calls it on.
func testMethod(call *ssa.Call) (*types.Func, ssa.Value) {
	common := &call.Call
	m, recv := common.Method, common.Value
	if callee := common.StaticCallee(); callee != nil {
		if callee.Signature.Recv() == nil || len(common.Args) == 0 {
			return nil, nil
		}
		m, _ = callee.Object().(*types.Func)
		recv = common.Args[0]
		// Most methods of T come from an embedded struct.
		if f, ok := recv.(*ssa.FieldAddr); ok {
			recv = f.X
		}
	}
	if m == nil || m.Pkg() == nil || m.Pkg().Path() != "testing" {
		return nil, nil
	}
	return m, recv
}

// isTestBody reports whether a test ends when fn returns: fn is a test or
// benchmark function, or the function of a subtest.
func (c *checker) isTestBody(fn *ssa.Function) bool {
	if len(fn.Params) != 1 {
		return false
	}
	ptr, ok := fn.Params[0].Type().(*types.Pointer)
	if !ok || !(isNamed(ptr.Elem(), "testing", "T") || isNamed(ptr.Elem(), "testing", "B")) {
		return false
	}
	if fn.Parent() == nil {
		return strings.HasPrefix(fn.Name(), "Test") || strings.HasPrefix(fn.Name(), "Benchmark")
	}
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || len(call.Call.Args) != 3 {
				continue
			}
			if m, _ := testMethod(call); m != nil && m.Name() == "Run" && functionValue(call.Call.Args[2]) == fn {
				return true
			}
		}
	}
	return false
}

// hasCleanup reports whether the test fn can run code after it returns
// that this check does not see: a function that it gives to t.Cleanup,
// directly or in a function that gets t.
func (c *checker) hasCleanup(fn *ssa.Function) bool {
	t := engine.Location{Root: fn.Params[0]}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if m, _ := testMethod(call); m != nil {
				if m.Name() == "Cleanup" {
					return true
				}
				continue
			}
			for _, arg := range call.Call.Args {
				if l, ok := c.locator().Locate(arg); ok && l.Same(t) {
					return true
				}
			}
		}
	}
	return false
}
