package races

import (
	"go/constant"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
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
	// useTestFatal is a goroutine-terminating test call (Fatal, Fatalf,
	// FailNow, Skip, Skipf, SkipNow) that must not be called from another
	// goroutine.
	useTestFatal
	// useWaitGroup is a sync.WaitGroup.Add (a write) or Wait (a read).
	// Calling Add inside a goroutine while Wait can run before it is a race.
	useWaitGroup
	// useWaitGroupDone is a sync.WaitGroup.Done (or Add with a negative delta).
	// Calling Add after the go statement while Done can run before it panics.
	useWaitGroupDone
	// useAppend is a write only when the destination has spare capacity.
	useAppend
	// useAppendAt already names the first element in a known backing array.
	useAppendAt
)

func (a access) verb() string {
	switch {
	case a.limit != nil:
		return a.limit.Verb
	case a.use == useTest:
		return "used"
	case a.use == useTestFatal:
		return "called Fatal/FailNow/Skip"
	case a.use == useWaitGroup && a.write:
		return "added to"
	case a.use == useWaitGroup:
		return "waited on"
	case a.use == useWaitGroupDone:
		return "marked done"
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

// waitGroupUse returns an access for (*sync.WaitGroup).Add (write) with a
// positive constant delta, (*sync.WaitGroup).Wait (read), or
// (*sync.WaitGroup).Done / Add(-k) (useWaitGroupDone).
func (c *checker) waitGroupUse(instr ssa.Instruction) (access, bool) {
	wantInGo := c.cfg.enabled(report.RuleWGAddInGoroutine)
	wantAfterGo := c.cfg.enabled(report.RuleWGAddAfterGo)
	if !wantInGo && !wantAfterGo {
		return access{}, false
	}
	ci, ok := instr.(ssa.CallInstruction)
	if !ok {
		return access{}, false
	}
	if _, isGo := instr.(*ssa.Go); isGo {
		return access{}, false
	}
	common := ci.Common()
	callee := common.StaticCallee()
	if callee == nil || len(common.Args) == 0 {
		return access{}, false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || !isWaitGroupMethod(m) {
		return access{}, false
	}
	u := useWaitGroup
	var isAdd bool
	switch m.Name() {
	case "Add":
		if len(common.Args) != 2 {
			return access{}, false
		}
		k, isConst := common.Args[1].(*ssa.Const)
		if !isConst || k.Value == nil {
			return access{}, false
		}
		n, exact := constant.Int64Val(k.Value)
		if !exact || n == 0 {
			return access{}, false
		}
		if n > 0 {
			isAdd = true
		} else {
			if !wantAfterGo {
				return access{}, false
			}
			u = useWaitGroupDone
		}
	case "Wait":
		if !wantInGo || len(common.Args) != 1 {
			return access{}, false
		}
	case "Done":
		if !wantAfterGo || len(common.Args) != 1 {
			return access{}, false
		}
		u = useWaitGroupDone
	default:
		return access{}, false
	}
	l, ok := c.locator().Locate(common.Args[0])
	if !ok {
		return access{}, false
	}
	return access{at: instr, pos: instr.Pos(), loc: l, use: u, write: isAdd}, true
}

// testUse returns the use of a *testing.T, *testing.B, testing.TB, or custom
// TestingT interface (resolved via VTA to package testing) that a call such
// as t.Log makes. The call panics if the test has ended.
func (c *checker) testUse(instr ssa.Instruction) (access, bool) {
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return access{}, false
	}
	if _, isGo := instr.(*ssa.Go); isGo {
		return access{}, false
	}
	m, recv := testMethod(call)
	if m == nil {
		m, recv = c.customTestMethod(call)
	}
	if m == nil {
		return access{}, false
	}
	u := useTest
	switch m.Name() {
	case "Log", "Logf", "Error", "Errorf", "Fail":
	case "FailNow", "Fatal", "Fatalf", "Skip", "Skipf", "SkipNow":
		u = useTestFatal
	default:
		return access{}, false
	}
	l, ok := c.locator().Locate(recv)
	return access{at: instr, pos: instr.Pos(), loc: l, use: u}, ok
}

// customTestMethod recognizes an interface call (e.g. a custom TestingT
// logger interface) with a testing.TB log/error/fatal method name. checkTestEnd
// and checkTestFatal only report a finding when the receiver traces back to
// the test's *testing.T or *testing.B parameter.
func (c *checker) customTestMethod(call ssa.CallInstruction) (*types.Func, ssa.Value) {
	common := call.Common()
	if !common.IsInvoke() || common.Method == nil {
		return nil, nil
	}
	switch common.Method.Name() {
	case "Log", "Logf", "Error", "Errorf", "Fail", "FailNow", "Fatal", "Fatalf", "Skip", "Skipf", "SkipNow":
		return common.Method, common.Value
	}
	return nil, nil
}

// testMethod returns the method of package testing that a call runs, and
// the *testing.T or the interface that the code calls it on.
func testMethod(call ssa.CallInstruction) (*types.Func, ssa.Value) {
	common := call.Common()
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
// benchmark function, a subtest, or a fuzz target callback.
func (c *checker) isTestBody(fn *ssa.Function) bool {
	if len(fn.Params) == 0 {
		return false
	}
	ptr, ok := fn.Params[0].Type().(*types.Pointer)
	if !ok || !(isNamed(ptr.Elem(), "testing", "T") || isNamed(ptr.Elem(), "testing", "B")) {
		return false
	}
	if fn.Parent() == nil {
		return len(fn.Params) == 1 && (strings.HasPrefix(fn.Name(), "Test") || strings.HasPrefix(fn.Name(), "Benchmark"))
	}
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if m, _ := testMethod(call); m != nil {
				switch m.Name() {
				case "Run":
					if len(fn.Params) == 1 && len(call.Call.Args) == 3 && functionValue(call.Call.Args[2]) == fn {
						return true
					}
				case "Fuzz":
					if len(call.Call.Args) == 2 {
						arg := call.Call.Args[1]
						if mi, ok := arg.(*ssa.MakeInterface); ok {
							arg = mi.X
						}
						if functionValue(arg) == fn {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// isSynctestBody reports whether fn is a callback passed to synctest.Test.
// synctest.Test waits for all bubble goroutines before returning, so it is
// checked for test-fatal-in-goroutine but not test-use-after-end.
func (c *checker) isSynctestBody(fn *ssa.Function) bool {
	if fn.Parent() == nil || len(fn.Params) != 1 {
		return false
	}
	ptr, ok := fn.Params[0].Type().(*types.Pointer)
	if !ok || !isNamed(ptr.Elem(), "testing", "T") {
		return false
	}
	for _, b := range fn.Parent().Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || len(call.Call.Args) != 2 {
				continue
			}
			if isSynctestTest(call) && functionValue(call.Call.Args[1]) == fn {
				return true
			}
		}
	}
	return false
}

func isSynctestTest(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return false
	}
	obj, ok := callee.Object().(*types.Func)
	return ok && obj.Pkg() != nil && obj.Pkg().Path() == "testing/synctest" && obj.Name() == "Test"
}

// testCleanupTarget returns the *testing.T / *testing.B FreeVar location if fn
// is a callback passed to (*testing.T/B/F).Cleanup in its parent function.
func (c *checker) testCleanupTarget(fn *ssa.Function) (engine.Location, bool) {
	parent := fn.Parent()
	if parent == nil || len(fn.Params) != 0 || len(fn.FreeVars) == 0 {
		return engine.Location{}, false
	}
	for _, b := range parent.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || len(call.Call.Args) != 2 {
				continue
			}
			m, recv := testMethod(call)
			if m == nil || m.Name() != "Cleanup" {
				continue
			}
			mc, ok := call.Call.Args[1].(*ssa.MakeClosure)
			if !ok || mc.Fn != fn {
				continue
			}
			recvLoc, ok := c.locator().Locate(recv)
			if !ok {
				continue
			}
			for i, bind := range mc.Bindings {
				if i >= len(fn.FreeVars) {
					break
				}
				bVal := bind
				if val, sole := engine.SoleValue(bVal); sole {
					bVal = val
				}
				if bl, ok := c.locator().Locate(bVal); ok && bl.Same(recvLoc) {
					fv := fn.FreeVars[i]
					if p1, ok := fv.Type().(*types.Pointer); ok {
						if _, ok := p1.Elem().(*types.Pointer); ok {
							return engine.Location{Root: fv, Path: "*"}, true
						}
					}
					return engine.Location{Root: fv}, true
				}
			}
		}
	}
	return engine.Location{}, false
}

func isFatalTestMethodName(name string) bool {
	switch name {
	case "FailNow", "Fatal", "Fatalf", "Skip", "Skipf", "SkipNow":
		return true
	}
	return false
}

// hasCleanup reports whether the test fn can run code after it returns
// that may wait on release: a function given to t.Cleanup whose order can
// acquire any channel in release, or a call that passes t to another function.
func (c *checker) hasCleanup(fn *ssa.Function, release channel) bool {
	t := engine.Location{Root: fn.Params[0]}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if m, _ := testMethod(call); m != nil {
				if m.Name() == "Cleanup" {
					if len(call.Call.Args) == 2 {
						if cb, ok := c.resolve(call.Call.Args[1], nil); ok && c.orders.function(cb.fn).acquire&release == 0 {
							continue
						}
					}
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
