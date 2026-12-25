package races

import (
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func isGoStatement(call ssa.CallInstruction) bool {
	_, ok := call.(*ssa.Go)
	return ok
}

// groupFunc returns the function that a call of WaitGroup.Go,
// errgroup.Group.Go, or singleflight.Group.DoChan runs in a new goroutine.
// It fails for a group that runs one goroutine at a time.
func groupFunc(call *ssa.Call) (ssa.Value, bool) {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil, false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Pkg() == nil {
		return nil, false
	}
	switch {
	case len(call.Call.Args) == 2 && m.Name() == "Go" && m.Pkg().Path() == "sync" && engine.RecvName(m) == "WaitGroup":
		return call.Call.Args[1], true
	case len(call.Call.Args) == 2 && (m.Name() == "Go" || m.Name() == "TryGo") && isGroupMethod(m) && !hasLimitOne(call.Parent()):
		return call.Call.Args[1], true
	case len(call.Call.Args) == 3 && m.Name() == "DoChan" && m.Pkg().Path() == "golang.org/x/sync/singleflight" && engine.RecvName(m) == "Group":
		return call.Call.Args[2], true
	}
	return nil, false
}

// runParallelFunc returns the callback of a (*testing.B).RunParallel call.
func runParallelFunc(call *ssa.Call) (ssa.Value, bool) {
	if len(call.Call.Args) != 2 {
		return nil, false
	}
	m, _ := testMethod(call)
	if m == nil || m.Name() != "RunParallel" {
		return nil, false
	}
	return call.Call.Args[1], true
}

// parallelSubtestFunc returns the callback of a t.Run(name, fn) call whose
// callback unconditionally calls t.Parallel().
func (c *checker) parallelSubtestFunc(call *ssa.Call) (ssa.Value, bool) {
	if len(call.Call.Args) != 3 {
		return nil, false
	}
	m, _ := testMethod(call)
	if m == nil || m.Name() != "Run" {
		return nil, false
	}
	fn := functionValue(call.Call.Args[2])
	if fn == nil || !c.isLocal(fn) || c.unconditionalParallelCall(fn) == nil {
		return nil, false
	}
	return call.Call.Args[2], true
}

// unconditionalParallelCall returns the t.Parallel() call in a t.Run callback
// if it runs unconditionally on the subtest's own *testing.T parameter on
// every returning path (not inside an if or a loop).
func (c *checker) unconditionalParallelCall(fn *ssa.Function) *ssa.Call {
	if fn == nil || len(fn.Params) != 1 || len(fn.Blocks) == 0 {
		return nil
	}
	f := c.flow(fn)
	if f == nil {
		return nil
	}
	rets := f.returns()
	if len(rets) == 0 {
		return nil
	}
	tParam := fn.Params[0]
	isSubtestT := func(v ssa.Value) bool {
		if v == tParam {
			return true
		}
		if load, ok := v.(*ssa.UnOp); ok && isLoad(load) {
			if val, ok := engine.SoleValue(load.X); ok && val == tParam {
				return true
			}
		}
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			m, recv := testMethod(call)
			if m == nil || m.Name() != "Parallel" || !isSubtestT(recv) {
				continue
			}
			if hasGuards(call) {
				continue
			}
			domAll := true
			for _, ret := range rets {
				if !engine.Dominates(call, ret) {
					domAll = false
					break
				}
			}
			if domAll {
				return call
			}
		}
	}
	return nil
}

// hasLimitOne reports whether fn limits an errgroup.Group to one
// goroutine at a time.
func hasLimitOne(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || call.Call.StaticCallee() == nil || len(call.Call.Args) != 2 {
				continue
			}
			m, ok := call.Call.StaticCallee().Object().(*types.Func)
			if !ok || !isGroupMethod(m) || m.Name() != "SetLimit" {
				continue
			}
			k, ok := call.Call.Args[1].(*ssa.Const)
			if ok && k.Value != nil && constant.Compare(k.Value, token.EQL, constant.MakeInt64(1)) {
				return true
			}
		}
	}
	return false
}
