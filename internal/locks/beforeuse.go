package locks

import (
	"go/token"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// beforeUse reports whether the instruction at writes to an object that other
// code seldom uses already: the function makes the object, or it is a method that
// completes a new object. Such a write does not show which lock protects the
// data.
func beforeUse(addr ssa.Value, at ssa.Instruction) bool {
	fn := engine.Frame(at.Parent())
	if fn.Signature.Recv() != nil {
		switch strings.ToLower(fn.Name()) {
		case "init", "initialize", "setup":
			return noGoBefore(at, nil)
		}
	}
	return completes(addr, at)
}

// isBeforeUseOutlier reports whether an unlocked-access-outlier candidate is an
// initialization-phase access on a freshly constructed object or on the
// receiver of a non-concurrent Init/Initialize/Setup method before any
// goroutine launch or release of the inferred guard.
func (r *runner) isBeforeUseOutlier(a *access, g guardID) bool {
	if r.releaseBefore(a, g) != nil {
		return false
	}
	if completes(a.touch.Addr, a.touch.At()) {
		return true
	}
	fn := a.touch.Fn
	if fn == nil || fn.Parent() != nil || fn.Signature.Recv() == nil || len(r.sched.starts[fn]) > 0 {
		return false
	}
	if !a.touch.BaseOK || a.touch.Base.IsGlobal() || a.touch.Base.ParamIdx != 0 {
		return false
	}
	if r.guardAllocatedForAccess(a, g) {
		return true
	}
	switch strings.ToLower(fn.Name()) {
	case "init", "initialize", "setup":
	default:
		return false
	}
	return noGoBefore(a.touch.At(), nil)
}

// guardAllocatedForAccess reports whether fn allocates the pointer mutex guard
// g (e.g. `s.mu = new(sync.Mutex)` or `&sync.Mutex{}`) on the receiver before
// any publication or goroutine launch:
//   - a.touch precedes `s.mu = new(sync.Mutex)` in the same basic block; or
//   - `s.mu = new(sync.Mutex)` dominates a.touch.
//
// In both cases, no goroutine launch and no escape of the receiver (via go,
// channel send, store to non-local memory, or non-builtin call, including
// across loop back-edges) may precede a.touch.
func (r *runner) guardAllocatedForAccess(a *access, g guardID) bool {
	if g.global || strings.HasPrefix(g.name, "^") || strings.Contains(g.name, ".") {
		return false
	}
	fn := a.touch.Fn
	if a.touch.Addr == nil || len(fn.Params) == 0 || !sameAddrExpr(a.touch.Addr.X, fn.Params[0]) {
		return false
	}
	at := a.touch.At()
	if !noGoBefore(at, nil) {
		return false
	}
	escapes := engine.CallEscapes(fn.Params[0], func(call *ssa.Call, _ int) bool {
		_, isBuiltin := call.Call.Value.(*ssa.Builtin)
		return !isBuiltin
	})
	for _, esc := range escapes {
		if engine.MayPrecede(esc, at, nil) {
			return false
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			st, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			fa, ok := st.Addr.(*ssa.FieldAddr)
			if !ok || !sameAddrExpr(fa.X, fn.Params[0]) {
				continue
			}
			fv, ok := engine.FieldVar(fa)
			if !ok || fv.Name() != g.name {
				continue
			}
			alloc, ok := st.Val.(*ssa.Alloc)
			if !ok || alloc.Parent() != fn {
				continue
			}
			if (st.Block() == at.Block() && engine.Dominates(at, st)) || engine.Dominates(st, at) {
				return true
			}
		}
	}
	return false
}

// wgWaitDominates reports whether a call to (*sync.WaitGroup).Wait on a
// WaitGroup field of the exact same SSA struct value dominates a.touch.At(),
// where fn itself adds work to that WaitGroup before waiting, every direct go
// statement in fn preceding Wait calls WaitGroup.Done, and no goroutine launch,
// spawning helper call, Add/Go on the same WaitGroup, or release of guard g
// occurs between Wait and a.touch.At().
func (r *runner) wgWaitDominates(a *access, g guardID) bool {
	fn := a.touch.Fn
	if fn == nil || a.touch.Addr == nil {
		return false
	}
	at := a.touch.At()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || call.Call.IsInvoke() {
				continue
			}
			callee := call.Call.StaticCallee()
			if callee == nil || !isWaitGroupMethod(callee, "Wait") || len(call.Call.Args) != 1 {
				continue
			}
			if !engine.Dominates(call, at) {
				continue
			}
			wgFA := waitGroupFieldAddr(call.Call.Args[0])
			if wgFA == nil || unwrapSoleLocal(wgFA.X) != unwrapSoleLocal(a.touch.Addr.X) {
				continue
			}
			if !r.wgCoordinatedInFunc(fn, call, wgFA) {
				continue
			}
			if r.spawnOrReleaseBetween(fn, call, wgFA, a, g) {
				continue
			}
			return true
		}
	}
	return false
}

func isWaitGroupMethod(callee *ssa.Function, name string) bool {
	if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg == nil ||
		callee.Pkg.Pkg.Path() != "sync" || callee.Name() != name {
		return false
	}
	recv := callee.Signature.Recv()
	return recv != nil && strings.HasSuffix(recv.Type().String(), "sync.WaitGroup")
}

func waitGroupFieldAddr(v ssa.Value) *ssa.FieldAddr {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	fa, _ := v.(*ssa.FieldAddr)
	return fa
}

func unwrapSoleLocal(v ssa.Value) ssa.Value {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if sv, ok := engine.SoleValue(load.X); ok {
			return sv
		}
	}
	return v
}

func sameWaitGroupField(v ssa.Value, target *ssa.FieldAddr) bool {
	fa := waitGroupFieldAddr(v)
	return fa != nil && unwrapSoleLocal(fa.X) == unwrapSoleLocal(target.X) && fa.Field == target.Field
}

// wgCoordinatedInFunc verifies that fn adds work to wgFA before waitCall, and
// that every direct go statement in fn preceding waitCall actually calls Done
// on a WaitGroup (rejecting unrelated background goroutines such as
// `go c.SetErr(nil); c.wg.Wait()`).
func (r *runner) wgCoordinatedInFunc(fn *ssa.Function, waitCall ssa.Instruction, wgFA *ssa.FieldAddr) bool {
	hasAdd := false
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Call:
				if x.Call.IsInvoke() || len(x.Call.Args) == 0 {
					continue
				}
				callee := x.Call.StaticCallee()
				if (isWaitGroupMethod(callee, "Add") || isWaitGroupMethod(callee, "Go")) &&
					sameWaitGroupField(x.Call.Args[0], wgFA) && engine.MayPrecede(x, waitCall, nil) {
					hasAdd = true
				}
			case *ssa.Go:
				if !engine.MayPrecede(x, waitCall, nil) {
					continue
				}
				if !goCallsWaitGroupDone(x) {
					return false
				}
			}
		}
	}
	return hasAdd
}

func goCallsWaitGroupDone(g *ssa.Go) bool {
	var fn *ssa.Function
	switch v := g.Call.Value.(type) {
	case *ssa.Function:
		fn = v
	case *ssa.MakeClosure:
		fn, _ = v.Fn.(*ssa.Function)
	}
	if fn == nil || len(fn.Blocks) == 0 {
		return false
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if ci, ok := instr.(ssa.CallInstruction); ok {
				if isWaitGroupMethod(ci.Common().StaticCallee(), "Done") {
					return true
				}
			}
		}
	}
	return false
}

func (r *runner) spawnOrReleaseBetween(fn *ssa.Function, waitCall ssa.Instruction, wgFA *ssa.FieldAddr, a *access, g guardID) bool {
	at := a.touch.At()
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if instr == waitCall || instr == at {
				continue
			}
			switch x := instr.(type) {
			case *ssa.Go:
				if engine.MayPrecede(waitCall, x, nil) && engine.MayPrecede(x, at, waitCall) {
					return true
				}
			case *ssa.Call:
				if !engine.MayPrecede(waitCall, x, nil) || !engine.MayPrecede(x, at, waitCall) {
					continue
				}
				if _, isBuiltin := x.Call.Value.(*ssa.Builtin); isBuiltin || lockset.IsLockOp(&x.Call) {
					continue
				}
				callee := staticCalleeOrigin(&x.Call)
				if callee == nil {
					return true
				}
				if isWaitGroupMethod(callee, "Add") || isWaitGroupMethod(callee, "Go") {
					if len(x.Call.Args) > 0 && sameWaitGroupField(x.Call.Args[0], wgFA) {
						return true
					}
					continue
				}
				if callee.Pkg != nil && callee.Pkg.Pkg == r.pass.Pkg {
					if r.localFuncMaySpawn(callee, nil) {
						return true
					}
					if !g.global && !strings.HasPrefix(g.name, "^") && len(x.Call.Args) > 0 &&
						unwrapSoleLocal(x.Call.Args[0]) == unwrapSoleLocal(a.touch.Addr.X) &&
						r.calleeAcquiresAndReleases(callee, g.name) {
						return true
					}
				} else if r.waits.CanWait(x) {
					return true
				}
			}
		}
	}
	for _, rel := range r.releases[fn] {
		if rel.At != nil && engine.MayPrecede(waitCall, rel.At, nil) && engine.MayPrecede(rel.At, at, waitCall) {
			if k, ok := guardOf(a.touch, rel.Key); ok && k == g {
				return true
			}
		}
	}
	return false
}

func noGoBefore(at, stop ssa.Instruction) bool {
	for _, b := range at.Parent().Blocks {
		for _, instr := range b.Instrs {
			if _, starts := instr.(*ssa.Go); starts && engine.MayPrecede(instr, at, stop) {
				return false
			}
		}
	}
	return true
}

// constructs reports whether the instruction at writes to an object that its
// function makes, and no goroutine that the function starts can run before. Other
// code can already refer to the object, but it seldom uses an object that is
// not complete.
func constructs(addr ssa.Value, at ssa.Instruction) bool {
	object, ok := engine.ObjectRoot(addr).(*ssa.Alloc)
	if !ok || object.Parent() != at.Parent() {
		return false
	}
	return noGoBefore(at, object)
}
