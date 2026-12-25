package locks

import (
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// isPoolPutReset reports whether a is an access on a value that is being
// reset right before being returned to a sync.Pool via (*sync.Pool).Put.
// Returning an object to a sync.Pool already requires exclusive ownership by
// the caller, so resetting its fields before Put does not race.
func (r *runner) isPoolPutReset(a *access) bool {
	if a.touch.Addr == nil {
		return false
	}
	fn := a.touch.Fn
	if fn == nil || fn.Parent() != nil {
		return false
	}
	// Case 1: a.touch.Fn itself calls (*sync.Pool).Put on the accessed object
	// after a (with no goroutine spawns in fn).
	if base := unwrapSoleLocal(a.touch.Addr.X); base != nil && hasPoolPutAfter(fn, a.touch.At(), base) {
		return true
	}
	// Case 2: a.touch.Fn is an unexported helper whose receiver (or param) is
	// the accessed object, has no goroutine spawns, has at least one known
	// caller in this package, does not escape as a function value, and every
	// caller passes that argument to (*sync.Pool).Put after the call.
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Exported() || fnHasGo(fn) {
		return false
	}
	base := unwrapSoleLocal(a.touch.Addr.X)
	paramIdx := -1
	for i, p := range fn.Params {
		if p == base {
			paramIdx = i
			break
		}
	}
	if paramIdx < 0 {
		return false
	}
	if fnEscapesInPkg(r.locks.Funcs, fn) {
		return false
	}
	callers := 0
	for _, fi := range r.locks.Funcs {
		for _, site := range fi.Calls {
			call, ok := site.Instr.(*ssa.Call)
			if !ok || staticCalleeOrigin(&call.Call) != fn {
				continue
			}
			callers++
			if paramIdx >= len(call.Call.Args) {
				return false
			}
			arg := unwrapSoleLocal(call.Call.Args[paramIdx])
			if arg == nil || !hasPoolPutAfter(fi.Fn, call, arg) {
				return false
			}
		}
	}
	return callers > 0
}

// hasPoolPutAfter reports whether fn has no goroutine spawns, calls
// (*sync.Pool).Put(arg) at a single point dominated by and post-dominating
// instr on every normal return path, and does not pass arg to any other call,
// store/send/return arg, or use arg (or its fields) after the Put call.
func hasPoolPutAfter(fn *ssa.Function, instr ssa.Instruction, arg ssa.Value) bool {
	if fn == nil || fnHasGo(fn) {
		return false
	}
	var putCall *ssa.Call
	for _, b := range fn.Blocks {
		for _, ins := range b.Instrs {
			call, ok := ins.(*ssa.Call)
			if !ok || !isSyncPoolPut(&call.Call) || len(call.Call.Args) < 2 {
				continue
			}
			putVal := call.Call.Args[1]
			if mi, ok := putVal.(*ssa.MakeInterface); ok {
				putVal = mi.X
			}
			if unwrapSoleLocal(putVal) != arg {
				continue
			}
			if putCall != nil {
				return false // multiple Put calls on arg
			}
			putCall = call
		}
	}
	if putCall == nil || !engine.Dominates(instr, putCall) || !mustReachBeforeReturn(instr, putCall) {
		return false
	}
	return argOnlyResetBeforePut(fn, instr, putCall, arg)
}

// argOnlyResetBeforePut verifies that arg is not passed to any other call,
// stored, sent, returned, or captured, and that any field accesses on arg
// happen strictly before putCall (no use-after-Put).
func argOnlyResetBeforePut(fn *ssa.Function, allowedCall ssa.Instruction, putCall *ssa.Call, arg ssa.Value) bool {
	var ops []*ssa.Value
	for _, b := range fn.Blocks {
		for _, ins := range b.Instrs {
			if ins == putCall || ins == allowedCall {
				continue
			}
			if _, isDbg := ins.(*ssa.DebugRef); isDbg {
				continue
			}
			// Allow MakeInterface solely when its only non-debug use is putCall.
			if mi, ok := ins.(*ssa.MakeInterface); ok && unwrapSoleLocal(mi.X) == arg {
				refs := mi.Referrers()
				if refs == nil {
					return false
				}
				for _, ref := range *refs {
					if _, isDbg := ref.(*ssa.DebugRef); isDbg {
						continue
					}
					if ref != putCall {
						return false
					}
				}
				continue
			}
			// Allow field selections on arg only if they strictly precede putCall
			// (no access to arg's fields after Put).
			if fa, ok := ins.(*ssa.FieldAddr); ok && unwrapSoleLocal(fa.X) == arg {
				if engine.MayPrecede(putCall, fa, nil) {
					return false
				}
				if refs := fa.Referrers(); refs != nil {
					for _, ref := range *refs {
						if _, isDbg := ref.(*ssa.DebugRef); isDbg {
							continue
						}
						if engine.MayPrecede(putCall, ref, nil) {
							return false
						}
					}
				}
				continue
			}
			// Any other instruction referencing arg (another call, send, store,
			// return, closure capture, etc.) disqualifies suppression.
			ops = ins.Operands(ops[:0])
			for _, op := range ops {
				if op != nil && unwrapSoleLocal(*op) == arg {
					return false
				}
			}
		}
	}
	return true
}

// mustReachBeforeReturn reports whether every normal return path from start
// passes through target (and target is reachable from start).
func mustReachBeforeReturn(start, target ssa.Instruction) bool {
	if start.Block() == target.Block() {
		for _, ins := range start.Block().Instrs {
			if ins == start {
				return true
			}
			if ins == target {
				return false
			}
		}
		return false
	}
	visited := make(map[*ssa.BasicBlock]bool)
	stack := append([]*ssa.BasicBlock(nil), start.Block().Succs...)
	reachedTarget := false
	for len(stack) > 0 {
		b := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[b] {
			continue
		}
		visited[b] = true
		if b == target.Block() {
			reachedTarget = true
			continue
		}
		if len(b.Instrs) > 0 {
			if _, isRet := b.Instrs[len(b.Instrs)-1].(*ssa.Return); isRet {
				return false
			}
		}
		stack = append(stack, b.Succs...)
	}
	return reachedTarget
}

func isSyncPoolPut(call *ssa.CallCommon) bool {
	callee := call.StaticCallee()
	if callee == nil {
		return false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil || obj.Pkg().Path() != "sync" || obj.Name() != "Put" {
		return false
	}
	recv := obj.Signature().Recv()
	if recv == nil {
		return false
	}
	t := recv.Type()
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Name() == "Pool"
}

func fnHasGo(fn *ssa.Function) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.Go); ok {
				return true
			}
		}
	}
	return false
}

// fnEscapesInPkg reports whether fn is referenced anywhere in funcs other than
// as the direct callee of a static *ssa.Call.
func fnEscapesInPkg(funcs []*lockset.FuncInfo, fn *ssa.Function) bool {
	var ops []*ssa.Value
	for _, fi := range funcs {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok && staticCalleeOrigin(&call.Call) == fn {
					// Check that fn is not also passed as an argument.
					for _, arg := range call.Call.Args {
						if arg == fn {
							return true
						}
						if afn, ok := arg.(*ssa.Function); ok && afn.Origin() == fn {
							return true
						}
					}
					continue
				}
				ops = instr.Operands(ops[:0])
				for _, op := range ops {
					if op != nil {
						if *op == fn {
							return true
						}
						if afn, ok := (*op).(*ssa.Function); ok && afn.Origin() == fn {
							return true
						}
					}
				}
			}
		}
	}
	return false
}
