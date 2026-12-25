package resource

import (
	"fmt"
	"go/constant"
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// An atomic flag that the code checks and sets in two steps does not make sure that only one goroutine
// does the work:
//
//	if !s.closed.Load() { // two goroutines can both come here
//		s.closed.Store(true)
//		close(s.done) // the second one panics
//	}

// CheckAtomicFlags reports the work that a flag protects in this way. The work is the close of a channel,
// or the start of a goroutine.
func CheckAtomicFlags(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || strings.HasSuffix(engine.Frame(fn).Name(), "Locked") {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				store, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				flag := atomicOperand(&store.Call, "Store")
				if flag == nil {
					continue
				}
				value, ok := store.Call.Args[len(store.Call.Args)-1].(*ssa.Const)
				if !ok || value.Value == nil || isLocal(flag) {
					continue
				}
				load, branch, holds := checkOf(store, flag, value)
				if load == nil || inspect.Repeats(load) {
					continue // the loop of one goroutine often looks at the flag again and again
				}
				if work, what := onceWork(branch, holds, store.Block()); work != nil &&
					!changesInOneStep(fn, flag) && !acquiresLock(fn, store) && !isGuarded(work) && !calledAlone(c, fn) {
					reportAtomicFlag(c, fn, load, store, work, what)
				}
			}
		}
	}
}

// atomicOperand returns the address of the variable if call is the operation op of sync/atomic, such as
// Store, as a function or as a method.
func atomicOperand(call *ssa.CallCommon, op string) ssa.Value {
	callee := inspect.CalleeOf(call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != "sync/atomic" || len(call.Args) == 0 {
		return nil
	}
	if callee.Signature().Recv() != nil && callee.Name() == op || callee.Signature().Recv() == nil && strings.HasPrefix(callee.Name(), op) {
		return call.Args[0]
	}
	return nil
}

// isLocal reports whether addr is a variable of the function, which other goroutines often do not use.
func isLocal(addr ssa.Value) bool {
	for range engine.MaxSteps {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
			continue
		case *ssa.Alloc:
			return true
		}
		break
	}
	return false
}

// changesInOneStep reports whether fn also changes the flag in one step, so that only one goroutine can
// see the old value.
func changesInOneStep(fn *ssa.Function, flag ssa.Value) bool {
	path := inspect.PathOf(flag)
	return anyCall(fn, func(call ssa.CallInstruction) bool {
		other := changedInOneStep(call.Common())
		return other != nil && inspect.PathOf(other) == path
	})
}

// changedInOneStep returns the variable that call changes in one step, and whose old value it tells.
func changedInOneStep(call *ssa.CallCommon) ssa.Value {
	for _, op := range []string{"CompareAndSwap", "Swap", "Add"} {
		if addr := atomicOperand(call, op); addr != nil {
			return addr
		}
	}
	return nil
}

// isGuarded reports whether the code before work makes sure in a different way that only one goroutine
// does it: with a lock, or with a change of another flag in one step.
func isGuarded(work ssa.Instruction) bool {
	guarded := acquiresLock(work.Parent(), work)
	engine.Conditions(work, func(branch *ssa.If, _ bool) {
		cond := branch.Cond
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond = not.X
		}
		if compare, ok := cond.(*ssa.BinOp); ok {
			cond = compare.X
		}
		call, ok := cond.(*ssa.Call)
		guarded = guarded || ok && changedInOneStep(&call.Call) != nil
	})
	return guarded
}

// calledAlone reports whether the callers of fn make sure that only one goroutine runs it: a function of
// the package holds a lock when it calls fn, or gives fn to a sync.Once.
func calledAlone(c *inspect.Checker, fn *ssa.Function) bool {
	return slices.ContainsFunc(c.Prog.Funcs, func(caller *ssa.Function) bool {
		return anyCall(caller, func(call ssa.CallInstruction) bool {
			callee := call.Common().StaticCallee()
			if callee == nil {
				return false
			}
			if callee == fn || callee.Origin() == fn {
				return acquiresLock(caller, call)
			}
			return callee.RelString(nil) == "(*sync.Once).Do" && isFunction(call.Common().Args[1], fn)
		})
	})
}

// isFunction reports whether v is the function fn, a function literal, or a method value of fn.
func isFunction(v ssa.Value, fn *ssa.Function) bool {
	if literal, ok := v.(*ssa.MakeClosure); ok {
		v = literal.Fn
	}
	given, ok := v.(*ssa.Function)
	return ok && (given == fn || fn.Object() != nil && given.Object() == fn.Object())
}

// acquiresLock reports whether fn acquires a lock on a path to at, and does not release a lock after that.
func acquiresLock(fn *ssa.Function, at ssa.Instruction) bool {
	releases := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		callee := inspect.CalleeOf(&call.Call)
		return callee != nil && unlocks.Matches(callee.Name())
	}
	return anyCall(fn, func(instr ssa.CallInstruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		callee := inspect.CalleeOf(&call.Call)
		return callee != nil && locks.Matches(callee.Name()) && engine.Reaches(call, at, releases, nil)
	})
}

// locks and unlocks match the names of functions that acquire and release a lock.
var (
	locks   = inspect.NameWords{Starts: inspect.Words("lock rlock trylock tryrlock acquire tryacquire")}
	unlocks = inspect.NameWords{Starts: inspect.Words("unlock runlock release")}
)

// anyCall reports whether test is true for a call of fn, which can be a defer or go statement.
func anyCall(fn *ssa.Function, test func(ssa.CallInstruction) bool) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			return ok && test(call)
		})
	})
}

// checkOf returns the load of flag whose result decides if the code comes to store, if the check fails
// after the store of value. holds is the result of the branch that comes to the store.
func checkOf(store ssa.Instruction, flag ssa.Value, value *ssa.Const) (load *ssa.Call, branch *ssa.If, holds bool) {
	path := inspect.PathOf(flag)
	engine.Conditions(store, func(b *ssa.If, result bool) {
		cond, want := b.Cond, result
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond, want = not.X, !want
		}
		compare, compared := cond.(*ssa.BinOp)
		if compared {
			cond = compare.X
		}
		call, ok := cond.(*ssa.Call)
		if !ok {
			return
		}
		loaded := atomicOperand(&call.Call, "Load")
		if loaded == nil || inspect.PathOf(loaded) != path {
			return
		}
		fails := false // whether the check fails for value
		if compared {
			with, ok := compare.Y.(*ssa.Const)
			if !ok || with.Value == nil || compare.Op != token.EQL && compare.Op != token.NEQ {
				return
			}
			equal := constant.Compare(with.Value, token.EQL, value.Value)
			fails = equal != (want == (compare.Op == token.EQL))
		} else if value.Value.Kind() == constant.Bool {
			fails = constant.BoolVal(value.Value) != want
		}
		if fails {
			load, branch, holds = call, b, result
		}
	})
	return load, branch, holds
}

// onceWork returns the work that runs only for the result holds of branch, and that must run only one time.
// The work is on the same path as the store of the flag in the block set. If not, a different condition
// protects the work.
func onceWork(branch *ssa.If, holds bool, set *ssa.BasicBlock) (work ssa.Instruction, what string) {
	succ := branch.Block().Succs[1]
	if holds {
		succ = branch.Block().Succs[0]
	}
	if len(succ.Preds) > 1 {
		return nil, ""
	}
	for _, b := range branch.Parent().Blocks {
		if !succ.Dominates(b) || !b.Dominates(set) && !set.Dominates(b) {
			continue
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Call:
				if inspect.IsBuiltin(&x.Call, "close") && !isLocalChannel(x.Call.Args[0]) {
					return x, "the second close of the channel panics"
				}
			case *ssa.Go:
				if !set.Dominates(b) {
					continue // the code sets the flag after the start of the goroutine, often because of its result
				}
				return x, "two goroutines then do the same work"
			}
		}
	}
	return nil, ""
}

// isLocalChannel reports whether the function makes the channel ch, so that each call has its own.
func isLocalChannel(ch ssa.Value) bool {
	_, ok := engine.Origin(ch).(*ssa.MakeChan)
	return ok
}

func reportAtomicFlag(c *inspect.Checker, fn *ssa.Function, load, store *ssa.Call, work ssa.Instruction, what string) {
	c.Emit(fn, report.RuleAtomicCheck, store.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"two goroutines can both pass the check of an atomic flag",
		fmt.Sprintf("the check at %s and this store are two steps, so two goroutines can both pass the check before one of them stores the new value, and %s; use CompareAndSwap for the check and the store", c.At(load.Pos()), what),
		[]report.Evidence{
			{Pos: load.Pos(), Label: "the code checks the flag here"},
			{Pos: store.Pos(), Label: "the code sets the flag in a separate step here", Kind: report.StepConflict},
			{Pos: engine.PosOf(work), Label: "this work must run only one time"},
		})
}
