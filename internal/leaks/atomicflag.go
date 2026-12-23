package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// An atomic flag that the code checks and sets in two steps does not make sure that only one goroutine
// does the work:
//
//	if !s.closed.Load() { // two goroutines can both come here
//		s.closed.Store(true)
//		close(s.done) // the second one panics
//	}

// checkAtomicFlags reports the work that a flag protects in this way. The work is the close of a channel,
// or the start of a goroutine.
func (c *checker) checkAtomicFlags() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) || strings.HasSuffix(engine.Frame(fn).Name(), "Locked") {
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
				value, ok := store.Call.Args[1].(*ssa.Const)
				if !ok || value.Value == nil || isLocal(flag) || excludesOthers(fn, store, flag) || c.calledWithLock(fn) {
					continue
				}
				load, branch, holds := checkOf(store, flag, value)
				if load == nil {
					continue
				}
				if work, what := onceWork(branch, holds, store.Block()); work != nil {
					c.reportAtomicFlag(fn, load, store, work, what)
				}
			}
		}
	}
}

// atomicOperand returns the address of the variable if call is the operation op of sync/atomic, such as
// Store, as a function or as a method.
func atomicOperand(call *ssa.CallCommon, op string) ssa.Value {
	callee := calleeOf(call)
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

// excludesOthers reports whether only one goroutine can run the code before store: the function holds a
// lock or uses a sync.Once, or it changes the flag in one step.
func excludesOthers(fn *ssa.Function, store ssa.Instruction, flag ssa.Value) bool {
	if fn.Parent() != nil && givenToOnce(fn) {
		return true
	}
	path := pathOf(flag)
	return acquiresLock(fn, store) || slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok {
				return false
			}
			for _, op := range []string{"CompareAndSwap", "Swap", "Add"} {
				if other := atomicOperand(&call.Call, op); other != nil && pathOf(other) == path {
					return true
				}
			}
			return false
		})
	})
}

// calledWithLock reports whether a function of the package acquires a lock before it calls fn. The callers
// of fn must then hold the lock.
func (c *checker) calledWithLock(fn *ssa.Function) bool {
	if token.IsExported(fn.Name()) {
		return false
	}
	return slices.ContainsFunc(c.prog.Funcs, func(caller *ssa.Function) bool {
		return slices.ContainsFunc(caller.Blocks, func(b *ssa.BasicBlock) bool {
			return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
				call, ok := instr.(*ssa.Call)
				if !ok || call.Call.StaticCallee() == nil {
					return false
				}
				callee := call.Call.StaticCallee()
				return (callee == fn || callee.Origin() == fn) && acquiresLock(caller, call)
			})
		})
	})
}

// acquiresLock reports whether fn acquires a lock on a path to at.
func acquiresLock(fn *ssa.Function, at ssa.Instruction) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok {
				return false
			}
			callee := calleeOf(&call.Call)
			return callee != nil && locks.MatchString(callee.Name()) && engine.MayPrecede(call, at, nil)
		})
	})
}

// locks matches the names of functions that acquire a lock.
var locks = regexp.MustCompile(`(?i)^r?lock|acquire|^trylock`)

// givenToOnce reports whether the code gives the function literal fn to the method Do of a sync.Once.
func givenToOnce(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				return false
			}
			callee := calleeOf(call.Common())
			if callee == nil || callee.FullName() != "(*sync.Once).Do" {
				return false
			}
			literal, ok := call.Common().Args[1].(*ssa.MakeClosure)
			return ok && literal.Fn == fn
		})
	})
}

// checkOf returns the load of flag whose result decides if the code comes to store, if the check fails
// after the store of value. holds is the result of the branch that comes to the store.
func checkOf(store ssa.Instruction, flag ssa.Value, value *ssa.Const) (load *ssa.Call, branch *ssa.If, holds bool) {
	path := pathOf(flag)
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
		if loaded == nil || pathOf(loaded) != path {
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
		} else {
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
				if isBuiltin(&x.Call, "close") && !isLocalChannel(x.Call.Args[0]) {
					return x, "the second close of the channel panics"
				}
			case *ssa.Go:
				return x, "two goroutines then do the same work"
			}
		}
	}
	return nil, ""
}

// isLocalChannel reports whether the function makes the channel ch, so that each call has its own.
func isLocalChannel(ch ssa.Value) bool {
	_, ok := origin(ch).(*ssa.MakeChan)
	return ok
}

func (c *checker) reportAtomicFlag(fn *ssa.Function, load, store *ssa.Call, work ssa.Instruction, what string) {
	c.emit(fn, report.RuleAtomicCheck, store.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"two goroutines can both pass the check of an atomic flag",
		fmt.Sprintf("the check at %s and this store are two steps, so two goroutines can both pass the check before one of them stores the new value, and %s; use CompareAndSwap for the check and the store", c.at(load.Pos()), what),
		[]report.Evidence{
			{Pos: load.Pos(), Label: "the code checks the flag here"},
			{Pos: store.Pos(), Label: "the code sets the flag in a separate step here", Kind: report.StepConflict},
			{Pos: engine.PosOf(work), Label: "this work must run only one time"},
		})
}
