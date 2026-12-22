package reach

import (
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// flags holds the writes of each boolean field of a package.
type flags map[*types.Var][]*lockset.Touch

func flagsOf(res *lockset.Result) flags {
	out := make(flags)
	for _, fi := range res.Funcs {
		for _, t := range fi.Touches {
			if t.Var == nil || t.Kind != facts.AccessWrite {
				continue
			}
			if b, ok := t.Var.Type().Underlying().(*types.Basic); ok && b.Kind() == types.Bool {
				out[t.Var] = append(out[t.Var], t)
			}
		}
	}
	return out
}

// single reports whether a flag permits only one run of the goroutine fn at a
// time. The code tests and sets the flag in one critical section before start,
// and only the goroutine clears the flag:
//
//	s.mu.Lock()
//	if s.running {
//		s.mu.Unlock()
//		return
//	}
//	s.running = true
//	s.mu.Unlock()
//	go s.run()
func (f flags) single(start ssa.Instruction, fn *ssa.Function) bool {
	found := false
	engine.Conditions(start, func(branch *ssa.If, holds bool) {
		load, ok := branch.Cond.(*ssa.UnOp)
		if found || holds || !ok || load.Op != token.MUL {
			return
		}
		addr, ok := load.X.(*ssa.FieldAddr)
		if !ok {
			return
		}
		field, ok := engine.FieldVar(addr)
		if !ok {
			return
		}
		isSet := false
		for _, t := range f[field] {
			store, ok := t.At().(*ssa.Store)
			switch {
			case ok && t.Fn == start.Parent() && isTrue(store.Val):
				isSet = isSet || len(t.Locks) > 0 && engine.Dominates(load, store) && engine.Dominates(store, start) && !unlocksBetween(load, store)
			case t.Private || ok && isTrue(store.Val) || within(t.Fn, fn):
			default:
				return // other code can clear the flag during the run
			}
		}
		found = isSet
	})
	return found
}

func isTrue(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.Value != nil && c.Value.Kind() == constant.Bool && constant.BoolVal(c.Value)
}

// within reports whether fn is outer or a function literal in outer.
func within(fn, outer *ssa.Function) bool {
	for ; fn != nil; fn = fn.Parent() {
		if fn == outer {
			return true
		}
	}
	return false
}

// unlocksBetween reports whether the function can release a lock after a and
// before b.
func unlocksBetween(a, b ssa.Instruction) bool {
	for _, block := range a.Parent().Blocks {
		for _, instr := range block.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			name := calledName(&call.Call)
			if (name == "Unlock" || name == "RUnlock") && engine.MayPrecede(a, call, a) && engine.MayPrecede(call, b, a) {
				return true
			}
		}
	}
	return false
}
