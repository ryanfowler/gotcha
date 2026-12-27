package reach

import (
	"go/constant"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// flags holds the writes of each field of a package that can have no value, for the fields that no other
// code can write: they are not exported, and no code takes their address.
type flags map[*types.Var][]*lockset.Touch

func flagsOf(res *lockset.Result) flags {
	out := make(flags)
	for _, fi := range res.Funcs {
		for _, t := range fi.Touches {
			if t.Var != nil && t.Kind == facts.AccessWrite && canBeUnset(t.Var) {
				out[t.Var] = append(out[t.Var], t)
			}
		}
	}
	for _, fi := range res.Funcs {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				if addr, ok := instr.(*ssa.FieldAddr); ok && isShared(addr) {
					if field, ok := engine.FieldVar(addr); ok {
						delete(out, field)
					}
				}
			}
		}
	}
	return out
}

// canBeUnset reports whether the zero value of a field shows that no code set the field, and other packages cannot set it.
func canBeUnset(field *types.Var) bool {
	if field.Exported() {
		return false
	}
	switch t := field.Type().Underlying().(type) {
	case *types.Basic:
		return t.Kind() == types.Bool
	case *types.Pointer, *types.Chan, *types.Map, *types.Signature, *types.Interface:
		return true
	}
	return false
}

// isShared reports whether the code uses the address of a field for something else than a
// load or a store.
func isShared(addr *ssa.FieldAddr) bool {
	return slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
			return false
		case *ssa.Store:
			return x.Addr != addr
		}
		return true
	})
}

// single reports whether a flag permits only one run of the goroutine fn at a time. The
// function fi tests and sets the flag in one critical section before start, and only the
// goroutine clears the flag:
//
//	s.mu.Lock()
//	if s.running {
//		s.mu.Unlock()
//		return
//	}
//	s.running = true
//	s.mu.Unlock()
//	go s.run()
func (f flags) single(fi *lockset.FuncInfo, start ssa.Instruction, fn *ssa.Function) bool {
	found := false
	engine.Conditions(start, func(branch *ssa.If, holds bool) {
		load, ok := branch.Cond.(*ssa.UnOp)
		if found || holds || !ok {
			return
		}
		i := slices.IndexFunc(fi.Touches, func(t *lockset.Touch) bool { return t.At() == load })
		if i < 0 {
			return
		}
		test := fi.Touches[i]
		isSet := false
		for _, t := range f[test.Var] {
			store, ok := t.At().(*ssa.Store)
			switch {
			case ok && t.Fn == fi.Fn && isTrue(store.Val):
				isSet = isSet || engine.Dominates(store, start) && inOneSection(fi, test, t)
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

// inOneSection reports whether the function fi always does the access a before b, on the
// same object, and holds one lock from a to b.
func inOneSection(fi *lockset.FuncInfo, a, b *lockset.Touch) bool {
	if !a.BaseOK || !b.BaseOK || a.Base != b.Base || !engine.Dominates(a.At(), b.At()) {
		return false
	}
	for lock, mode := range a.Locks {
		if mode == facts.LockExclusive && b.Locks[lock] == facts.LockExclusive && !releasedBetween(fi, lock, a.At(), b.At()) {
			return true
		}
	}
	return false
}

// releasedBetween reports whether the function can release lock after a and before b. A
// second acquisition also shows this, if a helper releases the lock.
func releasedBetween(fi *lockset.FuncInfo, lock engine.LockKey, a, b ssa.Instruction) bool {
	between := func(instr ssa.Instruction) bool {
		return engine.MayPrecede(a, instr, a) && engine.MayPrecede(instr, b, a)
	}
	return slices.ContainsFunc(fi.Releases, func(r *lockset.LockRelease) bool {
		return !r.IsDefer && r.Key == lock && between(r.Instr)
	}) || slices.ContainsFunc(fi.Acquires, func(q *lockset.LockAcquire) bool {
		return q.Key == lock && between(q.Instr)
	})
}
