package locks

import (
	"go/token"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// provenUnlocked looks for proof that access a to field f must hold the
// inferred guard. It returns a locked access to f in the same function on the
// same receiver (either an earlier locked access that dominates a, or a later
// locked access dominated by a as in broken double-checked locking), along
// with whether the unlocked access precedes the lock acquisition.
//
// The statistics alone prove nothing. A start function, a shutdown
// function, or the goroutine that owns the field can use it without the
// lock. The proof is that one function contradicts itself:
//
//	s.mu.Lock()
//	n := s.n
//	s.mu.Unlock()
//	return n + s.n
//
// or performs an unlocked pre-check before taking the same lock:
//
//	if s.n == 0 {
//		return
//	}
//	s.mu.Lock()
//	_ = s.n
//	s.mu.Unlock()
//
// The function took the lock because other goroutines write the field, and
// also used the field without it. Some code of this form is correct,
// and the function returns nil for it:
//
//   - no other function writes the field under the guard;
//   - the code can wait for another goroutine before a;
//   - the function writes f at another place, or writes the struct before a.
//     The goroutine that writes a field can read it without the lock, and a
//     flag such as s.closed = true can stop all other users;
//   - a runs only if a field of the struct has some value. The value can
//     tell that the field does not change any more. A comparison of f by
//     order, as in "if id > s.max", does not tell that;
//   - the field is exported, and its documentation can give other rules;
//   - for an access before the lock, the access is a write (such as setup
//     initialization), a goroutine starts after a, or a non-quiet / spawning
//     call can run between a and the locked access.
func (r *runner) provenUnlocked(s *structStats, f *fieldStats, a *access) (*access, bool) {
	if f.v.Exported() || !a.touch.BaseOK {
		return nil, false
	}
	fn := a.touch.Fn
	var lockedBefore *access
	var lockedAfter *access
	written := false
	for _, o := range f.accesses {
		_, holds := o.guards[f.guard]
		switch {
		case !holds || !o.counted():
		case o.touch.Fn == fn:
			if o.certain() && o.touch.BaseOK && o.touch.Base == a.touch.Base {
				if engine.Dominates(o.touch.At(), a.touch.At()) {
					if lockedBefore == nil || r.byPosition(o, lockedBefore) < 0 {
						lockedBefore = o
					}
				} else if a.touch.Kind != accessWrite && engine.Dominates(a.touch.At(), o.touch.At()) {
					if lockedAfter == nil || r.byPosition(o, lockedAfter) < 0 {
						lockedAfter = o
					}
				}
			}
		case o.touch.Kind == accessWrite && !o.touch.Pointee && o.guards[f.guard].mode == facts.LockExclusive:
			written = true
		}
	}
	if !written || writesState(s, f, a) || gated(s, f, a) || r.waitsBefore(a.touch.At()) {
		return nil, false
	}
	if lockedBefore != nil {
		return lockedBefore, false
	}
	if lockedAfter != nil {
		if r.hasConcurrentStartBetween(a.touch.At(), lockedAfter.touch.At()) {
			return nil, false
		}
		return lockedAfter, true
	}
	return nil, false
}

// hasConcurrentStartBetween reports whether fn can start a goroutine or
// execute a non-quiet / goroutine-spawning call between a and b.
func (r *runner) hasConcurrentStartBetween(a, b ssa.Instruction) bool {
	fn := a.Parent()
	for _, blk := range fn.Blocks {
		for _, instr := range blk.Instrs {
			switch x := instr.(type) {
			case *ssa.Go:
				if engine.MayPrecede(a, x, nil) && engine.MayPrecede(x, b, nil) {
					return true
				}
			case *ssa.Call:
				if _, isBuiltin := x.Call.Value.(*ssa.Builtin); isBuiltin || lockset.IsLockOp(&x.Call) {
					continue
				}
				mayStart := r.waits.CanWait(x)
				if !mayStart {
					if callee := x.Call.StaticCallee(); callee != nil {
						mayStart = r.localFuncMaySpawn(callee, nil)
					}
				}
				if mayStart && engine.MayPrecede(a, x, nil) && engine.MayPrecede(x, b, nil) {
					return true
				}
			}
		}
	}
	return false
}

// localFuncMaySpawn reports whether a package-local function transitively
// contains a go statement or a non-quiet call that could spawn a goroutine.
func (r *runner) localFuncMaySpawn(fn *ssa.Function, seen map[*ssa.Function]bool) bool {
	if orig := fn.Origin(); orig != nil {
		fn = orig
	}
	if len(fn.Blocks) == 0 || fn.Pkg == nil || fn.Pkg.Pkg != r.pass.Pkg {
		return false
	}
	if seen == nil {
		seen = make(map[*ssa.Function]bool)
	}
	if seen[fn] {
		return false
	}
	seen[fn] = true
	for _, blk := range fn.Blocks {
		for _, instr := range blk.Instrs {
			switch instr.(type) {
			case *ssa.Go:
				return true
			case *ssa.Call, *ssa.Defer:
				common := instr.(ssa.CallInstruction).Common()
				if _, isBuiltin := common.Value.(*ssa.Builtin); isBuiltin || lockset.IsLockOp(common) {
					continue
				}
				if call, isCall := instr.(*ssa.Call); isCall && r.waits.CanWait(call) {
					return true
				}
				if callee := common.StaticCallee(); callee != nil {
					if r.localFuncMaySpawn(callee, seen) {
						return true
					}
				} else if _, isDefer := instr.(*ssa.Defer); isDefer {
					return true
				}
			}
		}
	}
	return false
}

// writesState reports whether the function of a writes f at another place
// than a, or writes any field of the struct before a.
func writesState(s *structStats, f *fieldStats, a *access) bool {
	for _, g := range s.fields {
		for _, o := range g.accesses {
			if o == a || o.touch.Fn != a.touch.Fn || o.touch.Kind != accessWrite {
				continue
			}
			if g == f || engine.MayPrecede(o.touch.At(), a.touch.At(), nil) {
				return true
			}
		}
	}
	return false
}

// gated reports whether a runs only if a field of the struct has some
// value, except for a comparison of f by order.
func gated(s *structStats, f *fieldStats, a *access) bool {
	found := false
	engine.Conditions(a.touch.At(), func(branch *ssa.If, _ bool) {
		byOrder := false
		if cmp, ok := branch.Cond.(*ssa.BinOp); ok {
			switch cmp.Op {
			case token.LSS, token.LEQ, token.GTR, token.GEQ:
				byOrder = true
			}
		}
		for _, source := range engine.Sources(branch.Cond) {
			load, ok := source.(*ssa.UnOp)
			if !ok {
				found = true // a call can look at the struct
				continue
			}
			addr, ok := load.X.(*ssa.FieldAddr)
			if !ok {
				continue
			}
			key, ok := engine.ResolveFieldKey(addr)
			if !ok || key.TypeName != s.obj.Name() || key.PkgPath != s.obj.Pkg().Path() {
				continue
			}
			if !byOrder || key.FieldName != f.name {
				found = true
			}
		}
	})
	return found
}

// waitsBefore reports whether the function of at can wait for another
// goroutine, other than for a lock, before it executes at. A call of
// unknown code can wait.
func (r *runner) waitsBefore(at ssa.Instruction) bool {
	for _, b := range at.Parent().Blocks {
		for _, instr := range b.Instrs {
			if r.waits.CanWait(instr) && engine.MayPrecede(instr, at, nil) {
				return true
			}
		}
	}
	return false
}
