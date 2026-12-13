package inference

import (
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/goguard/internal/engine"
	"github.com/ryanfowler/goguard/internal/facts"
	"github.com/ryanfowler/goguard/internal/locks/lockset"
)

// provenUnlocked looks for proof that access a to field f must hold the
// inferred guard. It returns an earlier access to f in the same function
// that holds the guard, or nil.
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
// The function took the lock because other goroutines write the field, and
// then used the field again without it. Some code of this form is correct,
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
//   - the field is exported, and its documentation can give other rules.
func (r *runner) provenUnlocked(s *structStats, f *fieldStats, a *access) *access {
	if f.v.Exported() || !a.touch.BaseOK {
		return nil
	}
	fn := a.touch.Fn
	var locked *access
	written := false
	for _, o := range f.accesses {
		_, holds := o.guards[f.guard]
		switch {
		case !holds || !o.counted():
		case o.touch.Fn == fn:
			if o.certain() && o.touch.BaseOK && o.touch.Base == a.touch.Base && engine.Dominates(o.touch.At(), a.touch.At()) {
				locked = o
			}
		case o.touch.Kind == accessWrite && o.guards[f.guard].mode == facts.LockExclusive:
			written = true
		}
	}
	if locked == nil || !written || writesState(s, f, a) || gated(s, f, a) || r.waitsBefore(a.touch.At()) {
		return nil
	}
	return locked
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
			if r.canWait(instr, nil) && engine.MayPrecede(instr, at, nil) {
				return true
			}
		}
	}
	return false
}

// canWait reports whether an instruction can wait for another goroutine.
// callers holds the functions whose bodies the search is in.
func (r *runner) canWait(instr ssa.Instruction, callers []*ssa.Function) bool {
	switch x := instr.(type) {
	case *ssa.Select, *ssa.Send:
		return true
	case *ssa.UnOp:
		return x.Op == token.ARROW
	case *ssa.Call:
		if _, ok := x.Call.Value.(*ssa.Builtin); ok || lockset.IsLockOp(&x.Call) {
			return false
		}
		callee := x.Call.StaticCallee()
		if callee == nil {
			return true
		}
		if callee.Package() != r.locks.Package || len(callee.Blocks) == 0 {
			return !isQuiet(callee)
		}
		for _, caller := range callers {
			if caller == callee {
				return false // the search already covers the body
			}
		}
		callers = append(callers, callee)
		for _, b := range callee.Blocks {
			for _, instr := range b.Instrs {
				if r.canWait(instr, callers) {
					return true
				}
			}
		}
	}
	return false
}

// isQuiet reports whether a function of another package belongs to a
// package that only computes: no function of it waits for a goroutine or
// calls back into unknown code that does.
func isQuiet(fn *ssa.Function) bool {
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return false
	}
	path := obj.Pkg().Path()
	switch path {
	case "errors", "fmt", "time", "cmp", "slices", "maps", "sort", "bytes", "strings", "strconv", "log", "log/slog":
		return true
	}
	for _, prefix := range []string{"math", "unicode", "hash", "encoding"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}
