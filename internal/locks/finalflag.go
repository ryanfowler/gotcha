package locks

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// This file answers one question: does a flag of an object put two accesses to the object in an order?
//
//	func (s *store) Set(n int) {
//		s.mu.Lock()
//		defer s.mu.Unlock()
//		if !s.closed {
//			s.n = n // before the change of the flag
//		}
//	}
//
//	func (s *store) Close() int {
//		s.mu.Lock()
//		s.closed = true
//		s.mu.Unlock()
//		return s.n // after the change of the flag
//	}

// finalFlag is a boolean field that the code only sets to true, with one lock held exclusively. It thus changes at most one time
// after the construction of its object.
type finalFlag struct {
	field *fieldStats
	lock  guardID
}

// moment tells when an access runs, compared with the change of a finalFlag of its object.
type moment uint8

const (
	anyTime moment = iota
	// beforeChange: the run holds the lock since it saw the value false.
	beforeChange
	// afterChange: the run set the flag, or saw the value true with the lock held.
	afterChange
	// afterOwnChange: the run changed the flag from false to true. Only one run of the program does this for one object.
	afterOwnChange
)

// ordered reports whether two accesses with these moments cannot be at the same time.
func (m moment) ordered(other moment) bool {
	return m == beforeChange && other >= afterChange || m >= afterChange && other == beforeChange || m == afterOwnChange && other == afterOwnChange
}

// orderedByFlag reports whether a flag puts access a in an order with each access that can be in a race with it. Two runs of a write
// are also in a race.
func (r *runner) orderedByFlag(s *structStats, f *fieldStats, a *access) bool {
	return slices.ContainsFunc(r.finalFlags(s), func(flag finalFlag) bool {
		at := r.momentOf(flag, a)
		return at != anyTime && !slices.ContainsFunc(f.accesses, func(o *access) bool {
			switch o.exempt {
			case exemptTest, exemptConstructor, exemptImmutable:
				return false
			}
			return (a.touch.Kind == accessWrite || o.touch.Kind == accessWrite) && !at.ordered(r.momentOf(flag, o))
		})
	})
}

// finalFlags returns the final flags of a struct type.
func (r *runner) finalFlags(s *structStats) []finalFlag {
	known, ok := r.finals[s]
	if !ok {
		for _, f := range r.sortedFields(s) {
			if lock, ok := r.finalLock(s, f); ok {
				known = append(known, finalFlag{f, lock})
			}
		}
		r.finals[s] = known
	}
	return known
}

// finalLock returns the lock with which the code sets field f, if f is a final flag. Other packages cannot change a field that is not
// exported.
func (r *runner) finalLock(s *structStats, f *fieldStats) (lock guardID, ok bool) {
	if basic, isBasic := f.v.Type().Underlying().(*types.Basic); !isBasic || basic.Kind() != types.Bool || f.v.Exported() {
		return guardID{}, false
	}
	for _, a := range f.accesses {
		if a.touch.Kind != accessWrite || a.exempt == exemptTest || a.exempt == exemptConstructor {
			continue
		}
		if !setsTrue(a) {
			return guardID{}, false
		}
		held := guardID{}
		for g, h := range a.guards {
			// The lock must be a field of the same object.
			if h.mode == facts.LockExclusive && !a.maybe[g] && !g.global && !strings.HasPrefix(g.name, "^") && (held == guardID{} || compareGuards(g, held) < 0) {
				held = g
			}
		}
		if held == (guardID{}) || ok && held != lock {
			return guardID{}, false
		}
		lock, ok = held, true
	}
	return lock, ok && !r.addressTaken(f.v) && !r.structHasWholeStore(s.obj.Type())
}

// setsTrue reports whether write a stores the constant true.
func setsTrue(a *access) bool {
	store, ok := a.touch.At().(*ssa.Store)
	if !ok {
		return false
	}
	c, ok := store.Val.(*ssa.Const)
	return ok && c.Value != nil && c.Value.Kind() == constant.Bool && constant.BoolVal(c.Value)
}

// momentOf returns the moment of access a.
func (r *runner) momentOf(flag finalFlag, a *access) moment {
	for _, set := range flag.field.accesses {
		if set.touch.Kind == accessWrite && sameObjectBefore(set, a) {
			if r.sees(flag, set, false) {
				return afterOwnChange
			}
			return afterChange
		}
	}
	switch {
	case r.sees(flag, a, true):
		return afterChange
	case r.sees(flag, a, false):
		return beforeChange
	}
	return anyTime
}

// sameObjectBefore reports whether access a to one object always comes before access b to the same object in their function.
func sameObjectBefore(a, b *access) bool {
	return a.touch.Fn == b.touch.Fn && sameBase(a.touch, b.touch) && engine.Dominates(a.touch.At(), b.touch.At())
}

// sees reports whether access a runs only if its function read the value of the flag with the lock held. For the value false, which
// can change, the function must also hold the lock from the read to the access.
func (r *runner) sees(flag finalFlag, a *access, value bool) bool {
	for _, read := range flag.field.accesses {
		if _, held := read.guards[flag.lock]; !held || read.touch.Kind == accessWrite || !sameObjectBefore(read, a) {
			continue
		}
		found := false
		engine.Conditions(a.touch.At(), func(branch *ssa.If, holds bool) {
			cond, holds := engine.PeelNot(branch.Cond, holds)
			load, ok := cond.(*ssa.UnOp)
			found = found || ok && load.Op == token.MUL && ssa.Instruction(load) == read.touch.At() && holds == value
		})
		if found && (value || r.keepsLock(flag.lock, read, a)) {
			return true
		}
	}
	return false
}

// keepsLock reports whether the function holds the lock without an interruption from access a to access b. It is false if the code does not show
// this; see mayRelease.
func (r *runner) keepsLock(lock guardID, a, b *access) bool {
	from, to := a.touch.At(), b.touch.At()
	if _, held := b.guards[lock]; !held {
		return false
	}
	between := func(at ssa.Instruction) bool {
		return engine.MayPrecede(from, at, nil) && engine.MayPrecede(at, to, from)
	}
	held := r.lockAt(lock, a.touch)
	if slices.ContainsFunc(r.releases[a.touch.Fn], func(rel *lockset.LockRelease) bool {
		id, ok := guardOf(b.touch, rel.Key)
		// A pointer with a different name can lead to the lock. But if the function took that mutex itself, it is a different one.
		isPossible := !ok || id == lock || !held.isOther(rel.Recv) && !rel.HeldState().StrictLocal(rel.Key)
		return isPossible && between(rel.At)
	}) {
		return false
	}
	search := r.searchRelease(held)
	if givesLock(a.touch.Fn, held) {
		return false
	}
	for _, b := range a.touch.Fn.Blocks {
		for _, instr := range b.Instrs {
			if _, isDefer := instr.(*ssa.Defer); isDefer {
				continue // the call runs at the end
			}
			if call, ok := instr.(ssa.CallInstruction); ok && between(instr) && search.mayRelease(call, false) {
				return false
			}
		}
	}
	return true
}

// lockAt returns the lock that is held at t.
func (r *runner) lockAt(lock guardID, t *lockset.Touch) namedLock {
	for key := range t.Locks {
		if id, isGuard := guardOf(t, key); isGuard && id == lock {
			return r.lockNamed(t.Fn, key)
		}
	}
	return namedLock{}
}
