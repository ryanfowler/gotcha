package locks

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds writes with only a read lock for which writeUnderRLock has too little evidence. There are two forms.
//
// The callers of the function are not known, so one of them possibly holds another lock. The function checks the field first, and
// other code writes it with the lock held exclusively:
//
//	func (c *core) view() *view {
//		c.mu.RLock()
//		defer c.mu.RUnlock()
//		if c.v == nil {
//			c.v = newView() // two calls can do this at the same time
//		}
//		return c.v
//	}
//
// The lock belongs to the object that holds a map or a slice, and the write changes an element:
//
//	s.mu.RLock()
//	s.tracks[id].count++ // two calls can get the same track
//	s.mu.RUnlock()

// reportSharedWrites reports these writes to the field.
func (r *runner) reportSharedWrites(s *structStats, f *fieldStats) {
	writeLocks := exclusiveWrites(f)
	for _, a := range f.accesses {
		if a.touch.Kind != accessWrite || a.touch.Element || !a.counted() && a.exempt != exemptAmbiguous && a.exempt != exemptUnrelated ||
			a.touch.Ambiguous && !a.touch.OnlyCallersUnknown() || len(a.touch.Maybe) > 0 || !sharedOnly(a) {
			continue
		}
		if g, ok := r.checkedUnderRLock(f, a, writeLocks); ok {
			name := r.guardName(s, f, g)
			examples, evidence := r.examples(writeLocks[g], "writes with "+name+" held exclusively")
			r.reportSharedWrite(s, f, a, name, "written under the write lock in "+examples, evidence)
		} else if key, ok := r.ownerLock(a); ok {
			r.reportSharedWrite(s, f, a, lockDisplayName(a.touch.Fn, key), "a second call can get the same element", nil)
		}
	}
}

func (r *runner) reportSharedWrite(s *structStats, f *fieldStats, a *access, lock, detail string, evidence []report.Evidence) {
	field := s.obj.Name() + "." + f.name
	evidence = append(evidence, report.Evidence{Pos: a.touch.Pos, Label: "written with only a read lock held", Kind: report.StepConflict})
	if finding := r.emit(s, report.RulePossibleRLockWrite, a.touch.Pos, r.symbol(a.touch.Fn, s, f), field+" is written under a read lock on "+lock,
		fmt.Sprintf("field %s is written while holding only a read lock on %s (%s)", field, lock, detail), evidence, nil); finding != nil {
		finding.Consequence = consequence(f, a)
	}
}

// sharedOnly reports whether a holds locks, and all of them only in shared mode.
func sharedOnly(a *access) bool {
	for _, mode := range a.touch.Locks {
		if mode != facts.LockShared {
			return false
		}
	}
	return len(a.touch.Locks) > 0
}

// checkedUnderRLock returns the lock of the first form.
func (r *runner) checkedUnderRLock(f *fieldStats, a *access, writeLocks map[guardID][]*access) (guardID, bool) {
	if !a.touch.Ambiguous || a.touch.Pointee {
		return guardID{}, false // writeUnderRLock decides about a write with known callers
	}
	for _, g := range slices.SortedFunc(maps.Keys(a.guards), compareGuards) {
		if len(writeLocks[g]) > 0 && f.checkedBefore(a, g) && !r.choosesMode(a, g) {
			return g, true
		}
	}
	return guardID{}, false
}

// ownerLock returns the lock of the second form: its object leads to the object of a through an element of a map or of a slice.
func (r *runner) ownerLock(a *access) (engine.LockKey, bool) {
	if a.touch.Pointee {
		return engine.LockKey{}, false
	}
	object, ok := claim.ObjectOf(a.touch.Addr.X, a.touch.Fn)
	if !ok {
		return engine.LockKey{}, false
	}
	for _, key := range slices.SortedFunc(maps.Keys(a.touch.Locks), facts.CompareLockKeys) {
		lock := claim.ObjectAt(key)
		owner := lock.Path[:strings.LastIndex(lock.Path, ".")+1]
		inside, ok := strings.CutPrefix(object.Path, owner)
		if !ok || lock.Param != object.Param || lock.Global != object.Global || !claim.HasElement(inside) {
			continue
		}
		takesBoth := slices.ContainsFunc(r.releases[a.touch.Fn], func(l *lockset.LockRelease) bool {
			return l.Key == key && l.Mode == facts.LockExclusive && engine.MayPrecede(l.Instr, a.touch.At(), nil)
		})
		if !takesBoth {
			return key, true
		}
	}
	return engine.LockKey{}, false
}
