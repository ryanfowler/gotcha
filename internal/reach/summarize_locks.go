package reach

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// heldCanonicalLocks extracts sorted canonical must-held locks (with display
// names) at a synchronous call site.
func heldCanonicalLocks(fn *ssa.Function, locks map[engine.LockKey]facts.LockMode) []lockGate {
	if len(locks) == 0 {
		return nil
	}
	byID := make(map[string]lockGate, len(locks))
	for k, mode := range locks {
		id, name, ok := engine.OwnerLockID(fn, k)
		if !ok {
			continue
		}
		g, again := byID[id]
		g.ID = id
		if g.Name == "" {
			g.Name = name
		}
		at := claim.ObjectAt(k)
		if g.At = &at; again {
			g.At = nil
		}
		g.Excl = g.Excl || mode == facts.LockExclusive
		byID[id] = g
	}
	if len(byID) == 0 {
		return nil
	}
	out := make([]lockGate, 0, len(byID))
	for _, g := range byID {
		out = append(out, g)
	}
	slices.SortFunc(out, func(a, b lockGate) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// lockOrders records direct lock-acquisition order edges (holding lock A while
// acquiring lock B) and canonical lock acquisitions for non-generated,
// non-init, non-opaque functions so whole-program analysis can detect direct
// and transitive cross-package AB/BA inversions.
func (s *summarizer) lockOrders(fi *lockset.FuncInfo) {
	if fi.Opaque || fi.Entry.Init || s.prog.GeneratedFiles[s.prog.FileOf(fi.Fn.Pos())] {
		return
	}
	fn := fi.Fn
	id := claim.FuncID(fn)
	symbol := engine.Frame(fn).RelString(s.pkg.Pkg)
	type acqKey struct {
		lock string
		at   claim.Object // s.a.mu and s.b.mu are different locks with one ID
		excl bool
	}
	seenAcq := make(map[acqKey]int) // the index in s.LockAcqs
	for _, acq := range fi.Acquires {
		if acq.InInit || acq.Private {
			continue
		}
		toID, toName, ok := engine.OwnerLockID(fn, acq.Key)
		if !ok {
			continue
		}
		if _, again := acq.Locks[acq.Key]; again {
			continue
		}

		// Collect all canonical must-held locks at this site to derive gate locks.
		allHeld := make(map[string]bool) // id -> exclusive
		for k, mode := range acq.Locks {
			if gID, _, ok := engine.OwnerLockID(fn, k); ok {
				allHeld[gID] = allHeld[gID] || mode == facts.LockExclusive
			}
		}

		pos := s.prog.Position(acq.Pos)
		taken, after, tests := claim.ObjectAt(acq.Key), s.prog.WaitsBefore(acq.Instr), s.prog.TestsBefore(acq.Instr)
		toExcl := acq.Mode == facts.LockExclusive
		var acqGates []lockGate
		for gID, excl := range allHeld {
			if gID == toID {
				continue
			}
			acqGates = append(acqGates, lockGate{ID: gID, Excl: excl})
		}
		slices.SortFunc(acqGates, func(a, b lockGate) int { return strings.Compare(a.ID, b.ID) })
		key := acqKey{toID, taken, toExcl}
		if idx, exists := seenAcq[key]; !exists {
			seenAcq[key] = len(s.LockAcqs)
			s.LockAcqs = append(s.LockAcqs, lockAcq{
				Lock:   toID,
				Name:   toName,
				Excl:   toExcl,
				Func:   id,
				Symbol: symbol,
				File:   pos.Filename,
				Line:   pos.Line,
				Column: pos.Column,
				Gates:  acqGates,
				At:     &taken,
				After:  after,
				Tests:  tests,
			})
		} else {
			// Intersect gates across all acquisition sites of one key so
			// a gated site cannot mask an ungated acquisition of the same lock.
			known := &s.LockAcqs[idx]
			gates := intersectGates(known.Gates, acqGates)
			if !slices.Equal(gates, known.Gates) {
				known.At = nil // a run at the known site holds more locks
			}
			known.Gates = gates
		}

		held := acq.HeldState()
		var ownKeys []engine.LockKey
		for k := range acq.Locks {
			if held.MustLocal(k) {
				ownKeys = append(ownKeys, k)
			}
		}
		if len(ownKeys) == 0 {
			continue
		}
		slices.SortFunc(ownKeys, func(a, b engine.LockKey) int { return strings.Compare(a.String(), b.String()) })

		for _, k := range ownKeys {
			fromID, fromName, ok := engine.OwnerLockID(fn, k)
			if !ok || fromID == toID {
				continue
			}
			var gates []lockGate
			for gID, excl := range allHeld {
				if gID == fromID || gID == toID {
					continue
				}
				gates = append(gates, lockGate{ID: gID, Excl: excl})
			}
			slices.SortFunc(gates, func(a, b lockGate) int { return strings.Compare(a.ID, b.ID) })
			from := claim.ObjectAt(k)
			s.LockOrders = append(s.LockOrders, lockEdge{
				From:     fromID,
				To:       toID,
				FromName: fromName,
				ToName:   toName,
				FromExcl: acq.Locks[k] == facts.LockExclusive,
				ToExcl:   toExcl,
				Func:     id,
				Symbol:   symbol,
				File:     pos.Filename,
				Line:     pos.Line,
				Column:   pos.Column,
				Gates:    gates,
				Held:     &from,
				Taken:    &taken,
				After:    after,
				Tests:    tests,
			})
		}
	}
}
