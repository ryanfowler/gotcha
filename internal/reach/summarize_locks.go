package reach

import (
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// lockOrders records direct lock-acquisition order edges (holding lock A while
// acquiring lock B) for non-generated, non-init, non-opaque functions so
// whole-program analysis can detect cross-package AB/BA inversions.
func (s *summarizer) lockOrders(fi *lockset.FuncInfo) {
	if fi.Opaque || fi.Entry.Init || s.prog.GeneratedFiles[s.prog.FileOf(fi.Fn.Pos())] {
		return
	}
	fn := fi.Fn
	id := claim.FuncID(fn)
	symbol := engine.Frame(fn).RelString(s.pkg.Pkg)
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

		// Collect all canonical must-held locks at this site to derive gate locks.
		allHeld := make(map[string]bool) // id -> exclusive
		for k, mode := range acq.Locks {
			if gID, _, ok := engine.OwnerLockID(fn, k); ok {
				allHeld[gID] = allHeld[gID] || mode == facts.LockExclusive
			}
		}

		pos := s.prog.Position(acq.Pos)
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
			s.LockOrders = append(s.LockOrders, lockEdge{
				From:     fromID,
				To:       toID,
				FromName: fromName,
				ToName:   toName,
				FromExcl: acq.Locks[k] == facts.LockExclusive,
				ToExcl:   acq.Mode == facts.LockExclusive,
				Func:     id,
				Symbol:   symbol,
				File:     pos.Filename,
				Line:     pos.Line,
				Column:   pos.Column,
				Gates:    gates,
			})
		}
	}
}
