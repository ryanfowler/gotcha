package locks

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// exclusiveWrites returns the writes to the field for each lock that they hold exclusively. A lock under which the field is written
// exclusively somewhere is a write lock for this field, even when the statistics are too thin to infer a guard.
func exclusiveWrites(f *fieldStats) map[guardID][]*access {
	writeLocks := make(map[guardID][]*access)
	for _, a := range f.accesses {
		if !a.counted() || a.touch.Kind != accessWrite {
			continue
		}
		for g, h := range a.guards {
			if h.mode == facts.LockExclusive {
				writeLocks[g] = append(writeLocks[g], a)
			}
		}
	}
	return writeLocks
}

// reportField sets the matrix status of every access to the field and
// reports the accesses that break the locking discipline.
func (r *runner) reportField(s *structStats, f *fieldStats) {
	writeLocks := exclusiveWrites(f)
	afterUnlock := make(map[*ssa.Function]bool) // the functions with a finding
	for _, a := range f.accesses {
		if len(a.guards) == 0 && r.orderedByFlag(s, f, a) {
			a.status, r.suppressed[a.touch.Pos] = report.CellExempt, true
			continue
		}
		if !a.counted() {
			a.status = report.CellExempt
			if a.exempt != exemptAmbiguous || r.reportUsedAgain(s, f, a, writeLocks) {
				continue
			}
			if r.cfg.wants(report.RuleUnlockedOutlier) && !afterUnlock[a.touch.Fn] {
				afterUnlock[a.touch.Fn] = r.reportAfterUnlock(s, f, a, writeLocks)
			}
			continue
		}
		a.status = report.CellNone
		if g, bad := r.writeUnderRLock(f, a, writeLocks); bad {
			a.status = report.CellRLockWrite
			if r.cfg.enabled(report.RuleWriteUnderRLock) {
				r.reportRLockWrite(s, f, a, g, writeLocks[g])
			}
			continue
		}
		applicable := f.guardsFor(a.touch)
		if len(applicable) == 0 {
			if r.reportUsedAgain(s, f, a, writeLocks) {
				continue
			}
			if r.cfg.wants(report.RuleUnlockedOutlier) && !afterUnlock[a.touch.Fn] {
				afterUnlock[a.touch.Fn] = r.reportAfterUnlock(s, f, a, writeLocks)
			}
			continue
		}
		heldExclusive, heldShared := false, false
		for _, ig := range applicable {
			if h, held := a.guards[ig.guard]; held {
				if h.mode == facts.LockExclusive {
					heldExclusive = true
				} else {
					heldShared = true
				}
			}
		}
		switch {
		case heldExclusive:
			a.status = report.CellLock
		case heldShared:
			a.status = report.CellRLock
		case !a.unlocked():
			a.status, a.exempt = report.CellExempt, exemptAmbiguous
		default:
			a.status = report.CellUnlocked
			if r.cfg.wants(report.RuleUnlockedFieldAccess) || r.cfg.wants(report.RuleUnlockedOutlier) {
				r.reportUnlocked(s, f, a, applicable, writeLocks)
			}
		}
	}
}

// checkedBefore reports whether the function of write a reads the field with
// lock g held before the write.
func (f *fieldStats) checkedBefore(a *access, g guardID) bool {
	return slices.ContainsFunc(f.accesses, func(r *access) bool {
		_, holds := r.guards[g]
		return holds && r.touch.Kind != accessWrite && r.touch.Fn == a.touch.Fn &&
			sameBase(r.touch, a.touch) && engine.Dominates(r.touch.At(), a.touch.At())
	})
}

// choosesMode reports whether the function of a also takes lock g
// exclusively, for an earlier step. The author then knows that a read lock does not exclude the same
// function: something else lets only one goroutine call it.
func (r *runner) choosesMode(a *access, g guardID) bool {
	return slices.ContainsFunc(r.releases[a.touch.Fn], func(l *lockset.LockRelease) bool {
		id, ok := guardOf(a.touch, l.Key)
		return ok && id == g && l.Mode == facts.LockExclusive && engine.MayPrecede(l.Instr, a.touch.At(), nil)
	})
}

// writeUnderRLock reports whether a is a write that holds lock g only in
// shared mode. g is the inferred guard, or a lock that every counted
// write to the field holds. At least one of these writes holds it exclusively,
// or the function first reads the field under g:
//
//	w.mu.RLock()
//	defer w.mu.RUnlock()
//	if w.done {
//		return
//	}
//	w.done = true // two calls can do this at the same time
//
// A write that also holds another lock exclusively is accepted: that
// lock may be the real write guard. A write whose lock state is not
// fully known is accepted too, and so is a write to a slice element:
// workers that each own one element can share a read lock that only
// keeps the slice from being replaced. A write to an object of a type of
// this package behind a pointer counts only if other code makes such a write with
// the lock held exclusively: otherwise the lock can protect only the pointer.
func (r *runner) writeUnderRLock(f *fieldStats, a *access, writeLocks map[guardID][]*access) (guardID, bool) {
	if a.touch.Kind != accessWrite || !a.certain() || a.touch.Element {
		return guardID{}, false
	}
	ids := slices.SortedFunc(maps.Keys(a.guards), compareGuards)
	for _, g := range ids {
		if a.guards[g].mode != facts.LockShared || a.holdsOtherExclusive(g) || r.choosesMode(a, g) {
			continue
		}
		if a.touch.Pointee && r.ownObject(f) && !slices.ContainsFunc(writeLocks[g], func(o *access) bool { return o.touch.Pointee }) {
			continue
		}
		if len(writeLocks[g]) == 0 && r.ofOtherObject(a, g) {
			continue
		}
		if f.isInferredGuard(g) || (len(writeLocks[g]) > 0 || f.checkedBefore(a, g)) && f.everyWriteHolds(g) {
			return g, true
		}
	}
	return guardID{}, false
}

// ofOtherObject reports whether guard g of access a belongs to an object that the
// struct only points to. Such a lock can protect the other object and not the struct:
//
//	it.list.mu.RLock()
//	it.next = it.list.head // each goroutine has its own iterator
func (r *runner) ofOtherObject(a *access, g guardID) bool {
	if g.global || strings.HasPrefix(g.name, "^") || a.touch.Addr == nil {
		return false
	}
	t := engine.Deref(a.touch.Addr.X.Type())
	path := splitPath(g.name)
	for depth, name := range path {
		st, ok := t.Underlying().(*types.Struct)
		if !ok {
			return false
		}
		i := 0
		for i < st.NumFields() && st.Field(i).Name() != name {
			i++
		}
		if i == st.NumFields() {
			return false
		}
		if depth == len(path)-1 {
			return r.borrowsMutex(st.Field(i))
		}
		t = engine.Deref(st.Field(i).Type())
		if st.Field(i).Embedded() {
			continue // a part of the struct
		}
		switch st.Field(i).Type().Underlying().(type) {
		case *types.Pointer, *types.Interface:
			return true
		}
	}
	return false
}

// borrowsMutex reports whether the package only stores the addresses of mutexes in
// other objects in field v:
//
//	&iterator{mu: &list.mu}
func (r *runner) borrowsMutex(v *types.Var) bool {
	if _, ok := v.Type().Underlying().(*types.Pointer); !ok {
		return false
	}
	borrows := false
	for _, field := range r.addressesOf(v) {
		if r.inTestFile(field.Pos()) {
			continue
		}
		for _, use := range *field.Referrers() {
			store, ok := use.(*ssa.Store)
			if !ok || store.Addr != field {
				continue
			}
			mutex, ok := store.Val.(*ssa.FieldAddr)
			if !ok || engine.ObjectRoot(mutex) == engine.ObjectRoot(field) {
				return false
			}
			borrows = true
		}
	}
	return borrows
}

// reportAfterUnlock reports access a if its function released a lock
// before a, and each write to the field holds that lock:
//
//	s.mu.Lock()
//	s.cancel()
//	s.mu.Unlock()
//	<-s.stopped // Serve assigns s.stopped while it holds s.mu
//
// The field has too few accesses for a guard by statistics. But the
// writes agree on a lock, and the function of a knows of that lock. It
// returns whether there is a finding.
func (r *runner) reportAfterUnlock(s *structStats, f *fieldStats, a *access, writeLocks map[guardID][]*access) bool {
	// A caller that is not known cannot hold the lock: the function would
	// wait for that lock forever. Pointee writes (e.g. d.fileCache.Close())
	// mutate the object behind a pointer field without reassigning the field
	// itself, so they are excluded here just as in reportUsedAgain.
	if a.touch.Pointee || a.unrelated || len(a.guards) > 0 || len(a.maybe) > 0 || a.touch.Ambiguous && !a.touch.OnlyCallersUnknown() {
		return false
	}
	// A change of the entries of a map does not conflict with a nil comparison.
	nilOnly := comparesMapWithNil(a)
	changesField := func(w *access) bool { return !w.touch.Pointee && !(nilOnly && w.touch.Contents) }
	for _, g := range slices.SortedFunc(maps.Keys(writeLocks), compareGuards) {
		if g.match(a.touch) != scopeSame {
			continue
		}
		var fieldWrites []*access
		for _, w := range writeLocks[g] {
			if changesField(w) {
				fieldWrites = append(fieldWrites, w)
			}
		}
		if len(fieldWrites) == 0 {
			continue
		}
		writes := 0
		for _, o := range f.accesses {
			if o.counted() && o.touch.Kind == accessWrite && changesField(o) && g.match(o.touch) != scopeDifferent {
				writes++
			}
		}
		if len(fieldWrites) != writes {
			continue
		}
		if r.isBeforeUseOutlier(a, g) || r.wgWaitDominates(a, g) || r.setBefore(s, f, a, g) || r.setByStarter(s, f, a, g) {
			continue
		}
		var relPos token.Pos
		var relLabel string
		var relMsg string
		name := r.guardName(s, f, g)
		if release := r.releaseBefore(a, g); release != nil {
			relPos = release.Pos
			relLabel = "this function releases " + name + " here"
			relMsg = fmt.Sprintf("after the function released %s", name)
		} else if callPos, calleeName := r.calleeReleaseBefore(a, g); callPos.IsValid() {
			relPos = callPos
			relLabel = fmt.Sprintf("%s acquires and releases %s here", calleeName, name)
			relMsg = fmt.Sprintf("after %s released %s", calleeName, name)
		} else {
			continue
		}
		verb := "read"
		if a.touch.Kind == accessWrite {
			verb = "written"
		}
		if r.readsInWriter(f, a) {
			r.suppressed[a.touch.Pos] = true
			return false
		}
		claim, ok := r.outlierClaim(f, a, fieldWrites)
		if !ok {
			return false
		}
		examples, evidence := r.examples(fieldWrites, "writes with "+name+" held")
		evidence = append(evidence,
			report.Evidence{Pos: relPos, Label: relLabel},
			report.Evidence{Pos: a.touch.Pos, Label: fmt.Sprintf("%s without %s", verb, name), Kind: report.StepConflict})
		r.emit(s, report.RuleUnlockedOutlier, a.touch.Pos, r.symbol(a.touch.Fn, s, f),
			fmt.Sprintf("%s.%s is %s after %s was released", s.obj.Name(), f.name, verb, name),
			fmt.Sprintf("field %s.%s is %s %s, which every write to the field holds (e.g. %s)",
				s.obj.Name(), f.name, verb, relMsg, examples), evidence, claim)
		return true
	}
	return false
}

// calleeReleaseBefore returns a dominating synchronous non-waiting call in
// a.touch.Fn to a same-package method on the exact same struct object that
// unconditionally acquires and releases lock g on every normal return path
// without returning with g held, and with no wait between the call and a. A call
// that a loop before a repeats is a wait itself: the code polls the object until
// other goroutines are done with it.
func (r *runner) calleeReleaseBefore(a *access, g guardID) (token.Pos, string) {
	if g.global || strings.HasPrefix(g.name, "^") || a.touch.Addr == nil {
		return token.NoPos, ""
	}
	fi := r.sched.infos[a.touch.Fn]
	if fi == nil {
		return token.NoPos, ""
	}
	at := a.touch.At()
	base := unwrapSoleLocal(a.touch.Addr.X)
	for _, site := range fi.Calls {
		call, ok := site.Instr.(*ssa.Call)
		if !ok || call.Call.IsInvoke() || len(call.Call.Args) == 0 {
			continue
		}
		if !engine.Dominates(call, at) || r.waits.CanWait(call) || r.waitsBetween(call, at) {
			continue
		}
		if inLoop(call.Block()) && !engine.MayPrecede(at, call, nil) {
			continue
		}
		if unwrapSoleLocal(call.Call.Args[0]) != base {
			continue
		}
		callee := staticCalleeOrigin(&call.Call)
		if callee == nil || !r.calleeAcquiresAndReleases(callee, g.name) {
			continue
		}
		return call.Pos(), callee.Name()
	}
	return token.NoPos, ""
}

// calleeAcquiresAndReleases reports whether callee is a same-package method
// that unconditionally acquires and releases lock field lockField on its
// receiver on every normal return path, without returning with it held.
func (r *runner) calleeAcquiresAndReleases(callee *ssa.Function, lockField string) bool {
	if callee == nil || callee.Signature.Recv() == nil || !canReturn(callee) ||
		callee.Pkg == nil || callee.Pkg.Pkg != r.pass.Pkg {
		return false
	}
	calleeFI := r.sched.infos[callee]
	if calleeFI == nil || len(calleeFI.Returns) > 0 {
		return false
	}
	var acqs []*lockset.LockAcquire
	for _, acq := range calleeFI.Acquires {
		if !acq.Key.IsGlobal() && acq.Key.ParamIdx == 0 && acq.Key.FieldPath == lockField {
			acqs = append(acqs, acq)
		}
	}
	var rels []*lockset.LockRelease
	for _, rel := range calleeFI.Releases {
		if !rel.Key.IsGlobal() && rel.Key.ParamIdx == 0 && rel.Key.FieldPath == lockField && !rel.MaybeDefer {
			rels = append(rels, rel)
		}
	}
	return slices.ContainsFunc(acqs, func(acq *lockset.LockAcquire) bool {
		return dominatesReturns(callee, acq.Instr) && slices.ContainsFunc(rels, func(rel *lockset.LockRelease) bool {
			return engine.Dominates(acq.Instr, rel.Instr) && dominatesReturns(callee, rel.Instr) &&
				(rel.IsDefer || !slices.ContainsFunc(acqs, func(other *lockset.LockAcquire) bool {
					return other != acq && engine.MayPrecede(rel.Instr, other.Instr, nil)
				}))
		})
	})
}

// releaseBefore returns a release of lock g that the function of a makes
// before a, or nil.
func (r *runner) releaseBefore(a *access, g guardID) *lockset.LockRelease {
	for _, release := range r.releases[a.touch.Fn] {
		if id, ok := guardOf(a.touch, release.Key); ok && id == g && engine.MayPrecede(release.At, a.touch.At(), nil) {
			return release
		}
	}
	return nil
}

// consequence returns what the access a to the field f can do without the
// lock.
func consequence(f *fieldStats, a *access) string {
	if load, ok := a.touch.At().(*ssa.UnOp); ok && a.touch.Kind != accessWrite {
		return report.ReadConsequence(load)
	}
	return report.RaceConsequence(f.v.Type())
}

// reportUnlocked reports an access without the guard. The rule tells
// whether there is proof of a defect or only a statistical outlier.
func (r *runner) reportUnlocked(s *structStats, f *fieldStats, a *access, applicable []inferredGuard, writeLocks map[guardID][]*access) {
	if r.readsInWriter(f, a) {
		r.suppressed[a.touch.Pos] = true
		return
	}
	var ig inferredGuard
	var locked *access
	var beforeLock bool
	loadsOnly := make(map[guardID]bool) // the locks that a does not need
	for _, cand := range applicable {
		l, b := r.provenUnlocked(s, f, a, cand.guard)
		if l != nil && r.setBeforeStart(s, f, a, cand.guard) {
			return
		}
		if l != nil && r.loadsReference(s, f, a, cand.guard) {
			loadsOnly[cand.guard] = true
			continue // the access is no defect for this lock
		}
		if l != nil && (locked == nil || cand.protected > ig.protected) {
			ig, locked, beforeLock = cand, l, b
		}
	}
	if locked == nil {
		if r.reportUsedAgain(s, f, a, writeLocks) {
			return
		}
		ig = applicable[0]
		for _, cand := range applicable[1:] {
			if cand.protected > ig.protected {
				ig = cand
			}
		}
	}
	rule := report.RuleUnlockedOutlier
	if locked != nil {
		rule = report.RuleUnlockedFieldAccess
	} else if r.isBeforeUseOutlier(a, ig.guard) || r.wgWaitDominates(a, ig.guard) || r.safePointeeOnlyRead(s, f, a) || r.isPoolPutReset(a) ||
		loadsOnly[ig.guard] || r.loadsReference(s, f, a, ig.guard) || r.onlyReceives(s, f, a, ig.guard) || r.setBefore(s, f, a, ig.guard) || r.startsUse(s, f, a) ||
		r.isConfigured(s, f, ig.guard) || a.touch.Kind == accessWrite && isSetter(a.touch.Fn) && returnsReceiver(a.touch.Fn) ||
		r.setByStarter(s, f, a, ig.guard) {
		return
	}
	if !r.cfg.wants(rule) {
		return
	}
	verb := "read"
	if a.touch.Kind == accessWrite {
		verb = "written"
	}
	var guarded []*access
	for _, o := range f.accesses {
		if _, ok := o.guards[ig.guard]; ok && o.counted() {
			guarded = append(guarded, o)
		}
	}
	claim := r.claim(a, guarded)
	if rule == report.RuleUnlockedOutlier {
		var ok bool
		if claim, ok = r.outlierClaim(f, a, guarded); !ok {
			return
		}
	}
	examples, evidence := r.examples(guarded, "holds "+ig.name)
	msg := fmt.Sprintf("field %s.%s is %s without holding %s (guarded in %d/%d accesses; e.g. %s)",
		s.obj.Name(), f.name, verb, ig.name, ig.protected, ig.total, examples)
	title := fmt.Sprintf("%s.%s is %s without %s, which guards %d of %d accesses",
		s.obj.Name(), f.name, verb, ig.name, ig.protected, ig.total)
	if locked != nil {
		line := r.pass.Fset.Position(locked.touch.Pos).Line
		if beforeLock {
			msg = fmt.Sprintf("field %s.%s is %s without holding %s, which the function acquires for the same field at line %d (guarded in %d/%d accesses; e.g. %s)",
				s.obj.Name(), f.name, verb, ig.name, line, ig.protected, ig.total, examples)
			title = fmt.Sprintf("%s.%s is %s before %s is acquired", s.obj.Name(), f.name, verb, ig.name)
		} else {
			msg = fmt.Sprintf("field %s.%s is %s without holding %s, which the function held for the same field at line %d and then released (guarded in %d/%d accesses; e.g. %s)",
				s.obj.Name(), f.name, verb, ig.name, line, ig.protected, ig.total, examples)
			title = fmt.Sprintf("%s.%s is %s after %s was released", s.obj.Name(), f.name, verb, ig.name)
		}
		evidence = append(evidence, report.Evidence{Pos: locked.touch.Pos, Label: "this function holds " + ig.name + " here"})
	}
	evidence = append(evidence, report.Evidence{Pos: a.touch.Pos, Label: fmt.Sprintf("%s without %s", verb, ig.name), Kind: report.StepConflict})
	if finding := r.emit(s, rule, a.touch.Pos, r.symbol(a.touch.Fn, s, f), title, msg, evidence, claim); finding != nil {
		finding.Consequence = consequence(f, a)
	}
}

func (r *runner) reportRLockWrite(s *structStats, f *fieldStats, a *access, g guardID, exclusive []*access) {
	name := r.guardName(s, f, g)
	var detail string
	var evidence []report.Evidence
	if len(exclusive) > 0 {
		var examples string
		examples, evidence = r.examples(exclusive, "writes with "+name+" held exclusively")
		detail = fmt.Sprintf("written under the write lock in %d other place(s); e.g. %s", len(exclusive), examples)
	} else if ig, ok := f.inferredFor(g); ok {
		detail = fmt.Sprintf("guarded in %d/%d accesses", ig.protected, ig.total)
	} else {
		detail = "the function checks the field under the same read lock"
	}
	lock := a.guards[g].key
	write := &report.ReadLockWrite{
		Func:     engine.Frame(a.touch.Fn).RelString(r.pass.Pkg),
		Lock:     lock.PkgPath + "." + lock.String(),
		LockName: name,
		Field:    s.obj.Name() + "." + f.name,
		Why:      detail,
	}
	evidence = append(evidence, report.Evidence{Pos: a.touch.Pos, Label: "written with only a read lock held", Kind: report.StepConflict})
	if finding := r.emit(s, report.RuleWriteUnderRLock, a.touch.Pos, r.symbol(a.touch.Fn, s, f), write.Title(), write.Message(), evidence, r.claim(a, []*access{a})); finding != nil {
		finding.Consequence, finding.Write = consequence(f, a), write
	}
}

// reportOutliers reports the call sites that invoke a helper without a
// lock that nearly all other call sites hold. A site is reported only if
// the missing lock guards a field that the helper accesses: a helper
// that merely happens to run under a lock is not evidence.
func (r *runner) reportOutliers() {
	for _, o := range r.locks.Outliers {
		if !r.cfg.IncludeTests && r.inTestFile(o.Site.Instr.Pos()) {
			continue
		}
		var hit *access
		var hitField *fieldStats
		var guard guardID
		for _, at := range o.Affected {
			a := r.byTouch[at.Touch]
			if a == nil || !a.counted() {
				continue
			}
			f := r.fieldOf[a]
			g, ok := guardOf(a.touch, at.Lock)
			if ok && r.guards(f, a.touch, g) && !r.otherLockGuards(f, a) {
				hit, hitField, guard = a, f, g
				break
			}
		}
		if hit == nil {
			continue
		}
		s := r.structs[hit.touch.Field.TypeName]
		if s.skip != "" || r.isConfigured(s, hitField, guard) {
			continue
		}
		callee := o.Callee.Name()
		msg := fmt.Sprintf("call to %s without holding %s, which %d of %d call sites hold; %s accesses field %s.%s",
			callee, r.guardName(s, hitField, guard), o.Holders, o.Total, callee, s.obj.Name(), hitField.name)
		evidence := []report.Evidence{{Pos: hit.touch.Pos, Label: fmt.Sprintf("%s accesses %s.%s here", callee, s.obj.Name(), hitField.name)}}
		symbol := fmt.Sprintf("%s:%s", engine.Frame(o.Site.Caller).RelString(r.pass.Pkg), callee)
		evidence = append(evidence, report.Evidence{Pos: o.Site.Instr.Pos(), Label: fmt.Sprintf("%s called without %s", callee, r.guardName(s, hitField, guard)), Kind: report.StepConflict})
		title := fmt.Sprintf("%s is called without %s, which %d of %d call sites hold", callee, r.guardName(s, hitField, guard), o.Holders, o.Total)
		r.emit(s, report.RuleUnlockedOutlier, o.Site.Instr.Pos(), symbol, title, msg, evidence, nil)
	}
}

// otherLockGuards reports whether a different lock than that of an outlier call
// protects field f, also at this call: each access holds it, and each
// write holds it exclusively. Access a is the one that the call makes. A lock
// that some call of a helper of f does not hold protects nothing: the accesses
// of the helper only seem to hold it.
//
//	s.mu.Lock()
//	s.count = n
//	s.showLocked() // the other callers also hold s.reloadMu
//	s.mu.Unlock()
func (r *runner) otherLockGuards(f *fieldStats, a *access) bool {
	for g := range a.guards {
		missing := slices.ContainsFunc(r.locks.Outliers, func(x lockset.Outlier) bool {
			return slices.ContainsFunc(x.Affected, func(at lockset.AffectedTouch) bool {
				b := r.byTouch[at.Touch]
				if b == nil || r.fieldOf[b] != f {
					return false
				}
				id, ok := guardOf(b.touch, at.Lock)
				return !ok || id == g
			})
		})
		if !missing && !slices.ContainsFunc(f.accesses, func(x *access) bool {
			h, holds := x.guards[g]
			return x.counted() && (!holds || x.maybe[g] || x.touch.Kind == accessWrite && h.mode != facts.LockExclusive)
		}) {
			return true
		}
	}
	return false
}

// guards reports whether lock g guards field f for the purpose of an
// outlier call: g is the inferred guard of f, or f has too few accesses
// for an inference and every access with a known lock state holds g.
// The second case covers a field that only the helper accesses. The
// call sites of the helper are then the statistical evidence.
func (r *runner) guards(f *fieldStats, t *lockset.Touch, g guardID) bool {
	if applicable := f.guardsFor(t); len(applicable) > 0 {
		return slices.ContainsFunc(applicable, func(ig inferredGuard) bool {
			return ig.guard == g
		})
	}
	for _, a := range f.accesses {
		if _, holds := a.guards[g]; a.counted() && !holds && a.unlocked() && g.match(a.touch) != scopeDifferent {
			return false
		}
	}
	return true
}

// handled reports whether the access at pos needs no other finding: it has one,
// or it cannot be a defect.
func (r *runner) handled(pos token.Pos) bool { return r.reported[pos] || r.suppressed[pos] }

// emit reports one finding. A position is reported once.
//
// A finding with a claim is more certain if the whole program proves the claim.
func (r *runner) emit(s *structStats, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence, about *claim.Claim) *claim.Finding {
	if r.handled(pos) {
		return nil
	}
	about, ok := r.settles(rule, about)
	if !ok {
		return nil
	}
	s.findings++
	f := report.Emit(r.pass, rule, pos, symbol, msg, evidence)
	f.Title = title
	f.Struct = s.obj.Name()
	found := claim.Of(f, about)
	if found.Final() {
		r.reported[pos] = true
	}
	r.findings = append(r.findings, found)
	return &r.findings[len(r.findings)-1]
}

// settles returns the claim of a finding of a rule. If the run reports the rule
// only with support, the finding then depends on the claim. It returns false if the
// run does not report the rule.
func (r *runner) settles(rule string, about *claim.Claim) (*claim.Claim, bool) {
	if r.cfg.enabled(rule) {
		return about, true
	}
	return claim.NeedSupport(about), r.cfg.IfSupported[rule]
}

// outlierClaim returns the claim of an unlocked-access-outlier finding for
// access a. It returns false if the finding must not be made.
//
// Code that a program wrote is not reported: the user cannot correct it
// there. Its accesses still count as evidence for the guard.
//
// A read by the run that does every write cannot see a write in progress:
// the run waits for its own writes. The goroutine that owns a field often
// writes it under the lock for its readers, and then reads it without the
// lock. Such a read is a defect only if two runs of that code can use the
// same object at the same time, as two requests can. Only the whole program
// shows this, so the finding then needs a proof.
func (r *runner) outlierClaim(f *fieldStats, a *access, others []*access) (*claim.Claim, bool) {
	if r.inGeneratedFile(a.touch.Pos) {
		return nil, false
	}
	about := r.claim(a, others)
	if about != nil {
		about.Private = r.privateIfCalled(a)
	}
	if a.touch.Kind == accessWrite || !r.ownWrites(f, a) {
		return about, true
	}
	if about == nil {
		return nil, false // nothing can prove the finding
	}
	about.Needs = claim.Proof
	return about, true
}

// privateIfCalled returns the parameter of the function of access a that
// makes the access private: the access is to a field of the object that the
// parameter points to, and the object is new if the parameter gets a new
// object. It returns nil if there is no such parameter. Only the
// whole program can show what the callers pass; see claim.Claim.
func (r *runner) privateIfCalled(a *access) *claim.Place {
	return r.privateParamAt(r.sched.infos[a.touch.Fn], a.touch.Addr, a.touch.At())
}

// privateParamAt returns the parameter of fi.Fn that makes a direct field
// access at addr private if every caller passes a new object for that
// parameter. Only a field of the object itself counts; an object that the new
// object points to can be shared.
func (r *runner) privateParamAt(fi *lockset.FuncInfo, addr *ssa.FieldAddr, at ssa.Instruction) *claim.Place {
	if fi == nil || addr == nil || at == nil {
		return nil
	}
	var x ssa.Value = addr
	for {
		fa, ok := x.(*ssa.FieldAddr)
		if !ok {
			break
		}
		x = fa.X
	}
	if load, ok := x.(*ssa.UnOp); ok && load.Op == token.MUL {
		x = paramIn(load.X) // a closure of the function captures the parameter
	}
	param, ok := x.(*ssa.Parameter)
	if !ok || param.Parent() != fi.Fn {
		return nil
	}
	i := slices.Index(fi.Fn.Params, param)
	if !fi.NewIfParamAt(i, addr, at) {
		return nil
	}
	place := claim.PlaceAt(fi.Fn, engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: i})
	return &place
}

// paramIn returns the parameter that the local variable cell holds, if the
// function stores only that parameter in it, and other code only reads the
// variable. It returns nil otherwise. A closure that only reads the variable
// can use it.
func paramIn(cell ssa.Value) ssa.Value {
	alloc, ok := cell.(*ssa.Alloc)
	if !ok || alloc.Referrers() == nil {
		return nil
	}
	var param *ssa.Parameter
	for _, ref := range *alloc.Referrers() {
		switch r := ref.(type) {
		case *ssa.Store:
			p, ok := r.Val.(*ssa.Parameter)
			if !ok || r.Addr != alloc || param != nil && p != param {
				return nil
			}
			param = p
		case *ssa.MakeClosure:
			for i, b := range r.Bindings {
				if fv := r.Fn.(*ssa.Function).FreeVars[i]; b == alloc && fv.Referrers() != nil && !onlyReads(*fv.Referrers()) {
					return nil
				}
			}
		default:
			if !onlyReads([]ssa.Instruction{ref}) {
				return nil
			}
		}
	}
	if param == nil {
		return nil
	}
	return param
}

// onlyReads reports whether each of the uses of a variable reads it.
func onlyReads(uses []ssa.Instruction) bool {
	for _, use := range uses {
		switch u := use.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if u.Op != token.MUL {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ownWrites reports whether the one run that executes access a also does every
// write to field f, and nothing else does a write. See schedule.onlyRun. Writes
// before the object is shared and writes in tests do not count. A write that
// is exempt for another reason, such as an unknown lock state, still counts:
// another goroutine can do it.
func (r *runner) ownWrites(f *fieldStats, a *access) bool {
	sched := r.sched
	run, ok := sched.onlyRun(a.touch.Fn)
	if !ok {
		return false
	}
	writes := 0
	for _, o := range f.accesses {
		switch {
		case o.touch.Kind != accessWrite || o.touch.Pointee:
			continue
		case o.exempt == exemptTest || o.exempt == exemptConstructor || o.exempt == exemptImmutable:
			continue
		}
		if other, ok := sched.onlyRun(o.touch.Fn); !ok || other != run {
			return false
		}
		writes++
	}
	return writes > 0
}

// ordersUse tells whether the function of access a shows that a write of the
// field possibly cannot come at the same time. The function waits before a, it
// stops the writers, or it saw a value that no code removes, such as an error
// that closes the object.
func (r *runner) ordersUse(a *access) engine.Wait {
	waits := r.prog.WaitsBefore(a.touch.At())
	if waits == engine.Waits {
		return waits
	}
	s, f := r.structs[a.touch.Field.TypeName], r.fieldOf[a]
	var writes []*access
	for _, o := range f.accesses {
		if o.touch.Kind == accessWrite && !o.touch.Private && (!o.touch.InTest || r.cfg.IncludeTests) {
			writes = append(writes, o)
		}
	}
	if stopsWriters(s, f, a, writes) || runsIfSet(s, f, a) && !slices.ContainsFunc(writes, storesZero) {
		return engine.Waits
	}
	return waits
}

// claim states that access a runs while other code does one of the writes
// among others. It returns nil if the code does not name the object of a, or if
// all the writes come after a: nothing then supports the finding.
func (r *runner) claim(a *access, others []*access) *claim.Claim {
	if !a.touch.BaseOK {
		return nil
	}
	c := &claim.Claim{Use: claim.Access{Place: claim.PlaceAt(a.touch.Fn, a.touch.Base), Write: a.touch.Kind == accessWrite, After: r.ordersUse(a), Tests: r.prog.TestsBefore(a.touch.At()), Locks: a.touch.HeldState().Names(a.touch.Fn)}}
	for _, o := range others {
		if o.counted() && o.touch.Kind == accessWrite && o.touch.BaseOK && !r.sched.startsLater(o.touch.At(), a.touch.At()) {
			c.Changes = append(c.Changes, claim.Access{Place: claim.PlaceAt(o.touch.Fn, o.touch.Base), Write: true, After: r.prog.WaitsBefore(o.touch.At()), Tests: r.prog.TestsBefore(o.touch.At()), Locks: o.touch.HeldState().Names(o.touch.Fn)})
		}
	}
	for _, o := range r.fieldOf[a].accesses {
		if o.touch.Kind == accessWrite && o.exempt != exemptTest && o.exempt != exemptConstructor && o.exempt != exemptImmutable {
			c.Writers = append(c.Writers, claim.FuncID(o.touch.Fn))
		}
	}
	if len(c.Changes) == 0 {
		return nil
	}
	return c
}

// examples formats up to two accesses as "Get at store.go:42" and returns
// them as evidence steps as well.
func (r *runner) examples(accesses []*access, label string) (string, []report.Evidence) {
	sorted := slices.Clone(accesses)
	slices.SortFunc(sorted, r.byPosition)
	var parts []string
	var evidence []report.Evidence
	seen := make(map[string]bool)
	for _, a := range sorted {
		// Prefer examples from different functions.
		name := engine.Frame(a.touch.Fn).Name()
		if seen[name] && len(sorted) > 2 {
			continue
		}
		seen[name] = true
		parts = append(parts, fmt.Sprintf("%s at %s", name, r.atPos(a.touch.Pos)))
		evidence = append(evidence, report.Evidence{Pos: a.touch.Pos, Label: name + " " + label})
		if len(parts) == 2 {
			break
		}
	}
	return strings.Join(parts, ", "), evidence
}

func (r *runner) symbol(fn *ssa.Function, s *structStats, f *fieldStats) string {
	return fmt.Sprintf("%s:%s.%s", engine.Frame(fn).RelString(r.pass.Pkg), s.obj.Name(), f.name)
}
