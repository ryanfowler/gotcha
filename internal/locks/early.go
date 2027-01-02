package locks

import (
	"fmt"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkEarly reports a function that changes data of an object, then takes the
// lock of that object, and then uses the same data with the lock held, as in
//
//	func (s *State) Fail(err error) {
//		s.setError(err) // writes s.msg
//		s.mu.Lock()
//		defer s.mu.Unlock()
//		s.notify() // reads s.msg
//	}
//
// No caller can hold the lock at the write: the function does not release the
// lock before it takes it, and would thus wait forever.
func (p *protection) checkEarly(fi *lockset.FuncInfo) {
	if fi.Fn.Parent() != nil || p.inTestFile(fi.Fn.Pos()) {
		return
	}
	for _, acq := range fi.Acquires {
		if acq.Mode != facts.LockExclusive || acq.Key.IsGlobal() || acq.Private {
			continue
		}
		if !acq.HeldState().KeepsHeld(acq.Key) {
			continue // the caller can hold the lock
		}
		c, ok := p.class(fi.Fn, acq.Key)
		if !ok || p.aliased[c] {
			continue // a pointer to a lock can be new, like the data
		}
		owner := acq.Key
		owner.FieldPath, _ = splitLast(owner.FieldPath)
		early := p.reaches(fi, owner, func(at ssa.Instruction, held lockset.Held) bool {
			return engine.Dominates(at, acq.Instr) && !held.MayHold() && held.KeepsHeld(acq.Key)
		})
		late := p.reaches(fi, owner, func(at ssa.Instruction, held lockset.Held) bool {
			return engine.Dominates(acq.Instr, at) && held.MustLocal(acq.Key)
		})
		// A function that also uses the data without the lock after that can be
		// the only one that changes the data.
		after := p.reaches(fi, owner, func(at ssa.Instruction, held lockset.Held) bool {
			return !held.MayHold() && engine.MayPrecede(acq.Instr, at, nil)
		})
		for _, w := range early {
			if !w.a.write || p.handled(w.at.Pos()) || p.handled(w.a.pos) {
				continue
			}
			if _, ok := p.ordered(w.a, c); ok {
				continue // the callers hold another lock
			}
			sameData := func(r reached) bool { return r.a.data == w.a.data }
			if slices.ContainsFunc(after, sameData) {
				continue
			}
			i := slices.IndexFunc(late, sameData)
			if i < 0 {
				continue
			}
			p.reportEarly(w, late[i], c, acq, owner)
		}
	}
}

// reached is an access that a function makes itself or through a call at at.
type reached struct {
	a  *dataAccess
	at ssa.Instruction
}

// reaches returns the accesses to the fields of object that fi makes at the
// instructions that want accepts, also through calls.
func (p *protection) reaches(fi *lockset.FuncInfo, object engine.LockKey, want func(ssa.Instruction, lockset.Held) bool) []reached {
	var out []reached
	for _, a := range p.byFn[fi.Fn] {
		if base, ok := engine.ResolveLockKey(a.object(), fi.Fn); ok && base == object && !a.private && want(a.instr, a.point.Held) {
			out = append(out, reached{a, a.instr})
		}
	}
	seen := map[*ssa.Function]bool{fi.Fn: true}
	var inCallee func(fn *ssa.Function, object engine.LockKey, at ssa.Instruction)
	inCallee = func(fn *ssa.Function, object engine.LockKey, at ssa.Instruction) {
		callee := p.infos[fn]
		if callee == nil || seen[fn] {
			return
		}
		seen[fn] = true
		for _, a := range p.byFn[fn] {
			if base, ok := engine.ResolveLockKey(a.object(), fn); ok && base == object && !a.point.Held.MayHold() {
				out = append(out, reached{a, at})
			}
		}
		for _, site := range callee.Calls {
			if !site.Async && !site.Held.MayHold() {
				for _, next := range site.Callees {
					if param, ok := paramFor(site, object); ok {
						inCallee(next, param, at)
					}
				}
			}
		}
	}
	for _, site := range fi.Calls {
		if site.Async || !want(site.Instr, site.Held) {
			continue
		}
		for _, callee := range site.Callees {
			if param, ok := paramFor(site, object); ok {
				clear(seen)
				seen[fi.Fn] = true
				inCallee(callee, param, site.Instr)
			}
		}
	}
	return out
}

// paramFor names object, a value in the caller, in the frame of the callee.
func paramFor(site *lockset.CallSite, object engine.LockKey) (engine.LockKey, bool) {
	call := site.Instr.Common()
	if call.IsInvoke() {
		return engine.LockKey{}, false
	}
	for i, arg := range call.Args {
		if k, ok := engine.ResolveLockKey(arg, site.Caller); ok && k == object {
			return engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: i}, true
		}
	}
	return engine.LockKey{}, false
}

// reportEarly reports the early write w to a field of owner. No lock protects the write from
// that of another run of the function.
func (p *protection) reportEarly(w, r reached, c lockClass, acq *lockset.LockAcquire, owner engine.LockKey) {
	p.reported[w.at.Pos()] = true
	f := report.Emit(p.pass, report.RuleProtectedData, w.at.Pos(),
		fmt.Sprintf("%s:%s", acq.Fn.RelString(p.pass.Pkg), w.a.data),
		fmt.Sprintf("%s is written here, before the function takes %s (%s); the same data is then %s with the lock held",
			w.a.data, c, p.atPos(acq.Pos), r.a.verb()),
		[]report.Evidence{
			{Pos: w.a.pos, Label: "written without the lock", Kind: report.StepConflict},
			{Pos: acq.Pos, Label: fmt.Sprintf("%s is taken here", c)},
			{Pos: r.a.pos, Label: r.a.verb() + " with the lock held", Kind: report.StepConflict},
		})
	f.Title = fmt.Sprintf("%s is written before %s is taken", w.a.data, c)
	early := claim.Access{Place: claim.PlaceAt(acq.Fn, owner), Write: true, After: p.prog.WaitsBefore(w.at), Tests: p.prog.TestsBefore(w.at)}
	p.findings = append(p.findings, claim.Of(f, &claim.Claim{Use: early, Changes: []claim.Access{early}}))
}
