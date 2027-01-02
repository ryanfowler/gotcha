package locks

import (
	"fmt"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkReplaced reports a goroutine that reads data which its starter
// replaces each time that it runs, as in
//
//	func (s *Server) restart() {
//		if old := s.http; old != nil {
//			old.Close()
//		}
//		s.http = newServer()
//		go func() { s.http.Serve() }()
//	}
//
// The goroutine of one run can read the data when the next run replaces it.
// The use of the old value shows that the function runs more than one time.
func (p *protection) checkReplaced(d datum) {
	seen := make(map[*ssa.Function]bool) // one finding for each starter
	for _, r := range p.data[d] {
		if r.write || r.private || r.point.LocalUnknown || p.handled(r.pos) || p.waitsBefore(r.instr, nil) {
			continue
		}
		for _, start := range p.sched.starts[r.fi.Fn] {
			w := p.replaces(d, start.Instr)
			if w == nil || seen[w.fi.Fn] || w.fi.Fn == r.fi.Fn || commonLock(w, r) || p.joins(start.Instr) || p.joinsOld(r, w) {
				continue
			}
			seen[w.fi.Fn] = true
			p.reportReplaced(r, w, start.Instr)
			break
		}
	}
}

// replaces returns the write of d that the function of start makes before
// start, if the function compares the old value of d with nil and uses it.
func (p *protection) replaces(d datum, start ssa.Instruction) *dataAccess {
	for _, w := range p.byFn[start.Parent()] {
		if !w.write || w.private || w.data != d || setOnce(w) || !engine.Dominates(w.instr, start) {
			continue
		}
		var uses valueUses
		for _, old := range p.byFn[start.Parent()] {
			if v, ok := old.instr.(ssa.Value); ok && !old.write && old.data == d && engine.MayPrecede(old.instr, w.instr, nil) {
				uses.add(v, nil)
			}
		}
		if uses.checked && uses.used {
			return w
		}
	}
	return nil
}

// valueUses tells what the code does with a value.
type valueUses struct {
	checked bool // the code compares the value with nil
	used    bool // the code does something else with it
}

// add adds the uses of v. It follows v through a variable, also into the
// closures that use the variable.
func (u *valueUses) add(v ssa.Value, seen map[ssa.Value]bool) {
	if seen[v] {
		return
	}
	if seen == nil {
		seen = make(map[ssa.Value]bool)
	}
	seen[v] = true
	for _, use := range *v.Referrers() {
		switch use := use.(type) {
		case *ssa.DebugRef:
		case *ssa.BinOp:
			x, ok1 := use.X.(*ssa.Const)
			y, ok2 := use.Y.(*ssa.Const)
			u.checked = u.checked || ok1 && x.IsNil() || ok2 && y.IsNil()
		case *ssa.Store:
			cell, ok := use.Addr.(*ssa.Alloc)
			if ok && use.Val == v {
				u.add(cell, seen)
			} else if use.Val == v {
				u.used = true
			}
		case *ssa.UnOp:
			if use.Op == token.MUL && isVariable(v) {
				u.add(use, seen)
			} else {
				u.used = true
			}
		case *ssa.MakeClosure:
			for i, binding := range use.Bindings {
				if binding == v {
					u.add(use.Fn.(*ssa.Function).FreeVars[i], seen)
				}
			}
		default:
			u.used = true
		}
	}
}

func isVariable(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
		return true
	}
	return false
}

// joins reports whether the function of start waits for something after start.
func (p *protection) joins(start ssa.Instruction) bool {
	return engine.AnyInstr(start.Parent(), func(instr ssa.Instruction) bool {
		return waits(instr) && engine.MayPrecede(start, instr, nil)
	})
}

// joinsOld reports whether the starter waits for the goroutine of its previous run, which
// makes the read r, before the write w replaces the data. The starter keeps a lock from the
// wait to w, so two runs cannot do this at the same time. A way on which the field has no old
// value needs no wait, if no other code changes the field.
func (p *protection) joinsOld(r, w *dataAccess) bool {
	field, ok := w.base.(*ssa.FieldAddr)
	ends := p.endSignals(r.fi.Fn, r.instr, variable(r.base))
	if !ok || len(ends) == 0 || slices.ContainsFunc(p.data[w.data], func(o *dataAccess) bool { return o.write && !o.private && o != w }) {
		return false
	}
	joins := func(instr ssa.Instruction) bool { return waitsFor(instr, field, ends) && keepsLock(instr, w) }
	noOld := func(from, to *ssa.BasicBlock) bool {
		branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
		if !ok {
			return false
		}
		v, zero, _ := zeroTest(branch.Cond, to == from.Succs[0])
		old := fieldLoadedBy(v)
		return zero && old != nil && variable(old) == variable(field) && fieldVarOf(old) == fieldVarOf(field) &&
			keepsLock(v.(*ssa.UnOp), w)
	}
	return !engine.Reaches(w.fi.Fn.Blocks[0].Instrs[0], w.instr, joins, noOld)
}

// keepsLock reports whether the starter takes a lock exclusively before the instruction at,
// and does not release it before the write w.
func keepsLock(at ssa.Instruction, w *dataAccess) bool {
	return slices.ContainsFunc(w.fi.Acquires, func(acq *lockset.LockAcquire) bool {
		if acq.Mode != facts.LockExclusive || !engine.Dominates(acq.Instr, at) || !w.point.Held.MustLocal(acq.Key) {
			return false
		}
		released := releases(w.fi, acq.Key)
		return !engine.AnyInstr(w.fi.Fn, func(instr ssa.Instruction) bool {
			return released(instr) && engine.MayPrecede(acq.Instr, instr, nil) && engine.MayPrecede(instr, w.instr, nil)
		})
	})
}

// commonLock reports whether two accesses can hold the same lock.
func commonLock(a, b *dataAccess) bool {
	for c := range b.locks {
		if _, ok := a.locks[c]; ok || a.maybe[c] {
			return true
		}
	}
	for c := range b.maybe {
		if _, ok := a.locks[c]; ok || a.maybe[c] {
			return true
		}
	}
	return false
}

func (p *protection) reportReplaced(r, w *dataAccess, start ssa.Instruction) {
	p.reported[r.pos] = true
	starter := engine.Frame(start.Parent()).Name()
	f := report.Emit(p.pass, report.RuleProtectedData, r.pos,
		fmt.Sprintf("%s:%s", engine.Frame(r.fi.Fn).RelString(p.pass.Pkg), r.data),
		fmt.Sprintf("this goroutine reads %s, but %s replaces it (%s) when it runs again; pass the value to the goroutine",
			r.data, starter, p.atPos(w.pos)),
		[]report.Evidence{
			{Pos: w.pos, Label: "replaced here", Kind: report.StepConflict},
			{Pos: start.Pos(), Label: "the goroutine starts here"},
			{Pos: r.pos, Label: "read here", Kind: report.StepConflict},
		})
	f.Title = fmt.Sprintf("%s is replaced while a goroutine reads it", r.data)
	p.findings = append(p.findings, claim.Of(f, nil))
}
