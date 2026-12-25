package locks

import (
	"fmt"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

type onceDoSite struct {
	fi    *lockset.FuncInfo
	instr ssa.CallInstruction
	recv  ssa.Value
	cb    ssa.Value
}

func isOnceDoCall(instr ssa.CallInstruction) (recv, cb ssa.Value, ok bool) {
	common := instr.Common()
	if common.IsInvoke() || len(common.Args) != 2 {
		return nil, nil, false
	}
	callee := common.StaticCallee()
	if callee == nil {
		return nil, nil, false
	}
	m, ok := callee.Object().(*types.Func)
	if !ok || m.Name() != "Do" || m.Pkg() == nil || m.Pkg().Path() != "sync" {
		return nil, nil, false
	}
	r := m.Signature().Recv()
	if r == nil {
		return nil, nil, false
	}
	t := types.Unalias(r.Type())
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	named, ok := t.(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Name() != "Once" {
		return nil, nil, false
	}
	return common.Args[0], common.Args[1], true
}

// checkSyncOnceDeadlocks reports recursive sync.Once.Do calls where the
// callback passed to o.Do(f) unconditionally calls o.Do(...) on the same
// sync.Once directly or through a chain of unconditional static calls.
func (ds *deadlockState) checkSyncOnceDeadlocks() {
	var sites []onceDoSite
	for _, fi := range ds.r.locks.Funcs {
		if fi.Opaque || len(fi.Calls) == 0 {
			continue
		}
		for _, cs := range fi.Calls {
			if cs.Async {
				continue
			}
			recv, cb, ok := isOnceDoCall(cs.Instr)
			if !ok {
				continue
			}
			if engine.Excluded(cs.Instr.Block()) || ds.r.prog.AfterNoReturn(cs.Instr) {
				continue
			}
			sites = append(sites, onceDoSite{fi: fi, instr: cs.Instr, recv: recv, cb: cb})
		}
	}
	if len(sites) == 0 {
		return
	}

	uncond := ds.buildUncondOnceDos(sites)
	for _, s := range sites {
		if !ds.r.cfg.IncludeTests && ds.r.inTestFile(s.instr.Pos()) {
			continue
		}
		if ds.hasReassignedLink(s.recv) {
			continue
		}
		cbFn := resolveFuncOrBoundMethod(ds.r.locks.Package, s.cb)
		if cbFn == nil {
			continue
		}

		// Case A: local var once sync.Once captured by an inline closure.
		if alloc, ok := s.recv.(*ssa.Alloc); ok {
			if mc, isMC := s.cb.(*ssa.MakeClosure); isMC && cbFn.Parent() != nil {
				if innerPos, hit := findDirectLocalOnceDo(cbFn, mc, alloc); hit {
					evidence := []report.Evidence{
						{Pos: s.instr.Pos(), Label: "sync.Once.Do entered here"},
						{Pos: innerPos, Label: "same sync.Once.Do called recursively here", Kind: report.StepConflict},
					}
					ds.emit(s.fi.Fn, report.RuleSelfDeadlock, innerPos, "once",
						"sync.Once.Do is called recursively on the same sync.Once",
						fmt.Sprintf("sync.Once.Do entered at %s recursively calls Do on the same sync.Once here, causing a self-deadlock",
							ds.r.atPos(s.instr.Pos())),
						evidence)
				}
			}
			continue
		}

		outerKey, ok := engine.ResolveLockKey(s.recv, s.fi.Fn)
		if !ok {
			continue
		}
		// Resolve receiver binding when s.cb is a bound method (e.g. s.once.Do(s.doInit)).
		var boundRecv ssa.Value
		if mc, isMC := s.cb.(*ssa.MakeClosure); isMC {
			if fn, ok := mc.Fn.(*ssa.Function); ok && strings.HasPrefix(fn.Synthetic, "bound method") && len(mc.Bindings) > 0 {
				boundRecv = mc.Bindings[0]
			}
		}

		for _, uo := range uncond[cbFn] {
			mapped, ok := mapOnceKeyFromCallback(uo.key, cbFn, s.fi.Fn, boundRecv)
			if !ok || mapped != outerKey {
				continue
			}
			name := lockDisplayName(s.fi.Fn, outerKey)
			evidence := []report.Evidence{
				{Pos: s.instr.Pos(), Label: fmt.Sprintf("%s.Do entered here", name)},
			}
			hops := reconstructHops(uncond, uo)
			for _, hop := range hops {
				evidence = append(evidence, report.Evidence{
					Pos:   hop.pos,
					Label: fmt.Sprintf("calls %s", hop.name),
					Kind:  report.StepCall,
				})
			}
			evidence = append(evidence, report.Evidence{
				Pos:   uo.pos,
				Label: fmt.Sprintf("%s.Do called recursively here", name),
				Kind:  report.StepConflict,
			})
			ds.emit(s.fi.Fn, report.RuleSelfDeadlock, uo.pos, name,
				fmt.Sprintf("%s.Do is called recursively", name),
				fmt.Sprintf("%s.Do entered at %s recursively calls %s.Do here, causing a self-deadlock",
					name, ds.r.atPos(s.instr.Pos()), name),
				evidence)
			break
		}
	}
}

func (ds *deadlockState) buildUncondOnceDos(sites []onceDoSite) map[*ssa.Function][]uncondOp {
	var direct []uncondOp
	for _, s := range sites {
		if !unconditionalInstr(s.fi.Fn, s.instr) || ds.hasReassignedLink(s.recv) {
			continue
		}
		key, ok := engine.ResolveLockKey(s.recv, s.fi.Fn)
		if !ok {
			continue
		}
		direct = append(direct, uncondOp{fn: s.fi.Fn, key: key, pos: s.instr.Pos()})
	}

	callersOf := ds.certainCallers(func(_ *lockset.FuncInfo, call ssa.CallInstruction) bool {
		_, _, isOnce := isOnceDoCall(call)
		return !isOnce
	})

	return ds.spreadToCallers(direct, callersOf, nil)
}

func mapOnceKeyFromCallback(k engine.LockKey, cbFn, callerFn *ssa.Function, boundRecv ssa.Value) (engine.LockKey, bool) {
	if k.IsGlobal() {
		return k, true
	}
	// Inline closure shares the enclosing frame's LockKey.
	if cbFn.Parent() != nil && engine.Frame(cbFn) == engine.Frame(callerFn) {
		return k, true
	}
	// Bound method: ParamIdx 0 maps to boundRecv in callerFn.
	if boundRecv != nil && k.Origin == engine.LockOriginParamField && k.ParamIdx == 0 {
		baseKey, ok := engine.ResolveLockKey(boundRecv, callerFn)
		if !ok {
			return engine.LockKey{}, false
		}
		if k.FieldPath == "" {
			return baseKey, true
		}
		return baseKey.Append(k.FieldPath), true
	}
	return engine.LockKey{}, false
}

func findDirectLocalOnceDo(cbFn *ssa.Function, mc *ssa.MakeClosure, alloc *ssa.Alloc) (token.Pos, bool) {
	fvIdx := -1
	for i, b := range mc.Bindings {
		if b == alloc {
			fvIdx = i
			break
		}
	}
	if fvIdx < 0 || fvIdx >= len(cbFn.FreeVars) {
		return token.NoPos, false
	}
	fv := cbFn.FreeVars[fvIdx]
	for _, blk := range cbFn.Blocks {
		for _, instr := range blk.Instrs {
			ci, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			if _, isGo := instr.(*ssa.Go); isGo {
				continue
			}
			recv, _, ok := isOnceDoCall(ci)
			if !ok || recv != fv {
				continue
			}
			if !engine.Excluded(blk) && unconditionalInstr(cbFn, instr) {
				return instr.Pos(), true
			}
		}
	}
	return token.NoPos, false
}
