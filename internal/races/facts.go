package races

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

const (
	maxFactAccesses = 40
	maxFactSpawns   = 10
)

func skipFactPkg(path string) bool {
	if path == "net/url" {
		return false
	}
	if purePackages[path] {
		return true
	}
	switch path {
	case "sync", "sync/atomic", "testing", "testing/synctest", "internal/synctest",
		"golang.org/x/sync/errgroup":
		return true
	}
	return strings.HasPrefix(path, "internal/") || strings.HasPrefix(path, "runtime/")
}

// exportFacts exports compact RaceSummary facts for exported functions and
// methods of the current package so callers in other packages can analyze
// cross-package synchronization and data races.
func (c *checker) exportFacts() {
	if skipFactPkg(c.pass.Pkg.Path()) {
		return
	}
	for _, fn := range c.prog.Funcs {
		if fn.Parent() != nil || len(fn.Blocks) == 0 || c.skip(fn.Pos()) {
			continue
		}
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj == nil || obj.Pkg() != c.pass.Pkg || !obj.Exported() {
			continue
		}
		if fn.Name() == "init" || strings.HasPrefix(fn.Name(), "init#") {
			continue
		}
		ord := c.orders.funcs[fn]
		f := c.flow(fn)
		rs := &facts.RaceSummary{
			Acquire: uint8(ord.acquire),
			Release: uint8(ord.release),
			Through: uint16(f.through()),
		}
		if s := c.summary(fn, nil); s != nil {
			rs.Ends = s.ends
			retObjs := c.returnedObjects(s)
			for _, a := range c.certainAccesses(s) {
				if ra, ok := encodeAccess(fn, retObjs, a, s.free[a.at], s.after[a.at]); ok {
					rs.Accesses = append(rs.Accesses, ra)
					if len(rs.Accesses) >= maxFactAccesses {
						break
					}
				}
			}
			for _, g := range c.certainSpawns(s) {
				if len(rs.Spawns) >= maxFactSpawns {
					break
				}
				var spAccesses []facts.RaceAccess
				for _, a := range g.accesses {
					if ra, ok := encodeAccess(fn, retObjs, a, everySignal, 0); ok {
						spAccesses = append(spAccesses, ra)
						if len(spAccesses) >= maxFactAccesses {
							break
						}
					}
				}
				if len(spAccesses) == 0 {
					continue
				}
				rs.Spawns = append(rs.Spawns, facts.RaceSpawn{
					Starts:   uint16(s.free[g.at] & g.starts),
					Leaves:   uint16(g.leaves & s.leaves(g.at)),
					Accesses: spAccesses,
				})
			}
			rs.Callbacks = c.encodeCallbacks(s)
		}
		c.pass.ExportObjectFact(obj, rs)
	}
}

// returnedObjects maps each object that every return of s returns (or nil)
// to its return-value index.
func (c *checker) returnedObjects(s *summary) map[ssa.Value]int {
	n := s.fn.Signature.Results().Len()
	if n == 0 {
		return nil
	}
	var out map[ssa.Value]int
	for i := range n {
		var object ssa.Value
		same := true
		for _, ret := range s.returns() {
			if i >= len(ret.Results) {
				same = false
				break
			}
			if k, ok := ret.Results[i].(*ssa.Const); ok && k.Value == nil {
				continue
			}
			l, ok := c.locator().Locate(ret.Results[i])
			if !ok || l.Path != "" || (object != nil && object != l.Root) {
				same = false
				break
			}
			object = l.Root
		}
		if !same || object == nil {
			continue
		}
		if out == nil {
			out = make(map[ssa.Value]int)
		}
		out[object] = i
	}
	return out
}

// encodeCallbacks finds function-typed parameters of s.fn that s.fn invokes
// directly or starts in a new goroutine (directly or via a wrapper closure).
func (c *checker) encodeCallbacks(s *summary) []facts.RaceCallback {
	var out []facts.RaceCallback
	paramIdx := func(v ssa.Value) int {
		p, ok := v.(*ssa.Parameter)
		if !ok || p.Parent() != s.fn {
			return -1
		}
		if _, isSig := p.Type().Underlying().(*types.Signature); !isSig {
			return -1
		}
		return slices.Index(s.fn.Params, p)
	}
	// findParamCall checks if a local closure calls a captured function
	// parameter without waiting on bySignal beforehand.
	findParamCall := func(mc *ssa.MakeClosure) (int, channel, bool) {
		cl, ok := mc.Fn.(*ssa.Function)
		if !ok || !c.isLocal(cl) || len(cl.Blocks) == 0 {
			return -1, 0, false
		}
		fvToParam := make(map[*ssa.FreeVar]int)
		for i, b := range mc.Bindings {
			idx := paramIdx(b)
			if idx < 0 {
				if val, ok := engine.SoleValue(b); ok {
					idx = paramIdx(val)
				}
			}
			if idx >= 0 && i < len(cl.FreeVars) {
				fvToParam[cl.FreeVars[i]] = idx
			}
		}
		if len(fvToParam) == 0 {
			return -1, 0, false
		}
		cf := c.flow(cl)
		for _, b := range cl.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || call.Call.IsInvoke() {
					continue
				}
				v := call.Call.Value
				if load, ok := v.(*ssa.UnOp); ok && isLoad(load) {
					v = load.X
				}
				fv, ok := v.(*ssa.FreeVar)
				if !ok {
					continue
				}
				idx, ok := fvToParam[fv]
				if !ok || !cf.free[call].has(bySignal) {
					continue
				}
				return idx, cf.after[call], true
			}
		}
		return -1, 0, false
	}
	for _, b := range s.fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Go:
				if idx := paramIdx(x.Call.Value); idx >= 0 {
					out = append(out, facts.RaceCallback{
						ParamIdx: idx, Async: true,
						Starts: uint16(s.free[x]), Leaves: uint16(s.leaves(x)), End: uint8(byIdle),
					})
				} else if mc, ok := x.Call.Value.(*ssa.MakeClosure); ok {
					if idx, after, ok := findParamCall(mc); ok {
						out = append(out, facts.RaceCallback{
							ParamIdx: idx, Async: true,
							Starts: uint16(s.free[x]), Leaves: uint16(s.leaves(x)), End: uint8(byIdle | after),
						})
					}
				}
			case *ssa.Call:
				if arg, ok := groupFunc(x); ok {
					if idx := paramIdx(arg); idx >= 0 {
						out = append(out, facts.RaceCallback{
							ParamIdx: idx, Async: true,
							Starts: uint16(s.free[x]), Leaves: uint16(s.leaves(x)), End: uint8(byIdle | byCancel | bySignal),
						})
					} else if mc, ok := arg.(*ssa.MakeClosure); ok {
						if idx, after, ok := findParamCall(mc); ok {
							out = append(out, facts.RaceCallback{
								ParamIdx: idx, Async: true,
								Starts: uint16(s.free[x]), Leaves: uint16(s.leaves(x)), End: uint8(byIdle | byCancel | bySignal | after),
							})
						}
					}
					continue
				}
				if !x.Call.IsInvoke() && !dependsOnState(x, c.stable) {
					if idx := paramIdx(x.Call.Value); idx >= 0 {
						out = append(out, facts.RaceCallback{
							ParamIdx: idx, Async: false,
							Starts: uint16(s.free[x]), Leaves: uint16(s.leaves(x)),
						})
					}
				}
			}
		}
	}
	return out
}

func encodeAccess(fn *ssa.Function, retObjs map[ssa.Value]int, a access, enter signals, release channel) (facts.RaceAccess, bool) {
	var idx int
	var isResult bool
	if p, ok := a.loc.Root.(*ssa.Parameter); ok && p.Parent() == fn {
		idx = slices.Index(fn.Params, p)
		if idx < 0 {
			return facts.RaceAccess{}, false
		}
	} else if ridx, ok := retObjs[a.loc.Root]; ok {
		idx, isResult = ridx, true
	} else {
		return facts.RaceAccess{}, false
	}
	ra := facts.RaceAccess{
		ParamIdx: idx,
		IsResult: isResult,
		Path:     a.loc.Path,
		Use:      uint8(a.use),
		Write:    a.write,
		Atomic:   a.atomic,
		Enter:    uint16(a.enter & enter),
		Release:  uint8(a.release | release),
		Maybe:    a.maybe,
		Split:    a.split || len(a.splitOn) > 0,
	}
	for id, excl := range a.held {
		if lp, ok := id.loc.Root.(*ssa.Parameter); ok && lp.Parent() == fn {
			if lidx := slices.Index(fn.Params, lp); lidx >= 0 {
				ra.Locks = append(ra.Locks, facts.RaceLock{
					ParamIdx:  lidx,
					Path:      id.loc.Path,
					Exclusive: excl,
				})
				continue
			}
		} else if ridx, ok := retObjs[id.loc.Root]; ok {
			ra.Locks = append(ra.Locks, facts.RaceLock{
				ParamIdx:  ridx,
				IsResult:  true,
				Path:      id.loc.Path,
				Exclusive: excl,
			})
			continue
		}
		ra.UnknownLock = true
	}
	return ra, true
}

func (c *checker) lookupFact(fn *ssa.Function) (*facts.RaceSummary, bool) {
	if fn == nil || c.pass == nil {
		return nil, false
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj == nil || obj.Pkg() == nil || obj.Pkg() == c.pass.Pkg || skipFactPkg(obj.Pkg().Path()) {
		return nil, false
	}
	var rs facts.RaceSummary
	if !c.pass.ImportObjectFact(obj, &rs) {
		return nil, false
	}
	return &rs, true
}

// importForeignFact imports a cross-package RaceSummary fact for call into s.
func (c *checker) importForeignFact(s *summary, call ssa.CallInstruction, held map[ssa.Instruction]heldLocks) {
	common := call.Common()
	callee := common.StaticCallee()
	args := common.Args
	if callee == nil && common.IsInvoke() {
		if callees := c.prog.Callees(call); len(callees) == 1 {
			callee = callees[0]
			args = append([]ssa.Value{common.Value}, args...)
		}
	}
	rs, ok := c.lookupFact(callee)
	if !ok {
		return
	}
	_, isGo := call.(*ssa.Go)
	_, isDefer := call.(*ssa.Defer)
	if !isGo && rs.Ends {
		return
	}
	lc := c.locatorFor(s.ctx)
	nResults := callee.Signature.Results().Len()
	resVal := func(ridx int) ssa.Value {
		cc, ok := call.(*ssa.Call)
		if !ok || ridx < 0 || ridx >= nResults {
			return nil
		}
		if nResults == 1 {
			return cc
		}
		if cc.Referrers() == nil {
			return nil
		}
		for _, ref := range *cc.Referrers() {
			if x, ok := ref.(*ssa.Extract); ok && x.Index == ridx {
				return x
			}
		}
		return nil
	}
	rootVal := func(idx int, isResult bool) ssa.Value {
		if isResult {
			return resVal(idx)
		}
		if idx < 0 || idx >= len(args) {
			return nil
		}
		return args[idx]
	}
	decode := func(ras []facts.RaceAccess, callHeld heldLocks, extraRelease channel) []access {
		var out []access
		for _, ra := range ras {
			v := rootVal(ra.ParamIdx, ra.IsResult)
			if v == nil {
				continue
			}
			loc, ok := lc.Rebase(engine.Location{Path: ra.Path}, v)
			if !ok {
				continue
			}
			aHeld := callHeld
			if len(ra.Locks) > 0 || ra.UnknownLock {
				extra := make(heldLocks, len(ra.Locks)+1)
				for _, rl := range ra.Locks {
					if lv := rootVal(rl.ParamIdx, rl.IsResult); lv != nil {
						if lloc, ok := lc.Rebase(engine.Location{Path: rl.Path}, lv); ok {
							id := newLockID(lloc)
							extra[id] = extra[id] || rl.Exclusive
							continue
						}
					}
					extra[unknownLock] = true
				}
				if ra.UnknownLock {
					extra[unknownLock] = true
				}
				aHeld = aHeld.union(extra)
			}
			a := access{
				at:      call,
				pos:     call.Pos(),
				loc:     loc,
				use:     use(ra.Use),
				write:   ra.Write,
				atomic:  ra.Atomic,
				held:    aHeld,
				enter:   signals(ra.Enter),
				release: channel(ra.Release) | extraRelease,
				maybe:   ra.Maybe,
				split:   ra.Split,
			}
			c.noteSplit(&a, call)
			out = append(out, a)
		}
		return out
	}
	// Import callbacks passed to the foreign function.
	for _, rcb := range rs.Callbacks {
		if rcb.ParamIdx < 0 || rcb.ParamIdx >= len(args) {
			continue
		}
		t, ok := c.target(call, args[rcb.ParamIdx], nil, s.ctx)
		if !ok {
			continue
		}
		inner := c.summary(t.fn, t.ctx)
		if inner == nil {
			continue
		}
		move := c.translator(s, call, inner, t)
		var cbAccesses []access
		for _, a := range inner.accesses {
			if !rcb.Async && !isGo && dependsOnState(a.at, c.stable) {
				continue
			}
			loc, ok := move(a.loc)
			if !ok {
				continue
			}
			origAt := a.at
			origEnter := a.enter
			a.loc, a.at = loc, call
			a.enter &= inner.free[origAt]
			if rcb.Async || isGo {
				a.bodyAt = origAt
				a.claimed = c.claims(origAt)
				a.calleeEnter = origEnter
				a.release |= inner.after[origAt] | channel(rcb.End) | byIdle
				a.held = a.held.translated(move)
			} else {
				a.enter &= signals(rcb.Starts)
				a.release |= inner.after[origAt]
				a.held = a.held.translated(move).union(held[call])
			}
			c.noteSplit(&a, call)
			cbAccesses = append(cbAccesses, a)
		}
		if len(cbAccesses) == 0 {
			continue
		}
		if rcb.Async || isGo {
			if len(s.spawns) < maxSpawns {
				s.spawns = append(s.spawns, spawn{
					at: call, pos: call.Pos(), body: t.fn, ctx: t.ctx,
					starts: signals(rcb.Starts), leaves: signals(rcb.Leaves),
					accesses: cbAccesses,
				})
			}
		} else if isDefer {
			s.addAtEnd(c, call.(*ssa.Defer), cbAccesses, held)
		} else {
			for _, a := range cbAccesses {
				s.add(a)
			}
		}
	}
	if isGo {
		accesses := decode(rs.Accesses, nil, byIdle)
		if len(accesses) > 0 {
			s.spawns = append(s.spawns, spawn{
				at: call, pos: call.Pos(), starts: everySignal, leaves: everySignal,
				accesses: accesses,
			})
		}
		for _, g := range rs.Spawns {
			if len(s.spawns) >= maxSpawns {
				break
			}
			if ga := decode(g.Accesses, nil, 0); len(ga) > 0 {
				s.spawns = append(s.spawns, spawn{
					at: call, pos: call.Pos(), starts: everySignal, leaves: everySignal,
					accesses: ga,
				})
			}
		}
		return
	}
	if isDefer {
		s.addAtEnd(c, call.(*ssa.Defer), decode(rs.Accesses, nil, 0), held)
		return
	}
	for _, a := range decode(rs.Accesses, held[call], 0) {
		s.add(a)
	}
	for _, g := range rs.Spawns {
		if len(s.spawns) >= maxSpawns {
			break
		}
		if ga := decode(g.Accesses, nil, 0); len(ga) > 0 {
			s.spawns = append(s.spawns, spawn{
				at: call, pos: call.Pos(), starts: signals(g.Starts), leaves: signals(g.Leaves),
				accesses: ga,
			})
		}
	}
}

// foreignHasSpawns reports whether a call targets a foreign function whose
// exported RaceSummary starts goroutines.
func (c *checker) foreignHasSpawns(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil {
		if callees := c.prog.Callees(call); len(callees) == 1 {
			callee = callees[0]
		}
	}
	rs, ok := c.lookupFact(callee)
	if !ok {
		return false
	}
	if len(rs.Spawns) > 0 {
		return true
	}
	for _, cb := range rs.Callbacks {
		if cb.Async {
			return true
		}
	}
	return false
}

// foreignFact returns the exported RaceSummary of a foreign function, if available.
func (o *orders) foreignFact(fn *ssa.Function) (facts.RaceSummary, bool) {
	if o.pass == nil || fn == nil {
		return facts.RaceSummary{}, false
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj == nil || obj.Pkg() == nil || obj.Pkg() == o.pass.Pkg || skipFactPkg(obj.Pkg().Path()) {
		return facts.RaceSummary{}, false
	}
	var rs facts.RaceSummary
	if !o.pass.ImportObjectFact(obj, &rs) {
		return facts.RaceSummary{}, false
	}
	return rs, true
}

var _ = token.NoPos
