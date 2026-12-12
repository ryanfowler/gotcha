package races

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/goguard/internal/engine"
	"github.com/ryanfowler/goguard/internal/facts"
)

const (
	maxFactAccesses = 40
	maxFactSpawns   = 10
)

func skipFactPkg(path string) bool {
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
			for _, a := range s.accesses {
				if dependsOnState(a.at, c.stable) {
					continue
				}
				if ra, ok := encodeAccess(fn, a, s.free[a.at], s.after[a.at]); ok {
					rs.Accesses = append(rs.Accesses, ra)
					if len(rs.Accesses) >= maxFactAccesses {
						break
					}
				}
			}
			for _, g := range s.spawns {
				if len(rs.Spawns) >= maxFactSpawns {
					break
				}
				var spAccesses []facts.RaceAccess
				for _, a := range g.accesses {
					if ra, ok := encodeAccess(fn, a, everySignal, 0); ok {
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
		}
		c.pass.ExportObjectFact(obj, rs)
	}
}

func encodeAccess(fn *ssa.Function, a access, enter signals, release channel) (facts.RaceAccess, bool) {
	p, ok := a.loc.Root.(*ssa.Parameter)
	if !ok || p.Parent() != fn {
		return facts.RaceAccess{}, false
	}
	idx := slices.Index(fn.Params, p)
	if idx < 0 {
		return facts.RaceAccess{}, false
	}
	ra := facts.RaceAccess{
		ParamIdx: idx,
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
	decode := func(ras []facts.RaceAccess, callHeld heldLocks, extraRelease channel) []access {
		var out []access
		for _, ra := range ras {
			if ra.ParamIdx < 0 || ra.ParamIdx >= len(args) {
				continue
			}
			loc, ok := lc.Rebase(engine.Location{Path: ra.Path}, args[ra.ParamIdx])
			if !ok {
				continue
			}
			aHeld := callHeld
			if len(ra.Locks) > 0 || ra.UnknownLock {
				extra := make(heldLocks, len(ra.Locks)+1)
				for _, rl := range ra.Locks {
					if rl.ParamIdx >= 0 && rl.ParamIdx < len(args) {
						if lloc, ok := lc.Rebase(engine.Location{Path: rl.Path}, args[rl.ParamIdx]); ok {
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
	return ok && len(rs.Spawns) > 0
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
