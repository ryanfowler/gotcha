package races

import (
	"go/constant"
	"go/token"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the uses of a timer in the function that the timer runs.
//
// The summary of a function drops the conditional accesses of a callee,
// because a caller can know that the state excludes them. That hides a
// race such as
//
//	p.timer = time.AfterFunc(p.limit, p.drain)
//
// where drain stops p.timer only if a condition holds. For the store of a
// timer, the time of the two accesses is known: the timer function can run
// directly after the start. The search below therefore follows conditional
// calls, and asks for each condition whether it can hold at that time.

// maxTimerDepth limits the calls between the timer function and the use.
const maxTimerDepth = 6

// timerUse searches for a use of one location.
type timerUse struct {
	c    *checker
	y    access // the store of the timer
	seen map[*ssa.Function]bool
}

// mover translates a location of a callee to the function that makes the
// timer.
type mover func(engine.Location) (engine.Location, bool)

// useBeforeStore returns an access of the goroutine g that can run before
// y, with the calls that lead to it. It fails if y does not store the timer
// that starts g.
func (c *checker) useBeforeStore(s *summary, g spawn, y access) (access, bool) {
	t := c.storedTimer(g, y)
	if t == nil || t.startsAgain(y) || t.isLong() || t.ctx != nil && !canBeDone(t.ctx) {
		return access{}, false
	}
	call := g.at.(*ssa.Call)
	target, ok := c.target(call, t.fn, nil, s.ctx)
	if !ok {
		return access{}, false
	}
	u := timerUse{c: c, y: y, seen: make(map[*ssa.Function]bool)}
	return u.find(s, call, target, func(l engine.Location) (engine.Location, bool) { return l, true }, nil, nil)
}

// find searches the function that call runs. move translates the
// locations of the caller, and held are the locks of the caller.
func (u *timerUse) find(caller *summary, call ssa.CallInstruction, t target, move mover, held heldLocks, calls []token.Pos) (access, bool) {
	if u.seen[t.fn] || len(calls) > maxTimerDepth {
		return access{}, false
	}
	u.seen[t.fn] = true
	s := u.c.summary(t.fn, t.ctx)
	if s == nil {
		return access{}, false
	}
	step := u.c.translator(caller, call, s, t)
	here := func(l engine.Location) (engine.Location, bool) {
		if l, ok := step(l); ok {
			return move(l)
		}
		return engine.Location{}, false
	}
	for _, a := range s.accesses {
		// The search reads the body of a callee itself.
		if len(a.calls) > 0 || a.use != useMemory || a.atomic {
			continue
		}
		l, ok := here(a.loc)
		if !ok || !l.Overlaps(u.y.loc) || !u.runsAtOnce(a.at, s.ctx, here) {
			continue
		}
		a.steps = &accessStep{at: a.at, loc: l}
		a.loc, a.calls, a.held, a.around = l, calls, a.held.translated(here).union(held), a.around.renamed(here)
		if surely, _ := orderedByLock(&a, &u.y); !surely {
			return a, true
		}
	}
	heldAt := u.c.heldIn(t.fn)
	for _, b := range t.fn.Blocks {
		for _, instr := range b.Instrs {
			next, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			if _, isGo := next.(*ssa.Go); isGo {
				continue
			}
			common := next.Common()
			inner, ok := u.c.target(next, common.Value, common.Args, s.ctx)
			if !ok || !u.runsAtOnce(next, s.ctx, here) {
				continue
			}
			via := append(calls[:len(calls):len(calls)], next.Pos())
			if a, ok := u.find(s, next, inner, here, heldAt[next].translated(here).union(held), via); ok {
				a.steps = &accessStep{at: next, loc: a.loc, inner: a.steps}
				return a, true
			}
		}
	}
	return access{}, false
}

// runsAtOnce reports whether a goroutine that starts now can reach instr
// before the function that makes the timer does more work: no wait comes
// first, and each condition can hold now. A lock that the store of the timer
// can hold is a wait too. move translates the locations of the function.
func (u *timerUse) runsAtOnce(instr ssa.Instruction, ctx context, move mover) bool {
	for b := instr.Block(); b != nil; b = b.Idom() {
		for _, other := range b.Instrs {
			if other == instr {
				break
			}
			if waits(other) || u.waitsForStore(other, ctx, move) {
				return false
			}
		}
	}
	holds := true
	visitGuards(instr, func(g guard) bool {
		if g.after {
			return true
		}
		if runs, known, reason := u.c.evalInitInvariant(instr, g); known {
			if !runs && u.c.cfg.Trace != nil {
				u.c.traceAt(instr.Pos(), "goroutine-race: branch excluded (%s)", reason)
			}
			holds = runs
			return holds
		}
		holds = u.c.canHoldNow(g.cond, g.holds)
		return holds
	})
	return holds
}

// waits reports whether an instruction blocks until another goroutine
// does something. A lock is not such an instruction.
func waits(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.UnOp:
		return x.Op == token.ARROW
	case *ssa.Select:
		return x.Blocking
	case *ssa.Call:
		m := engine.CalleeOf(&x.Call)
		return m != nil && m.Pkg() != nil && m.Pkg().Path() == "sync" && m.Name() == "Wait"
	}
	return false
}

// waitsForStore reports whether an instruction takes a lock of package sync
// that the store of the timer can hold.
func (u *timerUse) waitsForStore(instr ssa.Instruction, ctx context, move mover) bool {
	call, ok := instr.(*ssa.Call)
	if !ok || len(u.y.held) == 0 {
		return false
	}
	m := engine.CalleeOf(&call.Call)
	if m == nil || m.Pkg() == nil || m.Pkg().Path() != "sync" || m.Name() != "Lock" && m.Name() != "RLock" {
		return false
	}
	lock := unknownLock
	if !call.Call.IsInvoke() {
		if l, ok := u.c.locatorFor(ctx).Locate(call.Call.Args[0]); ok {
			if l, ok := move(l); ok {
				lock = newLockID(l)
			}
		}
	}
	return heldLocks{lock: true}.excludes(u.y.held)
}

// canHoldNow reports whether a condition can have the given result
// without a change of the state by other code. Such a change can come with
// a lock or an atomic flag, which then orders the two goroutines:
//
//	if len(p.cache) != 0 { p.timer.Reset(p.limit) }
//
// The cache has an element only after a later call adds one. The answer is
// yes for a condition that holds for a zero value, and for one that reads
// only values that the program does not change.
func (c *checker) canHoldNow(cond ssa.Value, holds bool) bool {
	if bin, ok := cond.(*ssa.BinOp); ok {
		x, y := bin.X, bin.Y
		if isZeroConst(x) {
			x, y = y, x
		}
		if isZeroConst(y) {
			switch bin.Op {
			case token.EQL, token.LEQ, token.GEQ:
				if holds {
					return true
				}
			case token.NEQ, token.LSS, token.GTR:
				if !holds {
					return true
				}
			}
		}
	} else if !holds {
		return true // the zero value of a flag
	}
	return c.known(cond)
}

// isZeroConst reports whether v is the zero value of a basic type, or nil.
func isZeroConst(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	if !ok {
		return false
	}
	if k.Value == nil {
		return true
	}
	switch k.Value.Kind() {
	case constant.Int, constant.Float:
		return constant.Sign(k.Value) == 0
	case constant.Bool:
		return !constant.BoolVal(k.Value)
	case constant.String:
		return constant.StringVal(k.Value) == ""
	}
	return false
}

// known reports whether a value comes only from constants, from
// parameters, from memory that does not change, and from atomic claims. A
// claim is for the goroutine that comes first, and the timer function can
// be that goroutine.
func (c *checker) known(v ssa.Value) bool {
	// A search that comes back to a value in a loop does not have its result. The
	// next search has the results of this one.
	found := make(map[ssa.Value]bool)
	for before := -1; before < len(found); {
		before = len(found)
		if c.findsKnown(v, found, make(map[ssa.Value]bool)) {
			return true
		}
	}
	return false
}

// findsKnown is one search of known. It adds the known values to found. seen has
// the values that the search already examines, or already examined.
func (c *checker) findsKnown(v ssa.Value, found, seen map[ssa.Value]bool) bool {
	if !found[v] && !seen[v] {
		seen[v] = true
		if c.fromKnown(v, func(v ssa.Value) bool { return c.findsKnown(v, found, seen) }) {
			found[v] = true
		}
	}
	return found[v]
}

// fromKnown reports whether v is known if known tells this for the values from
// which the code calculates it.
func (c *checker) fromKnown(v ssa.Value, known func(ssa.Value) bool) bool {
	switch x := v.(type) {
	case *ssa.Const, *ssa.Parameter:
		return true
	case *ssa.UnOp:
		if isLoad(x) {
			return c.stable(x.X)
		}
		return x.Op != token.ARROW && known(x.X)
	case *ssa.BinOp:
		return known(x.X) && known(x.Y)
	case *ssa.Convert:
		return known(x.X)
	case *ssa.ChangeType:
		return known(x.X)
	case *ssa.Extract:
		return known(x.Tuple)
	case *ssa.Phi:
		// One path to the value is enough.
		for _, edge := range x.Edges {
			if known(edge) {
				return true
			}
		}
	case *ssa.Call:
		return c.makesClaim(x, maxClaimDepth)
	}
	return false
}

// maxClaimDepth limits the wrappers around an atomic claim.
const maxClaimDepth = 3

// makesClaim reports whether a call makes an atomic claim, or runs a function
// of the package that makes one. depth limits the calls to follow.
func (c *checker) makesClaim(call *ssa.Call, depth int) bool {
	if engine.IsExchange(&call.Call) {
		return true
	}
	if depth == 0 {
		return false
	}
	callee := c.callee(call)
	if callee == nil {
		return false
	}
	return engine.AnyInstr(callee, func(instr ssa.Instruction) bool {
		inner, ok := instr.(*ssa.Call)
		return ok && c.makesClaim(inner, depth-1)
	})
}
