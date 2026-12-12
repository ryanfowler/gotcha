package races

import (
	"go/types"
	"maps"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/goguard/internal/engine"
	"github.com/ryanfowler/goguard/internal/facts"
)

// lockID names a lock from the view of one function. The zero lockID,
// unknownLock, can be any lock.
type lockID struct{ loc engine.Location }

// newLockID returns the name of the lock at a location. It drops the
// display name, so that equal locks have equal names.
func newLockID(l engine.Location) lockID {
	return lockID{engine.Location{Root: l.Root, Path: l.Path}}
}

var (
	unknownLock lockID
	// callerLock is a lock that a caller of the function can hold: any
	// lock except one that the function creates.
	callerLock = lockID{engine.Location{Path: "caller"}}
)

// matches reports whether a and b can be the same lock.
func (a lockID) matches(b lockID) bool {
	if a == callerLock {
		a, b = b, a
	}
	if b == callerLock {
		return a.loc.Birth() == nil
	}
	return a.loc.Same(b.loc) || a.loc.Overlaps(b.loc) || a == unknownLock || b == unknownLock
}

// heldLocks holds the locks that can be held at a point. The value is
// true if the lock can be held exclusively.
//
// The set is an over-approximation, in contrast to the lock sets of
// package lockset. It also knows mutexes that are local variables.
type heldLocks map[lockID]bool

// excludes reports whether a lock can keep the holders of h and o apart.
func (h heldLocks) excludes(o heldLocks) bool {
	for a, exclusiveA := range h {
		for b, exclusiveB := range o {
			if (exclusiveA || exclusiveB) && a.matches(b) {
				return true
			}
		}
	}
	return false
}

// union returns the locks that can be held if those of h and of o can.
func (h heldLocks) union(o heldLocks) heldLocks {
	if len(o) == 0 {
		return h
	}
	out := make(heldLocks, len(h)+len(o))
	for _, set := range []heldLocks{h, o} {
		for id, exclusive := range set {
			out[id] = out[id] || exclusive
		}
	}
	return out
}

// translated returns the locks of a callee from the view of its caller.
// A lock that the caller cannot name becomes unknownLock.
func (h heldLocks) translated(move func(engine.Location) (engine.Location, bool)) heldLocks {
	if len(h) == 0 {
		return nil
	}
	out := make(heldLocks, len(h))
	for id, exclusive := range h {
		moved := unknownLock
		if id.loc.Root != nil {
			if loc, ok := move(id.loc); ok {
				moved = newLockID(loc)
			}
		}
		out[moved] = out[moved] || exclusive || moved == unknownLock
	}
	return out
}

// heldIn returns the locks that can be held at each instruction of fn
// that accesses memory or runs other code. A deferred unlock has no
// effect before the function ends.
func (c *checker) heldIn(fn *ssa.Function) map[ssa.Instruction]heldLocks {
	out := make(map[ssa.Instruction]heldLocks)
	in := make([]heldLocks, len(fn.Blocks))
	in[0] = heldLocks{}
	work := []*ssa.BasicBlock{fn.Blocks[0]}
	for len(work) > 0 {
		b := work[0]
		work = work[1:]
		held := maps.Clone(in[b.Index])
		var last heldLocks // the current copy of held, shared by instructions
		snapshot := func(held heldLocks) heldLocks {
			if last == nil {
				last = maps.Clone(held)
			}
			return last
		}
		for _, instr := range b.Instrs {
			if len(held) > 0 {
				out[instr] = snapshot(held)
			}
			if call, ok := instr.(*ssa.Call); ok {
				c.applyCall(call, held)
				last = nil
			}
		}
		// The sets only grow, so the iteration ends.
		for _, succ := range b.Succs {
			old, grown := in[succ.Index], false
			if old == nil {
				old, grown = heldLocks{}, true
			}
			for id, exclusive := range held {
				if prev, seen := old[id]; !seen || (exclusive && !prev) {
					old[id], grown = exclusive, true
				}
			}
			if in[succ.Index] = old; grown {
				work = append(work, succ)
			}
		}
	}
	return out
}

// applyCall updates the held locks for one call.
func (c *checker) applyCall(call *ssa.Call, held heldLocks) {
	common := &call.Call
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return
	}
	name := ""
	if common.IsInvoke() {
		name = common.Method.Name()
		if isNamed(common.Value.Type(), "sync", "Locker") {
			id := unknownLock
			if l, ok := c.locator().Locate(common.Value); ok {
				id = newLockID(l)
			}
			switch name {
			case "Lock":
				held[id] = true
			case "Unlock":
				if id != unknownLock {
					delete(held, id)
				}
			}
			return
		}
	} else if callee := common.StaticCallee(); callee != nil {
		name = callee.Name()
		if m, ok := callee.Object().(*types.Func); ok && m.Pkg() != nil && m.Pkg().Path() == "sync" {
			if recv := recvName(m); recv != "Mutex" && recv != "RWMutex" {
				return
			}
			id := unknownLock
			if l, ok := c.locator().Locate(common.Args[0]); ok {
				id = newLockID(l)
			}
			switch name {
			case "Lock", "TryLock":
				held[id] = true
			case "RLock", "TryRLock":
				// An unnamed lock can be held in a stronger mode.
				held[id] = held[id] || id == unknownLock
			case "Unlock", "RUnlock":
				if id != unknownLock {
					delete(held, id)
				}
			}
			return
		}
	}
	callees := c.prog.Callees(call)
	for _, callee := range callees {
		if fi := c.locks[callee]; fi != nil {
			if acquiresLock(fi.Summary) {
				held[unknownLock] = true
			}
			continue
		}
		name = callee.Name()
	}
	// Code of another package: the name is the only evidence.
	lower := strings.ToLower(name)
	if strings.Contains(lower, "lock") && !strings.Contains(lower, "unlock") || strings.Contains(lower, "acquire") {
		held[unknownLock] = true
	}
}

// acquiresLock reports whether a function can return with a lock.
func acquiresLock(sum *facts.LockSummary) bool {
	for _, e := range sum.Effects() {
		if e.Bits&facts.MayIfFree != 0 {
			return true
		}
	}
	return sum.UnknownAcquired || sum.Opaque
}
