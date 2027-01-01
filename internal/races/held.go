package races

import (
	"go/types"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// lockID names a lock from the view of one function. The zero lockID,
// unknownLock, can be any lock.
type lockID struct {
	root ssa.Value
	path string
	// hidden is the name of a variable of another package, if the function does not name this variable itself. It then has no root.
	hidden string
	// possible is true if it is not sure that the function has the lock. Such a lock does not hide a race, but the race is then not sure
	// either.
	possible bool
}

// newLockID returns the name of the lock at a location. It drops the
// display name and birth, so that equal locks have equal names.
func newLockID(l engine.Location) lockID {
	return lockID{root: l.Root, path: l.Path}
}

func (a lockID) location() engine.Location {
	return engine.Location{Root: a.root, Path: a.path}
}

var (
	unknownLock lockID
	// callerLock is a lock that a caller of the function can hold: any
	// lock except one that the function creates.
	callerLock = lockID{path: "caller"}
)

// matches reports whether a and b can be the same lock.
func (a lockID) matches(b lockID) bool {
	if a == callerLock {
		a, b = b, a
	}
	if b == callerLock {
		return a.location().Birth() == nil
	}
	if a == b || a == unknownLock || b == unknownLock {
		return true
	}
	if !a.isPart() || !b.isPart() {
		return true
	}
	if a.root == b.root && a.hidden == b.hidden {
		return a.location().Overlaps(b.location())
	}
	// Two pointers can lead to one object, but two variables are two
	// objects. A variable that is a lock is not a part of an object.
	if a.isVariable() && b.isVariable() {
		return false
	}
	return !(a.isVariable() && a.path == "" && b.path != "" || b.isVariable() && b.path == "" && a.path != "")
}

// isPart reports whether the path of a leads to one fixed part of the
// object at its root. A pointer load can lead to another object, and an
// index that is not constant can select any element.
func (a lockID) isPart() bool {
	return (a.root != nil || a.hidden != "") && !strings.ContainsAny(a.path, "*?") && !strings.Contains(a.path, "[0..]")
}

// isVariable reports whether the root of a is a local or package
// variable, and not a pointer, such as a parameter.
func (a lockID) isVariable() bool {
	switch a.root.(type) {
	case *ssa.Alloc, *ssa.Global:
		return true
	}
	return a.hidden != ""
}

// heldLocks holds the locks that can be held at a point. The value is
// true if the lock can be held exclusively.
//
// The set is an over-approximation, in contrast to the lock sets of
// package lockset. It also knows mutexes that are local variables.
// Callers must treat shared heldLocks values as read-only (union may return
// either input directly).
type heldLocks map[lockID]bool

// excludes reports whether a lock can keep the holders of h and o apart.
func (h heldLocks) excludes(o heldLocks) bool {
	for a, exclusiveA := range h {
		for b, exclusiveB := range o {
			if !a.possible && !b.possible && (exclusiveA || exclusiveB) && a.matches(b) {
				return true
			}
		}
	}
	return false
}

// possiblyExcludes is excludes, but it takes it that the functions have each possible lock.
func (h heldLocks) possiblyExcludes(o heldLocks) bool {
	return h.assumed().excludes(o.assumed())
}

// assumed returns h as if each possible lock is sure.
func (h heldLocks) assumed() heldLocks {
	if !h.hasPossible() {
		return h
	}
	out := make(heldLocks, len(h))
	for id, exclusive := range h {
		id.possible = false
		out[id] = out[id] || exclusive
	}
	return out
}

func (h heldLocks) hasPossible() bool {
	for id := range h {
		if id.possible {
			return true
		}
	}
	return false
}

// union returns the locks that can be held if those of h and of o can.
func (h heldLocks) union(o heldLocks) heldLocks {
	if len(o) == 0 {
		return h
	}
	if len(h) == 0 {
		return o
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
	out := h.renamed(move)
	if _, ok := out[unknownLock]; ok {
		out[unknownLock] = true
	}
	return out
}

// renamed is translated, but keeps whether an unknown lock can be exclusive.
func (h heldLocks) renamed(move func(engine.Location) (engine.Location, bool)) heldLocks {
	if len(h) == 0 {
		return nil
	}
	out := make(heldLocks, len(h))
	for id, exclusive := range h {
		moved := unknownLock
		moved.possible = id.possible
		if id.hidden != "" {
			moved = id
		} else if id.root != nil {
			if loc, ok := move(id.location()); ok {
				moved = newLockID(loc)
				moved.possible = id.possible
			}
		}
		out[moved] = out[moved] || exclusive
	}
	return out
}

// exclusive reports whether one of the locks can be exclusive.
func (h heldLocks) exclusive() bool {
	for _, exclusive := range h {
		if exclusive {
			return true
		}
	}
	return false
}

// orderedByLock tells whether a lock surely, or only possibly, keeps the accesses a and b apart. A function of a different package can
// hold its lock for another object, so such a lock surely does this only if it has the same name for both accesses.
func orderedByLock(a, b *access) (surely, possibly bool) {
	if a.held.excludes(b.held) {
		return true, true
	}
	for _, pair := range [][2]heldLocks{{a.around, b.around}, {a.around, b.held}, {a.held, b.around}} {
		for lock, exclusive := range pair[0] {
			other, same := pair[1][lock]
			if same && (exclusive || other) && !lock.possible && lock.root != nil && !strings.Contains(lock.path, "[") {
				return true, true
			}
		}
		possibly = possibly || pair[0].possiblyExcludes(pair[1])
	}
	return false, possibly || (a.held.hasPossible() || b.held.hasPossible()) && a.held.possiblyExcludes(b.held)
}

// noHeld is a shared read-only empty map returned by heldIn when no locks are
// held, so callers that cache `if held == nil { held = c.heldIn(fn) }` do not
// recompute heldIn repeatedly.
var noHeld = map[ssa.Instruction]heldLocks{}

// heldIn returns the locks that can be held at each instruction of fn
// that accesses memory or runs other code. A deferred unlock has no
// effect before the function ends. Callers must treat the returned map as
// read-only.
func (c *checker) heldIn(fn *ssa.Function) map[ssa.Instruction]heldLocks {
	if cached, ok := c.heldCache[fn]; ok {
		return cached
	}
	res := c.computeHeldIn(fn)
	if c.heldCache == nil {
		c.heldCache = make(map[*ssa.Function]map[ssa.Instruction]heldLocks)
	}
	c.heldCache[fn] = res
	return res
}

func (c *checker) computeHeldIn(fn *ssa.Function) map[ssa.Instruction]heldLocks {
	if len(fn.Blocks) == 0 {
		return noHeld
	}
	if !engine.AnyInstr(fn, func(instr ssa.Instruction) bool { _, ok := instr.(*ssa.Call); return ok }) {
		return noHeld
	}

	if len(fn.Blocks) == 1 {
		var out map[ssa.Instruction]heldLocks
		var held heldLocks
		shared := false
		var last heldLocks
		for _, instr := range fn.Blocks[0].Instrs {
			if len(held) > 0 {
				if out == nil {
					out = make(map[ssa.Instruction]heldLocks)
				}
				if last == nil {
					last = held
					shared = true
				}
				out[instr] = last
			}
			if call, ok := instr.(*ssa.Call); ok {
				if c.applyCall(call, &held, &shared) {
					last = nil
				}
			}
		}
		if out == nil {
			return noHeld
		}
		return out
	}

	var out map[ssa.Instruction]heldLocks
	in := make([]heldLocks, len(fn.Blocks))
	reached := make([]bool, len(fn.Blocks))
	reached[0] = true
	work := []*ssa.BasicBlock{fn.Blocks[0]}
	for len(work) > 0 {
		b := work[0]
		work = work[1:]
		held := in[b.Index]
		shared := true // true while held aliases in[b.Index] or last
		var last heldLocks
		for _, instr := range b.Instrs {
			if len(held) > 0 {
				if out == nil {
					out = make(map[ssa.Instruction]heldLocks)
				}
				if last == nil {
					if shared {
						// Copy once so future in[b.Index] merges cannot mutate out[instr].
						last = maps.Clone(held)
					} else {
						last = held
						shared = true
					}
				}
				out[instr] = last
			}
			if call, ok := instr.(*ssa.Call); ok {
				if c.applyCall(call, &held, &shared) {
					last = nil
				}
			}
		}
		// The sets only grow, so the iteration ends.
		for i, succ := range b.Succs {
			held := c.heldOnEdge(b, i, held)
			grown := !reached[succ.Index]
			reached[succ.Index] = true
			old := in[succ.Index]
			for id, exclusive := range held {
				if prev, seen := old[id]; !seen || (exclusive && !prev) {
					if old == nil {
						old = make(heldLocks, len(held))
					}
					old[id], grown = exclusive, true
				}
			}
			in[succ.Index] = old
			if grown {
				work = append(work, succ)
			}
		}
	}
	if out == nil {
		return noHeld
	}
	return out
}

func setHeld(held *heldLocks, shared *bool, id lockID, exclusive bool) bool {
	if prev, ok := (*held)[id]; ok && prev == exclusive {
		return false
	}
	if *held == nil {
		*held = make(heldLocks, 2)
		*shared = false
	} else if *shared {
		*held = maps.Clone(*held)
		*shared = false
	}
	(*held)[id] = exclusive
	return true
}

// has reports whether the function holds the lock, or possibly holds it.
func (h heldLocks) has(id lockID) bool {
	_, sure := h[id]
	id.possible = true
	_, possible := h[id]
	return sure || possible
}

// doubtHeld makes a lock that the function holds a possible one.
func doubtHeld(held *heldLocks, shared *bool, id lockID) bool {
	exclusive, ok := (*held)[id]
	if !ok {
		return false
	}
	deleteHeld(held, shared, id)
	id.possible = true
	setHeld(held, shared, id, exclusive || (*held)[id])
	return true
}

// releaseHeld removes a lock, also if it is only possible that the function holds it. It keeps the unknown lock, which can be a different one.
func releaseHeld(held *heldLocks, shared *bool, id lockID) bool {
	if id == unknownLock {
		return false
	}
	sure := deleteHeld(held, shared, id)
	id.possible = true
	return deleteHeld(held, shared, id) || sure
}

func deleteHeld(held *heldLocks, shared *bool, id lockID) bool {
	if _, ok := (*held)[id]; !ok {
		return false
	}
	if *shared {
		*held = maps.Clone(*held)
		*shared = false
	}
	delete(*held, id)
	return true
}

// applyCall updates the held locks for one call and reports whether *held changed.
func (c *checker) applyCall(call *ssa.Call, held *heldLocks, shared *bool) bool {
	common := &call.Call
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return false
	}
	if common.IsInvoke() {
		if engine.IsNamed(common.Value.Type(), "sync", "Locker") {
			id := unknownLock
			if l, ok := c.locator().Locate(common.Value); ok {
				id = newLockID(l)
			}
			switch common.Method.Name() {
			case "Lock":
				return setHeld(held, shared, id, true)
			case "Unlock":
				if id != unknownLock {
					return releaseHeld(held, shared, id)
				}
			}
			return false
		}
	} else if callee := common.StaticCallee(); callee != nil {
		if m, ok := callee.Object().(*types.Func); ok && m.Pkg() != nil && m.Pkg().Path() == "sync" {
			op, ok := engine.MutexOpOf(m)
			if !ok {
				return false
			}
			id := unknownLock
			var recvVal ssa.Value
			if len(common.Args) > 0 && !strings.HasPrefix(callee.Synthetic, "bound method") {
				recvVal = common.Args[0]
			} else if mc, ok := common.Value.(*ssa.MakeClosure); ok && len(mc.Bindings) == 1 {
				recvVal = mc.Bindings[0]
			}
			if recvVal != nil {
				if l, ok := c.locator().Locate(recvVal); ok {
					id = newLockID(l)
				}
			}
			if !op.Acquire {
				return releaseHeld(held, shared, id)
			}
			// An unnamed lock can be held in a stronger mode.
			exclusive := !op.Shared || (*held)[id] || id == unknownLock
			return setHeld(held, shared, id, exclusive)
		}
	}
	acquires := func(callee *ssa.Function) bool {
		if fi := c.locks[callee]; fi != nil {
			return c.localAcquiresLock(callee, fi.Summary)
		}
		return nameLooksLikeLock(callee.Name())
	}
	var found, changed, known bool
	if staticCallee := common.StaticCallee(); staticCallee != nil {
		changed, known = c.applyForeign(call, held, shared)
		callee := c.prog.SoleCallee(call)
		if callee == nil {
			// Synthetic wrapper (e.g., bound method or promoted method wrapper).
			callee = staticCallee
			if obj, ok := staticCallee.Object().(*types.Func); ok && c.prog.SSA != nil && c.prog.SSA.Pkg != nil {
				if target := c.prog.SSA.Pkg.Prog.FuncValue(obj); target != nil && c.locks[target] != nil {
					callee = target
				}
			}
		}
		found = !known && acquires(callee) || slices.ContainsFunc(common.Args, func(arg ssa.Value) bool {
			fn := engine.FuncValue(arg) // the callee can call it
			return fn != nil && c.locks[fn] != nil && acquires(fn)
		})
	} else if callees := c.prog.Callees(call); len(callees) > 0 {
		found = slices.ContainsFunc(callees, acquires)
	} else {
		found = common.IsInvoke() && nameLooksLikeLock(common.Method.Name())
	}
	return found && setHeld(held, shared, unknownLock, true) || changed
}

// localAcquiresLock reports whether a local callee can return holding a lock:
// either a sync.Mutex/sync.RWMutex/sync.Locker tracked by lockset, or a custom
// non-mutex lock (such as a channel-based mutex, semaphore, or atomic spinlock)
// whose name looks like a lock acquisition and whose body performs non-mutex
// synchronization.
func (c *checker) localAcquiresLock(callee *ssa.Function, sum *facts.LockSummary) bool {
	if acquiresLock(sum) {
		return true
	}
	if sum.IsLockWrapper || !nameLooksLikeLock(callee.Name()) {
		return false
	}
	// Exclude scoped lock wrappers that take a callable non-receiver parameter
	// (e.g. withLock(fn func())).
	start := 0
	if callee.Signature.Recv() != nil {
		start = 1
	}
	for i := start; i < len(callee.Params); i++ {
		if isCallable(callee.Params[i].Type()) {
			return false
		}
	}
	return c.orders.function(callee).acquire&^byLock != 0
}

func nameLooksLikeLock(name string) bool {
	if len(name) < 4 {
		return false
	}
	// Quick ASCII check for 'l'/'L' or 'a'/'A' before lowercasing.
	hasCandidate := false
	for i := range len(name) {
		ch := name[i]
		if ch == 'l' || ch == 'L' || ch == 'a' || ch == 'A' {
			hasCandidate = true
			break
		}
	}
	if !hasCandidate {
		return false
	}
	lower := strings.ToLower(name)
	if strings.Contains(lower, "acquire") {
		return true
	}
	if strings.Contains(lower, "unlock") {
		return false
	}
	for off := 0; off < len(lower); {
		idx := strings.Index(lower[off:], "lock")
		if idx < 0 {
			return false
		}
		pos := off + idx
		if pos == 0 {
			return true
		}
		prev := lower[pos-1]
		isWordBreak := len(lower) == len(name) && name[pos] == 'L' && name[pos-1] >= 'a' && name[pos-1] <= 'z'
		if isWordBreak || (prev != 'b' && prev != 'c' && prev != 'f') {
			return true
		}
		off = pos + 4
	}
	return false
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
