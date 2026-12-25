package races

import (
	"go/types"
	"maps"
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
	if a.root == b.root {
		return a.location().Overlaps(b.location())
	}
	// Two pointers can lead to one object, but two variables are two
	// objects.
	return !a.isVariable() || !b.isVariable()
}

// isPart reports whether the path of a leads to one fixed part of the
// object at its root. A pointer load can lead to another object, and an
// index that is not constant can select any element.
func (a lockID) isPart() bool {
	return a.root != nil && !strings.ContainsAny(a.path, "*?") && !strings.Contains(a.path, "[0..]")
}

// isVariable reports whether the root of a is a local or package
// variable, and not a pointer, such as a parameter.
func (a lockID) isVariable() bool {
	switch a.root.(type) {
	case *ssa.Alloc, *ssa.Global:
		return true
	}
	return false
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
	if len(h) == 0 {
		return nil
	}
	out := make(heldLocks, len(h))
	for id, exclusive := range h {
		moved := unknownLock
		if id.root != nil {
			if loc, ok := move(id.location()); ok {
				moved = newLockID(loc)
			}
		}
		out[moved] = out[moved] || exclusive || moved == unknownLock
	}
	return out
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
	hasCall := false
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if _, ok := instr.(*ssa.Call); ok {
				hasCall = true
				break
			}
		}
		if hasCall {
			break
		}
	}
	if !hasCall {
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
		for _, succ := range b.Succs {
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
		if isNamed(common.Value.Type(), "sync", "Locker") {
			id := unknownLock
			if l, ok := c.locator().Locate(common.Value); ok {
				id = newLockID(l)
			}
			switch common.Method.Name() {
			case "Lock":
				return setHeld(held, shared, id, true)
			case "Unlock":
				if id != unknownLock {
					return deleteHeld(held, shared, id)
				}
			}
			return false
		}
	} else if callee := common.StaticCallee(); callee != nil {
		if m, ok := callee.Object().(*types.Func); ok && m.Pkg() != nil && m.Pkg().Path() == "sync" {
			if recv := recvName(m); recv != "Mutex" && recv != "RWMutex" {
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
			switch m.Name() {
			case "Lock", "TryLock":
				return setHeld(held, shared, id, true)
			case "RLock", "TryRLock":
				// An unnamed lock can be held in a stronger mode.
				cur := (*held)[id]
				return setHeld(held, shared, id, cur || id == unknownLock)
			case "Unlock", "RUnlock":
				if id != unknownLock {
					return deleteHeld(held, shared, id)
				}
			}
			return false
		}
	}
	changed := false
	if staticCallee := common.StaticCallee(); staticCallee != nil {
		if callee := c.prog.SoleCallee(call); callee != nil {
			if fi := c.locks[callee]; fi != nil {
				if c.localAcquiresLock(callee, fi.Summary) {
					changed = setHeld(held, shared, unknownLock, true) || changed
				}
			} else if nameLooksLikeLock(callee.Name()) {
				changed = setHeld(held, shared, unknownLock, true) || changed
			}
		} else {
			// Synthetic wrapper (e.g., bound method or promoted method wrapper).
			handledLocal := false
			if obj, ok := staticCallee.Object().(*types.Func); ok && c.prog.SSA != nil && c.prog.SSA.Pkg != nil {
				if target := c.prog.SSA.Pkg.Prog.FuncValue(obj); target != nil {
					if fi := c.locks[target]; fi != nil {
						handledLocal = true
						if c.localAcquiresLock(target, fi.Summary) {
							changed = setHeld(held, shared, unknownLock, true) || changed
						}
					}
				}
			}
			if !handledLocal && nameLooksLikeLock(staticCallee.Name()) {
				changed = setHeld(held, shared, unknownLock, true) || changed
			}
		}
	} else {
		callees := c.prog.Callees(call)
		if len(callees) == 0 {
			if common.IsInvoke() && nameLooksLikeLock(common.Method.Name()) {
				changed = setHeld(held, shared, unknownLock, true) || changed
			}
		} else {
			for _, callee := range callees {
				if fi := c.locks[callee]; fi != nil {
					if c.localAcquiresLock(callee, fi.Summary) {
						changed = setHeld(held, shared, unknownLock, true) || changed
					}
					continue
				}
				if nameLooksLikeLock(callee.Name()) {
					changed = setHeld(held, shared, unknownLock, true) || changed
				}
			}
		}
	}
	return changed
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
	return c.orders != nil && c.orders.funcs[callee].acquire&^byLock != 0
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
