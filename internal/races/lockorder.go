package races

import (
	"go/ast"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// lockOrder tells whether a lock puts two accesses in an order. The lock is held when the goroutine starts. One side keeps it until after
// its access, and the other side takes it before its access:
//
//	func (t *T) reset() { // the callers hold t.mu
//		go func() {
//			t.mu.Lock() // waits until the caller releases t.mu
//			t.mu.Unlock()
//			use(t.n)
//		}()
//		t.n = 1
//	}
//
// A lock that the first side takes only after the start gives no order: the other side can take it before.
type lockOrder uint8

const (
	noOrder lockOrder = iota
	possibleOrder
	sureOrder
)

// orderedByLock returns the order that a lock gives to the access x of the goroutine g and the access y of its starter. The kinds of
// waits in the enter and release masks do not show this order: s.fn does not release a lock that its caller holds, and a lock that a side
// holds at its access has a different purpose; see relevant.
func (c *checker) orderedByLock(s *summary, g spawn, x, y access) lockOrder {
	info := c.infos[s.fn]
	if info == nil || g.body == nil || x.steps == nil {
		return noOrder
	}
	toX := pathOf(g.steps(x.loc), pathOf(x.steps, nil))
	toY := append([]ssa.Instruction{y.step()}, pathOf(y.steps, nil)...)
	first := g.body
	if n := len(g.outer); n > 0 {
		first = g.outer[n-1].fn
	}
	start := slices.IndexFunc(toX, func(at ssa.Instruction) bool { return at != nil && at.Parent() == first })
	if start < 1 || slices.Contains(toX, nil) || slices.Contains(toY, nil) {
		return noOrder
	}
	if x.release&byLock != 0 && c.handsOver(info, g.at, toX, start, y.at) {
		return sureOrder
	}
	held, known := c.heldAt(toY[0])
	if !known {
		return noOrder
	}
	order := noOrder
	if info.Entry.Unknown && !x.enter.has(byLock) {
		order = possibleOrder // each path to x takes a lock
	}
	locks := held.Acquired()
	maps.Copy(locks, info.Entry.Maybe)
	for k := range info.Entry.Locks {
		locks[k] = true
	}
	for k := range locks {
		// A read lock waits only for a write lock.
		for _, shared := range []bool{false, true} {
			kept := min(c.holds(info, held, k, shared, nil), c.leaves(toY, 1, k))
			if kept == noOrder || held.MustLocal(k) && c.takesAfter(info, k, g.at, toY[0]) {
				continue
			}
			taken := noOrder
			for i := start; i < len(toX); i++ {
				taken = max(taken, c.takes(toX[:i], toX[i].Parent(), toX[i], k, shared))
			}
			order = max(order, min(kept, taken))
		}
	}
	return order
}

// pathOf puts the instructions of the steps before those of rest.
func pathOf(step *accessStep, rest []ssa.Instruction) (path []ssa.Instruction) {
	for ; step != nil; step = step.inner {
		path = append(path, step.at)
	}
	return append(path, rest...)
}

// handsOver reports whether the starter waits at a lock that it already holds. Only the goroutine then releases it, after its access:
//
//	mu.Lock()
//	go func() {
//		n = 1
//		mu.Unlock()
//	}()
//	mu.Lock()
//	use(n)
func (c *checker) handsOver(info *lockset.FuncInfo, spawn ssa.Instruction, toX []ssa.Instruction, start int, y ssa.Instruction) bool {
	waits := make(map[ssa.Instruction]bool)
	for _, a := range info.Acquires {
		if c.holds(info, a.HeldState(), a.Key, a.Mode == facts.LockShared, nil) == sureOrder && c.leaves(toX, start, a.Key) == sureOrder {
			waits[a.Instr] = true
		}
	}
	return len(waits) > 0 && !engine.Reaches(spawn, y, func(instr ssa.Instruction) bool { return waits[instr] }, nil)
}

// takesAfter reports whether the function takes the lock k again between two instructions.
func (c *checker) takesAfter(info *lockset.FuncInfo, k engine.LockKey, from, to ssa.Instruction) bool {
	return slices.ContainsFunc(info.Acquires, func(a *lockset.LockAcquire) bool {
		return a.Key == k && engine.MayPrecede(from, a.Instr, nil) && engine.MayPrecede(a.Instr, to, nil)
	})
}

// takes tells whether each path of fn takes the lock k before the instruction to, or before the end of fn if to is nil. path leads to fn
// from the function that names the lock k. A read lock counts if shared is true.
func (c *checker) takes(path []ssa.Instruction, fn *ssa.Function, to ssa.Instruction, k engine.LockKey, shared bool) lockOrder {
	info := c.infos[fn]
	if info == nil || info.Opaque || len(path) > maxLockCalls {
		return possibleOrder
	}
	takesAt := func(instr ssa.Instruction) lockOrder {
		if c.orders.of(instr).acquire&byLock == 0 {
			return noOrder
		}
		path := append(slices.Clip(path), instr)
		if i := slices.IndexFunc(info.Acquires, func(a *lockset.LockAcquire) bool { return a.Instr == instr }); i >= 0 {
			a := info.Acquires[i]
			if !shared && a.Mode == facts.LockShared || !a.HeldState().KeepsHeld(a.Key) {
				return noOrder
			}
			key, named := keyAtStart(a.Key, path)
			switch {
			case named && key == k:
				return sureOrder
			case !named || key.FieldPath == k.FieldPath && !key.IsGlobal() && !k.IsGlobal():
				return possibleOrder // two pointers can lead to one object
			}
			return noOrder
		}
		if site, ok := siteOf(info, instr); ok && len(site.Callees) == 1 {
			return c.takes(path, site.Callees[0], nil, k, shared)
		}
		return possibleOrder
	}
	ends := []ssa.Instruction{to}
	if _, deferred := to.(*ssa.Defer); deferred || to == nil {
		ends = nil
		for _, ret := range c.flow(fn).returns() {
			ends = append(ends, ret)
		}
	}
	// avoids reports whether a path to one of the ends has no instruction that takes the lock with the given certainty.
	known := make(map[ssa.Instruction]lockOrder)
	avoids := func(certainty lockOrder) bool {
		stop := func(instr ssa.Instruction) bool {
			order, ok := known[instr]
			if !ok {
				order = takesAt(instr)
				known[instr] = order
			}
			return order >= certainty
		}
		entry := fn.Blocks[0].Instrs[0]
		return slices.ContainsFunc(ends, func(end ssa.Instruction) bool {
			return entry == end || !stop(entry) && engine.Reaches(entry, end, stop, nil)
		})
	}
	switch {
	case avoids(possibleOrder):
		return noOrder
	case avoids(sureOrder):
		return possibleOrder
	}
	return sureOrder
}

// maxLockCalls limits the calls that takes follows.
const maxLockCalls = 8

// keyAtStart translates a lock key from the function of the last instruction of a path to the function of the first one.
func keyAtStart(k engine.LockKey, path []ssa.Instruction) (engine.LockKey, bool) {
	for i := len(path) - 2; i >= 0; i-- {
		call, ok := path[i].(ssa.CallInstruction)
		if !ok {
			return k, false
		}
		if k, ok = lockset.KeyInCaller(k, call.Common(), path[i+1].Parent(), path[i].Parent()); !ok {
			return k, false
		}
	}
	return k, true
}

// leaves tells whether the functions of a path, from index start on, do not release the lock k before the instruction of the path.
func (c *checker) leaves(path []ssa.Instruction, start int, k engine.LockKey) lockOrder {
	order := sureOrder
	for i := start; i < len(path); i++ {
		held, ok := c.heldAt(path[i])
		locks, all := held.MayRelease()
		if !ok || all {
			return possibleOrder
		}
		for l := range held.Acquired() {
			locks = append(locks, l) // the function possibly released it before
		}
		for _, l := range locks {
			if l, named := keyAtStart(l, path[:i+1]); !named {
				order = possibleOrder
			} else if l == k {
				return noOrder
			}
		}
	}
	return order
}

// heldAt returns the locks that a function holds before an access or a call.
func (c *checker) heldAt(instr ssa.Instruction) (lockset.Held, bool) {
	info := c.infos[instr.Parent()]
	if info == nil || info.Opaque {
		return lockset.Held{}, false
	}
	if site, ok := siteOf(info, instr); ok {
		return site.Held, true
	}
	point, ok := info.PointAt(instr)
	return point.Held, ok
}

func siteOf(info *lockset.FuncInfo, instr ssa.Instruction) (*lockset.CallSite, bool) {
	i := slices.IndexFunc(info.Calls, func(site *lockset.CallSite) bool { return site.Instr == instr })
	if i < 0 {
		return nil, false
	}
	return info.Calls[i], true
}

// holds tells whether a function with the lock state held holds the lock k. The lock counts only if it is a write lock, if exclusive is
// true.
func (c *checker) holds(info *lockset.FuncInfo, held lockset.Held, k engine.LockKey, exclusive bool, seen []*ssa.Function) lockOrder {
	if mode, ok := held.LocalMode(k); ok {
		if exclusive && mode != facts.LockExclusive {
			return noOrder
		}
		return sureOrder
	}
	if !held.DefinitelyNotLocal(k) {
		return possibleOrder
	}
	if !held.KeepsHeld(k) {
		return noOrder
	}
	return c.heldByCallers(info, k, exclusive, seen)
}

// heldByCallers tells whether the callers of a function hold the lock k. One caller that does not hold it is enough for a race. Package
// lockset accepts such a caller as an exception, thus its entry locks are no proof.
func (c *checker) heldByCallers(info *lockset.FuncInfo, k engine.LockKey, exclusive bool, seen []*ssa.Function) lockOrder {
	entry, fn := info.Entry, info.Fn
	_, all := entry.Locks[k]
	switch {
	case !all && !entry.Maybe[k] && !entry.Unknown:
		return noOrder
	case slices.Contains(seen, fn):
		return sureOrder // the other callers decide
	case entry.Unknown || entry.Named:
		return possibleOrder
	case fn.Parent() != nil:
		return c.heldInClosure(info, k, exclusive, seen)
	}
	order := sureOrder
	if ast.IsExported(fn.Name()) {
		order = possibleOrder // a different package can call it
	}
	for _, caller := range c.infos {
		if c.skip(caller.Fn.Pos()) && !c.skip(fn.Pos()) {
			continue
		}
		for _, site := range caller.Calls {
			if slices.ContainsFunc(site.Instr.Common().Args, func(arg ssa.Value) bool {
				value := engine.FuncValue(arg) // for a method value, this is a wrapper with the same object
				return value != nil && value.Object() == fn.Object()
			}) {
				order = min(order, possibleOrder) // the callee can call it
			}
			if !slices.Contains(site.Callees, fn) {
				continue
			}
			if site.Async {
				return noOrder
			}
			key, named := lockset.KeyInCaller(k, site.Instr.Common(), fn, caller.Fn)
			if !named {
				order = min(order, possibleOrder)
				continue
			}
			order = min(order, c.holds(caller, site.Held, key, exclusive, append(seen, fn)))
		}
	}
	return order
}

// heldInClosure is heldByCallers for a closure. Its entry locks have no exceptions, apart from those of the function that declares it.
func (c *checker) heldInClosure(info *lockset.FuncInfo, k engine.LockKey, exclusive bool, seen []*ssa.Function) lockOrder {
	mode, all := info.Entry.Locks[k]
	if !all || info.Entry.Maybe[k] {
		return possibleOrder
	}
	if exclusive && mode != facts.LockExclusive {
		return noOrder
	}
	outer := c.infos[info.Fn.Parent()]
	if outer == nil {
		return possibleOrder
	}
	if _, held := outer.Entry.Locks[k]; held {
		return c.heldByCallers(outer, k, exclusive, append(seen, info.Fn))
	}
	return sureOrder
}
