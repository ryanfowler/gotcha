package races

import (
	"fmt"
	"go/ast"
	"go/types"
	"maps"
	"slices"
	"strings"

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

// orderedByLock returns the order that a lock gives to the access x of the goroutine g and the access y of its starter. If it is
// possibleOrder, assume is the assumption that there is none. The kinds of waits in the enter and release masks do not show this order: s.fn
// does not release a lock that its caller holds, and a lock that a side holds at its access has a different purpose; see relevant.
func (c *checker) orderedByLock(s *summary, g spawn, x, y access) (order lockOrder, assume string) {
	info := c.infos[s.fn]
	toX, start := pathInGoroutine(g, x)
	toY := append([]ssa.Instruction{y.step()}, pathOf(y.steps, nil)...)
	if info == nil || start < 1 || slices.Contains(toY, nil) {
		return noOrder, ""
	}
	if x.release&byLock != 0 && c.handsOver(info, g.at, toX, start, y.at) {
		return sureOrder, ""
	}
	if c.mayHandOver(g.at, nil, toX[start:], toY) {
		return possibleOrder, fmt.Sprintf("%s does not wait for a lock until the goroutine makes its access.", s.fn.Name())
	}
	return c.waitsForStarter(info, g, x, toX, start, toY), fmt.Sprintf("The goroutine does not wait for a lock that %[1]s or a caller of %[1]s holds.", s.fn.Name())
}

// lockBetween reports whether a lock possibly goes from one of the goroutines g and h to the other one, between their accesses x and y.
func (c *checker) lockBetween(g spawn, x access, h spawn, y access) bool {
	toX, inG := pathInGoroutine(g, x)
	toY, inH := pathInGoroutine(h, y)
	return inG >= 1 && inH >= 1 && (c.mayHandOver(g.at, h.at, toX[inG:], toY[inH:]) || c.mayHandOver(h.at, g.at, toY[inH:], toX[inG:]))
}

// pathInGoroutine returns the instructions that lead to the access x of the goroutine g. The ones from index start on are in the goroutine.
// start is -1 if the path is not known.
func pathInGoroutine(g spawn, x access) (path []ssa.Instruction, start int) {
	if g.body == nil || x.steps == nil {
		return nil, -1
	}
	path = pathOf(g.steps(x.loc), pathOf(x.steps, nil))
	first := g.body
	if n := len(g.outer); n > 0 {
		first = g.outer[n-1].fn
	}
	if slices.Contains(path, nil) {
		return nil, -1
	}
	return path, slices.IndexFunc(path, func(at ssa.Instruction) bool { return at.Parent() == first })
}

// waitsForStarter tells whether the goroutine g waits before its access x for a lock that the starter keeps until after its own access. toX
// and toY lead to the accesses, and toX is in the goroutine from index start on.
func (c *checker) waitsForStarter(info *lockset.FuncInfo, g spawn, x access, toX []ssa.Instruction, start int, toY []ssa.Instruction) lockOrder {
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
			kept := min(c.holds(info, held, k, shared, seenCallers{}), c.leaves(toY, 1, k))
			if kept == noOrder || held.MustLocal(k) && c.takesAfter(info, k, g.at, toY[0]) {
				continue
			}
			taken := noOrder
			for i := start; i < len(toX); i++ {
				taken = max(taken, c.takes(toX[:i], toX[i].Parent(), toX[i], k, shared, new(int)))
			}
			order = max(order, min(kept, taken))
		}
	}
	if order == noOrder && c.opensLock(info, held, toX, start, toY) {
		return possibleOrder
	}
	return order
}

// opensLock reports whether a caller in a different package possibly holds a lock that the goroutine waits for: both the function and the
// lock are exported, and all callers in the package hold the lock.
func (c *checker) opensLock(info *lockset.FuncInfo, held lockset.Held, toX []ssa.Instruction, start int, toY []ssa.Instruction) bool {
	if !ast.IsExported(info.Fn.Name()) {
		return false
	}
	for i := start; i < len(toX); i++ {
		in := c.infos[toX[i].Parent()]
		if in == nil {
			continue
		}
		for _, a := range in.Acquires {
			k, named := keyAtStart(a.Key, append(slices.Clip(toX[:i]), a.Instr))
			shared := a.Mode == facts.LockShared
			if named && nameIsExported(k) && held.DefinitelyNotLocal(k) && held.KeepsHeld(k) && c.leaves(toY, 1, k) != noOrder &&
				c.takes(toX[:i], in.Fn, toX[i], k, shared, new(int)) != noOrder && c.heldByKnown(info, k, shared, seenCallers{}) != noOrder {
				return true
			}
		}
	}
	return false
}

// nameIsExported reports whether a different package can name the lock k.
func nameIsExported(k engine.LockKey) bool {
	if k.IsGlobal() && !ast.IsExported(k.Symbol) {
		return false
	}
	return k.FieldPath == "" || !slices.ContainsFunc(strings.Split(k.FieldPath, "."), func(name string) bool { return !ast.IsExported(name) })
}

// mayHandOver reports whether the access at the end of toY possibly waits for a lock until the access at the end of toX. The starter takes
// the lock before the instruction start, which starts the goroutine of toX, and does not release it. The other side takes it again:
//
//	mu.Lock()
//	go func() {
//		defer mu.Unlock()
//		n = 1
//	}()
//	mu.Lock()
//	use(n)
//
// Thus other code releases the lock. The order is possible if gotcha does not see a release that can come before the access of the goroutine.
// It is never sure. The other side is the starter itself, or a goroutine if other, the instruction that starts it, is not nil.
func (c *checker) mayHandOver(start, other ssa.Instruction, toX, toY []ssa.Instruction) bool {
	for lock, use := range c.usesOf(start.Parent()) {
		if use&takesLock == 0 || lock == eachLock {
			continue
		}
		uses := func(use lockUse, locks ...lockName) func(ssa.Instruction) bool {
			return func(instr ssa.Instruction) bool {
				if _, atEnd := instr.(*ssa.Defer); atEnd && other == nil && instr.Parent() == start.Parent() {
					return false // it runs after the access of the starter
				}
				all := c.lockUses(instr)
				return slices.ContainsFunc(locks, func(lock lockName) bool { return all[lock]&use != 0 })
			}
		}
		takes, mayTake, releases := uses(takesLock, lock), uses(takesLock, lock, eachLock), uses(releasesLock, lock)
		waits := func(at ssa.Instruction) bool {
			if at.Parent() == start.Parent() {
				return !engine.Reaches(start, at, mayTake, nil)
			}
			return !startReaches(at, mayTake)
		}
		keeps := func(start ssa.Instruction) bool {
			return !startReaches(start, takes) && !engine.AnyInstr(start.Parent(), func(instr ssa.Instruction) bool {
				return releases(instr) && (engine.Reaches(instr, start, takes, nil) || !takes(instr) && engine.Reaches(start, instr, takes, nil))
			})
		}
		if slices.ContainsFunc(toY, waits) && keeps(start) && (other == nil || keeps(other)) &&
			!releasesBefore(toX, releases) && !c.releasesBeside(start, releases) {
			return true
		}
	}
	return false
}

// startReaches reports whether a path from the start of a function to the instruction to has no instruction for which stop is true.
func startReaches(to ssa.Instruction, stop func(ssa.Instruction) bool) bool {
	first := to.Parent().Blocks[0].Instrs[0]
	return first == to || !stop(first) && engine.Reaches(first, to, stop, nil)
}

// releasesBefore reports whether the functions of a path possibly release a lock before the last instruction of the path.
func releasesBefore(path []ssa.Instruction, releases func(ssa.Instruction) bool) bool {
	return slices.ContainsFunc(path, func(at ssa.Instruction) bool {
		_, atEnd := at.(*ssa.Defer)
		return engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
			if !releases(instr) {
				return false
			}
			if _, later := instr.(*ssa.Defer); later {
				return atEnd && engine.MayPrecede(at, instr, nil) // the last deferred call runs first
			}
			return atEnd || engine.MayPrecede(instr, at, nil)
		})
	})
}

// releasesBeside reports whether a different goroutine of the function of start releases a lock and waits for nothing before that.
func (c *checker) releasesBeside(start ssa.Instruction, releases func(ssa.Instruction) bool) bool {
	return engine.AnyInstr(start.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Go)
		if !ok || instr == start {
			return false
		}
		body := engine.FunctionOf(engine.Origin(call.Call.Value))
		return body != nil && body.Parent() != nil && engine.AnyInstr(body, func(instr ssa.Instruction) bool {
			return releases(instr) && startReaches(instr, func(instr ssa.Instruction) bool { return c.signalOf(instr).acquire != 0 })
		})
	})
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
		if c.holds(info, a.HeldState(), a.Key, a.Mode == facts.LockShared, seenCallers{}) == sureOrder && c.leaves(toX, start, a.Key) == sureOrder {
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
// from the function that names the lock k. A read lock counts if shared is true. calls counts the functions of one search.
func (c *checker) takes(path []ssa.Instruction, fn *ssa.Function, to ssa.Instruction, k engine.LockKey, shared bool, calls *int) lockOrder {
	info := c.infos[fn]
	if *calls++; info == nil || info.Opaque || len(path) > maxLockDepth || *calls > maxLockCalls {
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
			return c.takes(path, site.Callees[0], nil, k, shared, calls)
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

// takes follows calls to the depth maxLockDepth, and not more than maxLockCalls of them. After that, the order is only possible. usesOf does
// not tell more than maxLockCalls locks apart.
const (
	maxLockDepth = 8
	maxLockCalls = 1000
)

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
func (c *checker) holds(info *lockset.FuncInfo, held lockset.Held, k engine.LockKey, exclusive bool, seen seenCallers) lockOrder {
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
func (c *checker) heldByCallers(info *lockset.FuncInfo, k engine.LockKey, exclusive bool, seen seenCallers) lockOrder {
	entry, fn := info.Entry, info.Fn
	_, all := entry.Locks[k]
	switch {
	case !all && !entry.Maybe[k] && !entry.Unknown:
		return noOrder
	case entry.Unknown || entry.Named:
		return possibleOrder
	case fn.Parent() != nil:
		return c.heldInClosure(info, k, exclusive, seen)
	}
	order := c.heldByKnown(info, k, exclusive, seen)
	if ast.IsExported(fn.Name()) {
		order = min(order, possibleOrder) // a different package can call it
	}
	return order
}

// seenCallers has the questions of heldByCallers that have an answer, or that wait for one. The result of a search is the lowest one of all
// callers, so each question counts only once.
type seenCallers map[seenCaller]bool

type seenCaller struct {
	fn        *ssa.Function
	lock      engine.LockKey
	exclusive bool
}

// heldByKnown is heldByCallers for the callers in the package. It is sureOrder if there are none.
func (c *checker) heldByKnown(info *lockset.FuncInfo, k engine.LockKey, exclusive bool, seen seenCallers) lockOrder {
	order, fn := sureOrder, info.Fn
	question := seenCaller{fn, k, exclusive}
	if seen[question] {
		return order
	}
	seen[question] = true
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
			order = min(order, c.holds(caller, site.Held, key, exclusive, seen))
		}
	}
	return order
}

// heldInClosure is heldByCallers for a closure. Its entry locks have no exceptions, apart from those of the function that declares it.
func (c *checker) heldInClosure(info *lockset.FuncInfo, k engine.LockKey, exclusive bool, seen seenCallers) lockOrder {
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
		return c.heldByCallers(outer, k, exclusive, seen)
	}
	return sureOrder
}

// lockName names a lock in one function and its function literals. A lock in a local variable has no lockset.LockKey, so variable is this
// variable, and key has only the path of the fields.
type lockName struct {
	variable ssa.Value
	key      engine.LockKey
}

// eachLock stands for the locks of a function that calls itself or that uses too many locks.
var eachLock = lockName{key: engine.LockKey{Origin: engine.LockOriginGlobal, Symbol: "*"}}

func nameLock(v ssa.Value) (name lockName) {
	if k, ok := engine.ResolveLockKey(v, nil); ok {
		return lockName{key: k}
	}
	path := ""
	for range engine.MaxSteps {
		switch x := engine.Origin(v).(type) {
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.FieldAddr:
			field := engine.LockKey{FieldPath: engine.Deref(x.X.Type()).Underlying().(*types.Struct).Field(x.Field).Name()}
			path, v = field.Append(path).FieldPath, x.X
			continue
		default:
			name.variable = x
		}
		break
	}
	name.key.FieldPath = path
	return name
}

// inCaller translates the name of a lock from callee to the function of a call.
func (n lockName) inCaller(call *ssa.CallCommon, callee *ssa.Function) (lockName, bool) {
	i := n.key.ParamIdx
	if param, ok := n.variable.(*ssa.Parameter); ok && param.Parent() == callee {
		i = slices.Index(callee.Params, param)
	} else if n.key.IsGlobal() || callee.Parent() != nil {
		return n, true
	} else if n.variable != nil {
		return n, false
	}
	arg, ok := lockset.CallArg(call, callee, i)
	if !ok {
		return n, false
	}
	name := nameLock(arg)
	name.key = name.key.Append(n.key.FieldPath)
	return name, true
}

// lockUse tells what code possibly does with a lock.
type lockUse uint8

const (
	takesLock lockUse = 1 << iota
	releasesLock
)

// usesOf returns what fn and the functions that it calls possibly do with each lock.
func (c *checker) usesOf(fn *ssa.Function) map[lockName]lockUse {
	uses, ok := c.lockUsers[fn]
	if ok {
		return uses
	}
	if c.lockUsers == nil {
		c.lockUsers = make(map[*ssa.Function]map[lockName]lockUse)
	}
	each := map[lockName]lockUse{eachLock: takesLock}
	c.lockUsers[fn] = each // for a recursive function
	uses = make(map[lockName]lockUse)
	if engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		for lock, use := range c.lockUses(instr) {
			uses[lock] |= use
		}
		return len(uses) > maxLockCalls
	}) {
		uses = each
	}
	c.lockUsers[fn] = uses
	return uses
}

// lockUses is usesOf for one instruction. A defer statement counts for the call at the end of the function. A call that gotcha cannot follow
// possibly takes a mutex that it gets.
func (c *checker) lockUses(instr ssa.Instruction) map[lockName]lockUse {
	at, ok := instr.(ssa.CallInstruction)
	order := c.signalOf(instr)
	if _, starts := instr.(*ssa.Go); !ok || starts || (order.acquire|order.release)&byLock == 0 {
		return nil
	}
	call := at.Common()
	if lock, op, ok := lockOperation(call); ok {
		use := releasesLock
		if op.Acquire {
			use = takesLock
		}
		return map[lockName]lockUse{nameLock(lock): use}
	}
	uses := make(map[lockName]lockUse)
	if callee := engine.FunctionOf(engine.Origin(call.Value)); c.infos[callee] != nil {
		for lock, use := range c.usesOf(callee) {
			if lock, ok := lock.inCaller(call, callee); ok {
				uses[lock] |= use
			}
		}
	} else if !engine.IsStdlibPkg(calledPackage(call)) {
		for _, arg := range call.Args {
			if lock := nameLock(arg); engine.IsMutex(arg.Type()) || lock.variable != nil && engine.IsMutex(lock.variable.Type()) {
				uses[lock] = takesLock
			}
		}
	}
	return uses
}

// lockOperation returns the lock and the operation of a call of a mutex, also through an interface or a method value.
func lockOperation(call *ssa.CallCommon) (lock ssa.Value, op engine.LockOp, ok bool) {
	if call.IsInvoke() {
		op, ok = engine.LockOpOf(call.Method)
		return call.Value, op, ok
	}
	if bound, isValue := engine.Origin(call.Value).(*ssa.MakeClosure); isValue && len(bound.Bindings) == 1 {
		if method, isMethod := bound.Fn.(*ssa.Function).Object().(*types.Func); isMethod {
			op, ok = engine.LockOpOf(method)
			return bound.Bindings[0], op, ok
		}
	}
	if op, ok = engine.MutexCall(call); ok {
		return call.Args[0], op, true
	}
	return nil, op, false
}
