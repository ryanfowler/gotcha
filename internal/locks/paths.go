package locks

import (
	"fmt"
	"go/ast"
	"go/token"
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds helpers that run with a lock on some ways to call them, and
// without the lock on other ways.

// ways tells how the runs that reach an access treat a lock of the object that
// contains the data. Each call is the one that passes this object on, or a
// part of it, and that thus knows the lock.
type ways struct {
	with    []ssa.Instruction // a call, or the access, with the lock held
	without []way             // a call with the lock not held for certain
	unknown bool              // some run is not clear
}

// way is a call that passes on object, which contains the data. The function of
// the call names the object.
type way struct {
	at     ssa.Instruction
	object engine.LockKey
}

func (w *ways) add(o ways) {
	w.with = append(w.with, o.with...)
	w.without = append(w.without, o.without...)
	w.unknown = w.unknown || o.unknown
}

// checkWays reports calls of a helper without the lock that protects the data
// of the helper, as in
//
//	func (c *client) known(ip Addr) bool {
//		c.mu.Lock()
//		defer c.mu.Unlock()
//		return c.table.lookup(ip) != nil
//	}
//
//	func (c *client) resend(ip Addr) {
//		c.send(c.table.lookup(ip)) // c.mu is missing
//	}
//
// The helper cannot name the lock if the lock is not a part of its own object.
// Thus the check follows the object from the helper to its callers.
func (p *protection) checkWays(d datum) {
	accesses := p.data[d]
	var writes []*dataAccess
	classes := make(map[lockClass]bool)
	for _, a := range accesses {
		if a.write && !a.private {
			writes = append(writes, a)
			if base, ok := engine.ResolveLockKey(a.object(), a.fi.Fn); ok {
				p.lockCandidates(a, base, classes)
			}
		}
	}
	for _, c := range slices.Sorted(maps.Keys(classes)) {
		// Each write must hold the lock.
		if slices.ContainsFunc(writes, func(w *dataAccess) bool {
			if _, held := w.locks[c]; held {
				return false
			}
			ways := p.waysTo(w, c)
			return ways.unknown || len(ways.without) > 0 || len(ways.with) == 0
		}) {
			continue
		}
		for _, a := range accesses {
			if a.private || a.write || a.point.LocalUnknown {
				continue
			}
			ways := p.waysTo(a, c)
			if len(ways.with) == 0 {
				continue
			}
			for _, without := range ways.without {
				at := without.at
				if p.handled(at.Pos()) || p.waitsBefore(at, nil) {
					continue
				}
				i := slices.IndexFunc(writes, func(w *dataAccess) bool {
					return !setOnce(w) && !commonLock(w, a) && p.sched.parallel(w.instr, at, true)
				})
				if i >= 0 {
					p.reportWay(a, writes[i], c, without, ways.with[0])
				}
			}
		}
	}
}

// lockCandidates adds the locks that the callers of the function of a hold
// for an object that contains base, the object of the access.
func (p *protection) lockCandidates(a *dataAccess, base engine.LockKey, out map[lockClass]bool) {
	if base.IsGlobal() {
		return
	}
	seen := make(map[*ssa.Function]bool)
	var walk func(fi *lockset.FuncInfo, object engine.LockKey, locks lockset.LockSet)
	walk = func(fi *lockset.FuncInfo, object engine.LockKey, locks lockset.LockSet) {
		for k := range locks {
			if c, ok := p.class(fi.Fn, k); ok && !k.IsGlobal() {
				if lock, ok := p.lockOf(fi.Fn, object, c); ok && lock == k {
					out[c] = true
				}
			}
		}
		fn := engine.Frame(fi.Fn)
		if seen[fn] {
			return
		}
		seen[fn] = true
		for _, site := range p.sched.callers[fn] {
			if caller, arg, ok := p.objectAt(site, object); ok {
				held, _, _ := caller.Entry.Extend(site.Held)
				walk(caller, arg, held)
			}
		}
	}
	walk(a.fi, base, a.point.Locks)
}

// object returns the pointer to the object that the access uses.
func (a *dataAccess) object() ssa.Value {
	if fa, ok := a.field(); ok {
		return fa.X
	}
	return a.base
}

// place names the object that the access uses for the whole program: the owner, or an element of a map or a slice.
func (a *dataAccess) place() (claim.Place, bool) {
	if key, ok := a.owner(); ok {
		return claim.PlaceAt(a.fi.Fn, key), true
	}
	return claim.PlaceOf(a.fi.Fn, a.object())
}

// owner names the object that the access uses in the frame of its function. If a function such as this one gives the map or the
// slice whose contents the access uses, the object is the one with the field:
//
//	func (s *Store) All() map[string]int {
//		s.mu.Lock()
//		defer s.mu.Unlock()
//		return s.items
//	}
func (a *dataAccess) owner() (engine.LockKey, bool) {
	o := a.from
	if o == nil || o.in == a.fi || o.recv == nil || a.data != o.data+"[*]" || strings.Contains(o.fieldPath, "[*]") {
		return engine.ResolveLockKey(a.object(), a.fi.Fn)
	}
	if fn := o.recv.Parent(); fn != nil && fn != a.fi.Fn {
		return engine.LockKey{}, false
	}
	key, ok := engine.ResolveLockKey(o.recv, a.fi.Fn)
	if i := strings.LastIndex(o.fieldPath, "."); i >= 0 {
		key.FieldPath = joinFieldPath(key.FieldPath, o.fieldPath[:i])
	}
	return key, ok
}

// field returns the field that a uses: the field itself, or the field with the
// map or slice whose contents a uses. The base of an access to contents is the
// loaded map or slice.
func (a *dataAccess) field() (*ssa.FieldAddr, bool) {
	base := a.base
	if load, ok := base.(*ssa.UnOp); ok && load.Op == token.MUL {
		base = load.X
	}
	fa, ok := base.(*ssa.FieldAddr)
	return fa, ok
}

// maxObjectPath is the maximum number of steps in the path to an object.
const maxObjectPath = 8

// objectAt names object, which the callee of site gets from a parameter, in
// the frame of the caller.
func (p *protection) objectAt(site *lockset.CallSite, object engine.LockKey) (*lockset.FuncInfo, engine.LockKey, bool) {
	caller := p.infos[site.Caller]
	call := site.Instr.Common()
	if caller == nil || call.IsInvoke() || object.ParamIdx >= len(call.Args) {
		return nil, engine.LockKey{}, false
	}
	arg, ok := engine.ResolveLockKey(call.Args[object.ParamIdx], site.Caller)
	if !ok || arg.IsGlobal() {
		return nil, engine.LockKey{}, false
	}
	object = arg.Append(object.FieldPath)
	// Functions that call each other can make the path longer each time.
	return caller, object, strings.Count(object.FieldPath, ".") < maxObjectPath
}

// wayKey names an object that a function gets from its callers, and a lock.
type wayKey struct {
	fn     *ssa.Function
	object engine.LockKey
	c      lockClass
}

// waysTo finds how the runs that reach access a treat a lock of class c.
func (p *protection) waysTo(a *dataAccess, c lockClass) ways {
	object, ok := engine.ResolveLockKey(a.object(), a.fi.Fn)
	if !ok || object.IsGlobal() {
		return ways{unknown: true}
	}
	var out ways
	if !p.localWay(a.fi.Fn, a.instr, a.point.Held, object, c, &out) {
		return out
	}
	key := wayKey{a.fi.Fn, object, c}
	above, ok := p.ways[key]
	if !ok {
		p.waysAbove(key, make(map[wayKey]bool), &above)
		p.ways[key] = above
	}
	out.add(above)
	return out
}

// localWay adds the way to reach at, an instruction of fn, where the function
// has changed the locks of its caller by held. object contains the data. It
// returns true if the way depends on the callers of fn.
func (p *protection) localWay(fn *ssa.Function, at ssa.Instruction, held lockset.Held, object engine.LockKey, c lockClass, out *ways) (above bool) {
	lock, ok := p.lockOf(fn, object, c)
	if !ok {
		return true
	}
	switch p.heldAt(fn, held, lock, make(map[wayKey]bool)) {
	case lockHeld:
		out.with = append(out.with, at)
	case lockFree:
		out.without = append(out.without, way{at, object})
	case lockHeld | lockFree:
		return true // the function is a helper itself
	default:
		out.unknown = true
	}
	return false
}

// waysAbove adds the ways to call the function of key. It visits each function
// one time for each object.
func (p *protection) waysAbove(key wayKey, seen map[wayKey]bool, out *ways) {
	if seen[key] {
		return
	}
	seen[key] = true
	fn := key.fn
	if fn.Parent() != nil || len(p.sched.starts[fn]) > 0 || p.sched.calledFromOutside(fn) {
		out.unknown = true
		return
	}
	for _, site := range p.sched.callers[fn] {
		if site.Caller == fn || p.inTestFile(site.Caller.Pos()) {
			continue
		}
		caller, arg, ok := p.objectAt(site, key.object)
		if !ok {
			out.unknown = true
			continue
		}
		if caller.PrivateAt(site.Instr.Common().Args[key.object.ParamIdx], site.Instr) {
			continue
		}
		if p.localWay(site.Caller, site.Instr, site.Held, arg, key.c, out) {
			p.waysAbove(wayKey{site.Caller, arg, key.c}, seen, out)
		}
	}
}

// lockOf names the lock of class c that belongs to object, or to an object
// that contains it.
func (p *protection) lockOf(fn *ssa.Function, object engine.LockKey, c lockClass) (engine.LockKey, bool) {
	parts := strings.SplitN(string(c), ".", 3) // package, type, and path
	if len(parts) < 3 {
		return engine.LockKey{}, false
	}
	owner := object
	for {
		lock := owner.Append(parts[2])
		if got, ok := p.class(fn, lock); ok && got == c {
			return lock, true
		}
		if owner.FieldPath == "" {
			return engine.LockKey{}, false
		}
		owner.FieldPath, _ = splitLast(owner.FieldPath)
	}
}

// splitLast splits the last step from a field path.
func splitLast(path string) (before, last string) {
	i := strings.LastIndex(path, ".")
	if i < 0 {
		return "", path
	}
	return path[:i], path[i+1:]
}

// lockState tells in which runs of a function a lock is held. It is a set.
type lockState uint8

const (
	lockHeld    lockState = 1 << iota // some runs hold the lock
	lockFree                          // some runs do not hold it
	lockUnknown                       // some runs are not clear
)

// locksFirst reports whether fn takes the lock itself and did not release it
// before. A caller with the lock held would wait for that lock forever.
func (p *protection) locksFirst(fn *ssa.Function, lock engine.LockKey) bool {
	return p.acquiresFirst(fn, func(k engine.LockKey) bool { return k == lock })
}

// takesFirst is like locksFirst for a lock of class c in the receiver of fn.
func (p *protection) takesFirst(fn *ssa.Function, c lockClass) bool {
	return p.acquiresFirst(fn, func(k engine.LockKey) bool { return p.ofReceiver(fn, k, c) })
}

// ofReceiver reports whether k is the lock of class c in the receiver of fn.
func (p *protection) ofReceiver(fn *ssa.Function, k engine.LockKey, c lockClass) bool {
	kc, ok := p.class(fn, k)
	return ok && kc == c && fn.Signature.Recv() != nil && k.Origin == engine.LockOriginParamField && k.ParamIdx == 0
}

func (p *protection) acquiresFirst(fn *ssa.Function, match func(engine.LockKey) bool) bool {
	fi := p.infos[fn]
	return fi != nil && slices.ContainsFunc(fi.Acquires, func(a *lockset.LockAcquire) bool {
		return match(a.Key) && !slices.ContainsFunc(fi.Releases, func(r *lockset.LockRelease) bool {
			return r.Key == a.Key && engine.MayPrecede(r.At, a.Instr, nil)
		})
	})
}

// heldAt tells whether lock is held in fn after the change held.
func (p *protection) heldAt(fn *ssa.Function, held lockset.Held, lock engine.LockKey, seen map[wayKey]bool) lockState {
	switch {
	case held.MustLocal(lock):
		return lockHeld
	case held.MayHold():
		return lockUnknown
	case !held.KeepsHeld(lock):
		return lockFree
	case fn.Parent() != nil && p.startsWithoutLock(fn, "", nil):
		return lockFree
	case fn.Parent() != nil:
		return lockUnknown
	case p.locksFirst(fn, lock):
		return lockFree
	}
	key := wayKey{fn: fn, object: lock}
	if state, ok := p.entry[key]; ok {
		return state
	}
	if seen[key] {
		return 0 // the other callers decide
	}
	first := len(seen) == 0
	seen[key] = true
	var state lockState
	switch {
	case strings.Contains(fn.Name(), "Locked"):
		state |= lockUnknown // the name asks the callers to hold a lock
	case len(p.sched.starts[fn]) > 0:
		state |= lockFree
	case !p.sched.calledFromOutside(fn):
	case ast.IsExported(fn.Name()):
		state |= lockFree
	default:
		// The package uses the function only as a value. The code that gets
		// the value can hold the lock.
		state |= lockUnknown
	}
	for _, site := range p.sched.callers[fn] {
		if site.Caller == fn || p.inTestFile(site.Caller.Pos()) {
			continue
		}
		if _, arg, ok := p.objectAt(site, lock); ok {
			state |= p.heldAt(site.Caller, site.Held, arg, seen)
		} else if site.Held.MayHold() || !p.startsWithoutLock(site.Caller, "", nil) {
			state |= lockUnknown
		} else {
			state |= lockFree
		}
	}
	if state == 0 && first {
		state = lockUnknown
	}
	if first {
		p.entry[key] = state // in a cycle, only the first state is complete
	}
	return state
}

func (p *protection) reportWay(a, w *dataAccess, c lockClass, without way, with ssa.Instruction) {
	at := without.at
	about := p.claim(a)
	if about != nil {
		// Other calls of the helper can hold the lock. The claim is about this one.
		about.Use = claim.Access{Place: claim.PlaceAt(at.Parent(), without.object), After: p.prog.WaitsBefore(at), Tests: p.prog.TestsBefore(at)}
	}
	about, ok := p.settles(report.RuleProtectedData, about)
	if !ok {
		return
	}
	p.reported[at.Pos()] = true
	helper := engine.Frame(a.fi.Fn).Name()
	f := report.Emit(p.pass, report.RuleProtectedData, at.Pos(),
		fmt.Sprintf("%s:%s", engine.Frame(at.Parent()).RelString(p.pass.Pkg), a.data),
		fmt.Sprintf("this call reads %s in %s without %s; %s calls it with the lock held (%s), and every known write holds the lock",
			a.data, helper, c, engine.Frame(with.Parent()).Name(), p.atPos(with.Pos())),
		[]report.Evidence{
			{Pos: with.Pos(), Label: fmt.Sprintf("this call holds %s", c)},
			{Pos: w.pos, Label: fmt.Sprintf("written with %s held", c), Kind: report.StepConflict},
			{Pos: a.pos, Label: "read here", Kind: report.StepConflict},
			{Pos: at.Pos(), Label: fmt.Sprintf("called without %s", c)},
		})
	f.Title = fmt.Sprintf("%s is read without %s", a.data, c)
	p.findings = append(p.findings, claim.Of(f, about))
}
