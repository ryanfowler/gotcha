package lockset

import (
	"maps"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// maxUnknown caps the count of unresolvable locks. The cap bounds the
// lattice height, so the fixpoint terminates for a loop that acquires an
// unresolvable lock on every iteration.
const maxUnknown = 8

// LockSet maps each held lock to the mode in which it is held.
type LockSet map[engine.LockKey]facts.LockMode

// Meet returns the locks that are held in both sets. A lock that is
// exclusive in one set and shared in the other is shared in the result.
func (s LockSet) Meet(o LockSet) LockSet {
	if len(s) == 0 || len(o) == 0 {
		return nil
	}
	var out LockSet
	for k, mode := range s {
		if other, ok := o[k]; ok {
			if out == nil {
				out = make(LockSet)
			}
			out[k] = min(mode, other)
		}
	}
	return out
}

// Transitions returns the set as a sorted list.
func (s LockSet) Transitions() []facts.LockTransition {
	out := make([]facts.LockTransition, 0, len(s))
	for k, mode := range s {
		out = append(out, facts.LockTransition{Lock: k, Mode: mode})
	}
	slices.SortFunc(out, func(a, b facts.LockTransition) int {
		return facts.CompareLockKeys(a.Lock, b.Lock)
	})
	return out
}

// String returns the sorted set in the form "p0.mu:X p1.mu:R".
func (s LockSet) String() string {
	ts := s.Transitions()
	parts := make([]string, len(ts))
	for i, t := range ts {
		parts[i] = t.String()
	}
	return strings.Join(parts, " ")
}

// KeySet is a set of lock keys.
type KeySet map[engine.LockKey]bool

// String returns the sorted keys, separated by spaces.
func (s KeySet) String() string {
	keys := slices.SortedFunc(maps.Keys(s), facts.CompareLockKeys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k.String()
	}
	return strings.Join(parts, " ")
}

// status is the state of one lock at a program point, relative to
// function entry. bits tells, for both possible entry conditions (the
// caller held the lock, or did not), whether the lock is held now on
// every path and whether it is held on some path. mode is the weakest
// mode in which the function itself acquired the lock, or LockNone.
//
// ifHeld tells which paths reach the point if the caller held the lock.
//
// took is true if some path took the lock while a lock held on entry was
// still held. The function then has a lock of its own, and its releases
// do not show that the caller must hold the lock.
//
// entryHeld is true if the function released the lock at a point where
// it did not hold a lock of its own. The caller must then hold the lock
// on entry, as for sync.Cond.Wait. The net effect of such a function is
// its effect on a held lock; see netBits.
//
// mixed is true if the paths that reach the point hold the lock in
// different modes, or if a sequential non-overwriting effect combined
// differing modes. mode is then shared, but some paths hold more.
type status struct {
	bits      facts.EffectBits
	mode      facts.LockMode
	ifHeld    heldPaths
	took      bool
	entryHeld bool
	mixed     bool
}

// heldPaths describes the paths that reach a program point if the caller
// held the lock. At a join, a path that does not occur for such a caller
// tells nothing about the lock of the caller. The order is important: a
// join takes the smaller value.
type heldPaths uint8

const (
	// heldOccurs: the paths occur, and bits tells what they do.
	heldOccurs heldPaths = iota
	// heldTwice: the function took a second read lock. The lock of the
	// caller stays held, whatever the function does later. Without this
	// rule, a balanced RLock and RUnlock would read as a release of it.
	heldTwice
	// heldDoubtful: the function released a lock that only some paths
	// took. If the release has the same condition as the acquire, the
	// path does not occur. If all paths release, it does:
	//
	//	if !held {
	//		mu.Lock()
	//	}
	//	mu.Unlock()
	heldDoubtful
	// heldBlocked: the function acquired the lock while the caller held
	// it, and waits forever. bits then has the lock as held, so that a
	// balanced Lock and Unlock leaves the lock as it was.
	heldBlocked
)

// sometimesTaken reports whether only some paths hold a lock of the function itself.
func (s status) sometimesTaken() bool {
	return s.took && s.bits&facts.MayIfFree != 0 && s.bits&facts.MustIfFree == 0
}

// netBits returns the effect that a caller observes.
func (s status) netBits() facts.EffectBits {
	if s.entryHeld {
		// The "free on entry" case cannot occur. Report it as "no
		// change", so that a release followed by a new acquire is the
		// identity and not an acquire.
		return s.bits &^ (facts.MustIfFree | facts.MayIfFree)
	}
	return s.bits
}

// then returns the status after code with effect e runs in status s.
func (s status) then(e status) status {
	sometimes := s.sometimesTaken()
	if sometimes && e.bits == facts.MayIfHeld {
		// A possible release, as in a helper that has the condition.
		return s.join(s.then(status{bits: facts.EffectRelease}))
	}
	var out status
	// Each entry condition selects one half of s. That half tells which
	// half of e applies: if the lock is surely held now, the "held
	// before" half of e; if surely free, the "free before" half; if
	// uncertain, both halves joined.
	for _, c := range [2]struct{ must, may facts.EffectBits }{
		{facts.MustIfFree, facts.MayIfFree},
		{facts.MustIfHeld, facts.MayIfHeld},
	} {
		var must, may bool
		switch {
		case s.bits&c.must != 0:
			must, may = e.bits&facts.MustIfHeld != 0, e.bits&facts.MayIfHeld != 0
		case s.bits&c.may == 0:
			must, may = e.bits&facts.MustIfFree != 0, e.bits&facts.MayIfFree != 0
		default:
			must = e.bits&facts.MustIfFree != 0 && e.bits&facts.MustIfHeld != 0
			may = e.bits&(facts.MayIfFree|facts.MayIfHeld) != 0
		}
		if must {
			out.bits |= c.must
		}
		if may {
			out.bits |= c.may
		}
	}
	modeDiffers := s.mode != e.mode && s.mode != facts.LockNone && e.mode != facts.LockNone
	out.mixed = e.mixed || (e.bits&facts.MustIfFree == 0 && (s.mixed || modeDiffers))
	out.entryHeld = s.entryHeld ||
		((e.entryHeld || e.bits == facts.EffectRelease && !e.took) && s.bits&facts.MayIfFree == 0)
	out.ifHeld, out.took = s.ifHeld, s.took || e.took
	switch {
	case e.bits == facts.EffectAcquire && s.bits&facts.MustIfHeld != 0:
		out.took = true
		if e.mode != facts.LockShared {
			out.ifHeld = heldBlocked
		} else if s.ifHeld == heldOccurs {
			out.ifHeld = heldTwice
		}
	case e.bits == facts.EffectRelease && sometimes && s.ifHeld == heldOccurs:
		out.ifHeld = heldDoubtful
		out.bits |= facts.MayIfHeld
	}
	if out.ifHeld == heldBlocked || out.ifHeld == heldTwice {
		out.bits |= facts.MustIfHeld | facts.MayIfHeld
	}
	if out.bits&facts.MayIfFree == 0 {
		out.mode = facts.LockNone
		out.mixed = false
	} else if e.bits&facts.MustIfFree != 0 {
		out.mode = e.mode // e always acquires the lock itself
	} else {
		out.mode = weakerMode(s.mode, e.mode)
	}
	return out
}

// join returns the status at a point that the paths of s and those of o
// reach. Each entry condition uses only the paths that occur for it.
func (s status) join(o status) status {
	// A path that releases the lock of the caller does not occur if the caller does not hold
	// it. Only the other path then tells what happens:
	//
	//	if again {
	//		mu.Unlock()
	//	}
	//	mu.Lock()
	const free = facts.MustIfFree | facts.MayIfFree
	if s.entryHeld && !o.entryHeld {
		s.bits = s.bits&^free | o.bits&free
	} else if o.entryHeld && !s.entryHeld {
		o.bits = o.bits&^free | s.bits&free
	}
	// A path that takes the lock of the caller again does not continue if the caller holds it:
	//
	//	if !held {
	//		mu.Lock()
	//	}
	//	mu.Unlock()
	const held = facts.MustIfHeld | facts.MayIfHeld
	if s.ifHeld > o.ifHeld && s.ifHeld >= heldDoubtful {
		s.bits = s.bits&^held | o.bits&held
	} else if o.ifHeld > s.ifHeld && o.ifHeld >= heldDoubtful {
		o.bits = o.bits&^held | s.bits&held
	}
	return status{
		bits:      s.bits.Join(o.bits),
		mode:      weakerMode(s.mode, o.mode),
		ifHeld:    min(s.ifHeld, o.ifHeld),
		took:      s.took || o.took,
		entryHeld: s.entryHeld && o.entryHeld,
		mixed:     s.mixed || o.mixed || (s.mode != o.mode && s.mode != facts.LockNone && o.mode != facts.LockNone),
	}
}

// weakerMode returns the weaker of two modes, where LockNone means "no
// information" and loses against any real mode.
func weakerMode(a, b facts.LockMode) facts.LockMode {
	switch {
	case a == facts.LockNone:
		return b
	case b == facts.LockNone:
		return a
	}
	return min(a, b)
}

// Effect is a change to the lock state: the result of one lock operation
// or the net result of one call.
type Effect struct {
	Locks []facts.LockEffect
	// UnknownAcquired: a lock without a canonical key may now be held.
	UnknownAcquired bool
	// UnknownPossible: it is not sure that UnknownAcquired takes a lock.
	UnknownPossible bool
	// UnknownReleased: a lock without a canonical key was released.
	UnknownReleased bool
}

func acquireEffect(k engine.LockKey, mode facts.LockMode) Effect {
	return Effect{Locks: []facts.LockEffect{{Lock: k, Mode: mode, Bits: facts.EffectAcquire}}}
}

func releaseEffect(k engine.LockKey) Effect {
	return Effect{Locks: []facts.LockEffect{{Lock: k, Bits: facts.EffectRelease}}}
}

// acquires reports whether the effect can leave a lock held that was not
// held before.
func (e Effect) acquires() bool {
	for _, le := range e.Locks {
		if le.Bits&facts.MayIfFree != 0 {
			return true
		}
	}
	return e.UnknownAcquired
}

// releases reports whether the effect can release a lock that was held before.
func (e Effect) releases() bool {
	return e.UnknownReleased || slices.ContainsFunc(e.Locks, func(le facts.LockEffect) bool { return le.Bits&facts.MustIfHeld == 0 })
}

// DeferOp is one deferred lock effect on the defer stack.
type DeferOp struct {
	Site   *ssa.Defer
	Effect Effect
	// Maybe is true if only some of the paths that reach the current
	// point executed the defer statement.
	Maybe bool
	// Again is true if a path executed the defer statement more than one time, as in a loop that takes each lock of a list.
	Again bool
	// Paired is true if the function surely held an unnamed lock at each execution of the defer statement.
	Paired bool
	// Before is the largest number of unnamed locks that a path held before it took the locks that the effect releases, and
	// of those that it took between two executions of the defer statement and that the effect does not release.
	Before int
	// Since is the largest number of unnamed locks that a path took after it last executed the defer statement.
	Since int
}

// State is the abstract lock state at one program point.
//
// The state is relative to function entry: it tells what the function
// did to each lock, not which locks the caller held. One analysis of a
// function therefore serves every calling context. Entry.extend combines
// a state with the locks held on entry.
//
// The specification of this module names a field MustHeld. Here it is
// the method MustHeld, because the per-lock status carries more than a
// must-held bit: it also tells whether a lock is possibly held, which
// keeps a conditional lock from being read as "not locked".
type State struct {
	// locks holds the status of every lock that the function may have
	// changed. A lock that is absent has the default status.
	locks map[engine.LockKey]status
	// locksShared is true when locks is shared with another State or Held
	// snapshot and must be cloned before mutation.
	locksShared bool
	// weak is true if the function released a lock that has no canonical
	// key. That lock can be any lock: the default status becomes
	// "possibly still held".
	weak bool
	// unknown counts acquired locks that have no canonical key, such as
	// locks[key]. While it is positive, the function may hold a lock
	// that no key names.
	unknown int
	// surely is the number of these locks that the function holds on every path.
	surely int
	// DeferStack models the deferred lock effects active on this path.
	// Each defer statement appears at most once, in first-execution
	// order; RunDefers applies the stack in reverse.
	DeferStack []DeferOp
	// frame is the function of the keys. It is nil in the state of a function without lock operations.
	frame *frame
}

func newState() *State {
	return &State{}
}

func defaultStatus(weak bool) status {
	if weak {
		return status{bits: facts.MayIfHeld}
	}
	return status{bits: facts.EffectIdentity}
}

func (s *State) status(k engine.LockKey) status {
	if st, ok := s.locks[k]; ok {
		return st
	}
	return defaultStatus(s.weak)
}

// set stores a status. A status equal to the default is not stored, so
// that equal states have equal maps.
func (s *State) set(k engine.LockKey, st status) {
	if st == defaultStatus(s.weak) {
		if _, ok := s.locks[k]; !ok {
			return
		}
		if s.locksShared {
			s.locks = maps.Clone(s.locks)
			s.locksShared = false
		}
		delete(s.locks, k)
	} else {
		if cur, ok := s.locks[k]; ok && cur == st {
			return
		}
		if s.locks == nil {
			s.locks = make(map[engine.LockKey]status)
		} else if s.locksShared {
			s.locks = maps.Clone(s.locks)
			s.locksShared = false
		}
		s.locks[k] = st
	}
}

// MustHeld returns the locks that the function itself acquired and still
// holds on every path that reaches this point.
func (s *State) MustHeld() LockSet {
	if len(s.locks) == 0 {
		return nil
	}
	var out LockSet
	for k, st := range s.locks {
		if st.bits&facts.MustIfFree != 0 {
			if out == nil {
				out = make(LockSet)
			}
			out[k] = st.mode
		}
	}
	return out
}

// sometimesTaken reports whether s, which can be nil, has a lock that only some paths took.
func (s *State) sometimesTaken() bool {
	if s != nil {
		for _, st := range s.locks {
			if st.sometimesTaken() {
				return true
			}
		}
	}
	return false
}

// Clone returns a copy of s. The locks map is shared copy-on-write and cloned
// on the first mutation. Effects are immutable and are shared.
// The empty-map path must not write to s (emptyLockState is shared globally).
func (s *State) Clone() *State {
	var locks map[engine.LockKey]status
	shared := false
	if len(s.locks) > 0 {
		locks = s.locks
		s.locksShared = true
		shared = true
	}
	return &State{
		locks:       locks,
		locksShared: shared,
		weak:        s.weak,
		unknown:     s.unknown,
		surely:      s.surely,
		DeferStack:  slices.Clone(s.DeferStack),
		frame:       s.frame,
	}
}

// Apply updates the state with e. If maybe is true the effect happened on
// only some paths: the result is the join of the states with and without
// the effect.
func (s *State) Apply(e Effect, maybe bool) {
	s.releaseByPointer(e)
	for _, le := range e.Locks {
		cur := s.status(le.Lock)
		next := cur.then(status{bits: le.Bits, mode: le.Mode, took: le.Takes})
		if maybe {
			next = cur.join(next)
		}
		s.set(le.Lock, next)
	}
	if e.UnknownReleased {
		s.surely = max(s.surely-1, 0)
		// The release most likely matches an earlier acquire of an
		// unnamed lock. Without one, it can have released any lock.
		if s.unknown > 0 && !maybe {
			s.unknown--
		} else if s.unknown == 0 {
			s.weaken()
		}
	}
	if e.UnknownAcquired {
		s.unknown = min(s.unknown+1, maxUnknown)
		if !maybe && !e.UnknownPossible {
			s.surely = min(s.surely+1, maxUnknown)
		}
		for i := range s.DeferStack {
			s.DeferStack[i].Since = min(s.DeferStack[i].Since+1, maxUnknown)
		}
	}
}

// releaseByPointer handles the release of a lock that the function did not take under this name. The lock is that of the caller, or one that the
// function took under a different name; see frame.sameByPointer. The function then possibly does not hold that one any more.
func (s *State) releaseByPointer(e Effect) {
	for _, le := range e.Locks {
		if le.Bits&(facts.MustIfHeld|facts.MayIfFree) != 0 || s.status(le.Lock).bits&facts.MayIfFree != 0 {
			continue
		}
		for k, st := range s.locks {
			if st.bits&facts.MustIfFree != 0 && s.frame.sameByPointer(k, le.Lock) {
				st.bits &^= facts.MustIfFree
				if st.ifHeld == heldOccurs {
					st.bits &^= facts.MustIfHeld // otherwise, the lock of the caller is a second one, or the path does not occur
				}
				s.set(k, st)
			}
		}
	}
}

// weaken records that any lock may have been released: no lock is held
// for certain any more.
func (s *State) weaken() {
	const must = facts.MustIfFree | facts.MustIfHeld
	old := s.locks
	s.locks = make(map[engine.LockKey]status, len(old))
	s.locksShared = false
	s.weak = true
	for k, st := range old {
		st.bits &^= must
		st.ifHeld, st.took = heldOccurs, false
		s.set(k, st)
	}
}

// PushDefer records a deferred effect. A defer statement that is already
// on the stack is not added again: a defer inside a loop must not make
// the stack grow without bound.
func (s *State) PushDefer(site *ssa.Defer, e Effect) {
	for i, op := range s.DeferStack {
		if op.Site == site {
			// The effect releases one of the locks that the path took after the last execution.
			op.Before = min(op.Before+max(op.Since-1, 0), maxUnknown)
			op.Again, op.Since, op.Paired = true, 0, op.Paired && s.surely > 0
			s.DeferStack[i] = op
			return
		}
	}
	s.DeferStack = append(s.DeferStack, DeferOp{Site: site, Effect: e, Paired: s.surely > 0, Before: max(s.unknown-1, 0)})
}

// RunDefers applies the deferred effects in LIFO order and clears the
// stack. Before each effect is applied, visit receives the deferred
// statement, the state in which the deferred call starts, and whether the
// defer was registered on only some paths.
func (s *State) RunDefers(visit func(site *ssa.Defer, at *State, maybe bool)) {
	stack := s.DeferStack
	s.DeferStack = nil
	for _, op := range slices.Backward(stack) {
		if visit != nil {
			visit(op.Site, s, op.Maybe)
		}
		held := s.unknown
		s.Apply(op.Effect, op.Maybe)
		if op.Maybe {
			s.settleConditional(op.Effect)
		}
		if op.Effect.UnknownReleased && !op.Effect.UnknownAcquired && op.Paired && held > 0 {
			// Each path that executed the defer statement took the lock first.
			s.unknown = held - 1
			if op.Again {
				s.unknown = min(s.unknown, op.Before+op.Since)
			}
		}
	}
}

// settleConditional refines the state after a deferred release that only
// some paths registered. A lock that only some paths acquired is taken
// as released: the paths that registered the defer are assumed to be the
// paths that acquired the lock, as in
//
//	if c {
//		mu.Lock()
//		defer mu.Unlock()
//	}
//
// The analysis is not path-sensitive, so it cannot prove this relation.
func (s *State) settleConditional(e Effect) {
	for _, le := range e.Locks {
		st, changed := s.locks[le.Lock]
		if changed && le.Bits == facts.EffectRelease && st.bits&facts.MustIfFree == 0 {
			st.bits &^= facts.MayIfFree
			st.mode = facts.LockNone
			st.mixed = false
			s.set(le.Lock, st)
		}
	}
}

// Join merges the states of two paths that reach the same block.
//
//   - A lock is held for certain only if both paths hold it, and possibly
//     held if either path does. Exclusive joined with shared gives shared.
//   - The count of unnamed locks takes the maximum.
//   - A deferred effect that both paths registered stays definite. One
//     that only one path registered becomes a Maybe entry.
func Join(a, b *State) *State {
	out := &State{
		frame:   a.frame,
		weak:    a.weak || b.weak,
		unknown: max(a.unknown, b.unknown),
		surely:  min(a.surely, b.surely),
		locks:   Held{locks: a.locks, weak: a.weak}.join(Held{locks: b.locks, weak: b.weak}).locks,
	}
	if len(a.DeferStack) > 0 || len(b.DeferStack) > 0 {
		inB := make(map[*ssa.Defer]DeferOp, len(b.DeferStack))
		for _, op := range b.DeferStack {
			inB[op.Site] = op
		}
		inA := make(map[*ssa.Defer]bool, len(a.DeferStack))
		for _, op := range a.DeferStack {
			inA[op.Site] = true
			other, both := inB[op.Site]
			op.Maybe = op.Maybe || !both || other.Maybe
			if both {
				op.Again = op.Again || other.Again
				op.Paired = op.Paired && other.Paired
				op.Before = max(op.Before, other.Before)
				op.Since = max(op.Since, other.Since)
			} else {
				op.Before = max(op.Before, b.unknown) // the path can execute the defer statement later
			}
			out.DeferStack = append(out.DeferStack, op)
		}
		for _, op := range b.DeferStack {
			if !inA[op.Site] {
				op.Maybe, op.Before = true, max(op.Before, a.unknown)
				out.DeferStack = append(out.DeferStack, op)
			}
		}
	}
	return out
}

// Equal reports whether two states are the same lattice element.
func (s *State) Equal(o *State) bool {
	return s.weak == o.weak && s.unknown == o.unknown && s.surely == o.surely &&
		maps.Equal(s.locks, o.locks) &&
		slices.EqualFunc(s.DeferStack, o.DeferStack, func(x, y DeferOp) bool {
			return x.Site == y.Site && x.Maybe == y.Maybe && x.Again == y.Again && x.Paired == y.Paired && x.Before == y.Before && x.Since == y.Since
		})
}

// Held is an immutable snapshot of the lock part of a State.
type Held struct {
	locks   map[engine.LockKey]status
	weak    bool
	unknown bool
	frame   *frame // see State
}

// Snapshot returns an immutable view of the lock part of the state, sharing
// the underlying map copy-on-write. The empty-map path must not write to s
// (emptyLockState is shared globally).
func (s *State) Snapshot() Held {
	if len(s.locks) == 0 {
		return Held{weak: s.weak, unknown: s.unknown > 0, frame: s.frame}
	}
	s.locksShared = true
	return Held{locks: s.locks, weak: s.weak, unknown: s.unknown > 0, frame: s.frame}
}

func (h Held) status(k engine.LockKey) status {
	if st, ok := h.locks[k]; ok {
		return st
	}
	return defaultStatus(h.weak)
}

// join merges two snapshots of the same program point.
func (h Held) join(o Held) Held {
	out := Held{
		weak:    h.weak || o.weak,
		unknown: h.unknown || o.unknown,
		frame:   h.frame,
	}
	if len(h.locks) == 0 && len(o.locks) == 0 {
		return out
	}
	def := defaultStatus(out.weak)
	for _, m := range []map[engine.LockKey]status{h.locks, o.locks} {
		for k := range m {
			if st := h.status(k).join(o.status(k)); st != def {
				if out.locks == nil {
					out.locks = make(map[engine.LockKey]status)
				}
				out.locks[k] = st
			}
		}
	}
	return out
}

// lostIn reports whether a lock that is held for certain in h is not held
// for certain in the later snapshot.
func (h Held) lostIn(later Held) bool {
	if later.weak && !h.weak {
		return true
	}
	const must = facts.MustIfFree | facts.MustIfHeld
	for k, st := range h.locks {
		if st.bits&must&^later.status(k).bits != 0 {
			return true
		}
	}
	for k, st := range later.locks {
		if h.status(k).bits&must&^st.bits != 0 {
			return true
		}
	}
	return false
}

// keepsEntryLocks reports whether every lock that was held on entry is
// still held for certain.
func (h Held) keepsEntryLocks() bool {
	if h.weak {
		return false
	}
	for _, st := range h.locks {
		if st.bits&facts.MustIfHeld == 0 {
			return false
		}
	}
	return true
}

// Entry describes the context in which a function starts.
type Entry struct {
	// Locks are held by every known caller.
	Locks LockSet
	// Maybe holds the locks that some known callers hold and others do
	// not. A lock that is in Locks and also in Maybe is held by every
	// caller, but not by all in the same mode.
	Maybe KeySet
	// Unknown is true if the callers are not known, or if a caller may
	// hold locks that have no canonical key. An access with no known
	// lock is then ambiguous.
	Unknown bool
	// Named is true if the callers are not known, and the name of the
	// function gives the lock in Locks. The callers can hold other locks too.
	Named bool
	// Once is true if the function runs only inside sync.Once.
	Once bool
	// Async is true if the function can start on another goroutine or at
	// a time that the analysis does not know.
	Async bool
	// Init is true if the function runs only during package
	// initialization, on the goroutine that initializes the package.
	Init bool
	// PrivateParams holds the indices of the frame parameters that, at
	// every known call, point to an object that no other goroutine can
	// see yet (the constructor-helper pattern).
	PrivateParams map[int]bool
}

func (e Entry) equal(o Entry) bool {
	return e.Unknown == o.Unknown && e.Named == o.Named && e.Once == o.Once && e.Async == o.Async && e.Init == o.Init &&
		maps.Equal(e.Locks, o.Locks) && maps.Equal(e.Maybe, o.Maybe) &&
		maps.Equal(e.PrivateParams, o.PrivateParams)
}

// Extend combines an entry context with a function-relative held state.
func (e Entry) Extend(h Held) (locks LockSet, maybe KeySet, unknown bool) {
	return e.extend(h)
}

// KeepsHeld reports whether h preserves a lock that was already held on
// function entry (i.e. does not release k on any path before this point).
func (h Held) KeepsHeld(k engine.LockKey) bool {
	if h.weak {
		return false
	}
	st := h.status(k)
	return st.bits&facts.MustIfHeld != 0 && (st.bits&facts.MustIfFree != 0 || !h.releasedByPointer(k, Entry{}))
}

// MayRelease returns the locks with a name that h does not keep on every path
// if they were held on function entry. all is true if h can release any lock.
func (h Held) MayRelease() (locks []engine.LockKey, all bool) {
	for k, st := range h.locks {
		if st.bits&facts.MustIfHeld == 0 {
			locks = append(locks, k)
		}
	}
	return locks, h.weak
}

// MustLocal reports whether h itself acquired k on every path within the
// function (independently of locks held on entry).
func (h Held) MustLocal(k engine.LockKey) bool {
	st, ok := h.locks[k]
	return ok && st.bits&facts.MustIfFree != 0
}

// MayLocal reports whether h itself acquired k on some path within the
// function. An acquire after the release of a lock held on entry does not count.
func (h Held) MayLocal(k engine.LockKey) bool {
	return h.status(k).netBits()&facts.MayIfFree != 0
}

// StrictLocal reports whether h itself acquired k on every path within the
// function and no unknown release invalidated local lock tracking.
func (h Held) StrictLocal(k engine.LockKey) bool {
	if h.weak {
		return false
	}
	st, ok := h.locks[k]
	return ok && st.bits&facts.MustIfFree != 0
}

// hasLocalHeld reports whether at least one lock is currently held locally
// (acquired on every path from a free entry) and local tracking is not weak.
func (s *State) hasLocalHeld() bool {
	return !s.weak && anyLock(s.locks, facts.MustIfFree)
}

// mayHoldLocal reports whether this function may hold any lock acquired
// locally (including unnamed locks).
func (s *State) mayHoldLocal() bool {
	return s.unknown > 0 || anyLock(s.locks, facts.MayIfFree)
}

// LocalMode returns the mode in which the function itself acquired k on every
// path reaching this point, if every path agrees on the same mode and no
// unknown release invalidated local lock tracking.
func (h Held) LocalMode(k engine.LockKey) (facts.LockMode, bool) {
	if h.weak {
		return facts.LockNone, false
	}
	st, ok := h.locks[k]
	if !ok || st.bits&facts.MustIfFree == 0 || st.mixed || st.mode == facts.LockNone {
		return facts.LockNone, false
	}
	return st.mode, true
}

// DefinitelyNotLocal reports whether k is definitely not held by this function
// on any path from a free entry, and no unknown lock operations occurred.
func (h Held) DefinitelyNotLocal(k engine.LockKey) bool {
	if h.weak || h.unknown {
		return false
	}
	return h.status(k).bits&facts.MayIfFree == 0
}

// releasedByPointer reports whether h released a lock that the entry e does not have, and that is possibly the lock k of a caller.
func (h Held) releasedByPointer(k engine.LockKey, e Entry) bool {
	for other, st := range h.locks {
		if _, held := e.Locks[other]; !held && !e.Maybe[other] && st.bits&(facts.MustIfHeld|facts.MayIfFree) == 0 && h.frame.sameByPointer(other, k) {
			return true
		}
	}
	return false
}

// HoldsByPointer reports whether the function possibly holds the lock held, and this is possibly the lock k under a different name.
func (h Held) HoldsByPointer(held, k engine.LockKey) bool {
	return h.status(held).bits&facts.MayIfFree != 0 && h.frame.sameByPointer(held, k)
}

// extend returns the lock state at a point with local state h in a
// function that started with entry e: the locks held for certain, the
// locks that are possibly held, and whether unnamed locks may be held.
//
// A lock can be in both sets. It is then held for certain in the
// returned mode, and possibly in a stronger mode.
func (e Entry) extend(h Held) (locks LockSet, maybe KeySet, unknown bool) {
	if len(e.Locks) == 0 && len(e.Maybe) == 0 && len(h.locks) == 0 {
		return nil, nil, e.Unknown || h.unknown
	}
	visit := func(k engine.LockKey) {
		st := h.status(k)
		entryMode, heldOnEntry := e.Locks[k]
		var must, may bool
		switch {
		case heldOnEntry:
			must, may = st.bits&facts.MustIfHeld != 0, st.bits&facts.MayIfHeld != 0
		case e.Maybe[k]:
			must = st.bits&facts.MustIfFree != 0 && st.bits&facts.MustIfHeld != 0
			may = st.bits&(facts.MayIfFree|facts.MayIfHeld) != 0
		default:
			must, may = st.bits&facts.MustIfFree != 0, st.bits&facts.MayIfFree != 0
		}
		if must && st.bits&facts.MustIfFree == 0 && h.releasedByPointer(k, e) {
			must = false
		}
		switch {
		case must && st.bits&facts.MustIfFree != 0:
			if locks == nil {
				locks = make(LockSet)
			}
			locks[k] = st.mode
			if st.mixed {
				if maybe == nil {
					maybe = make(KeySet)
				}
				maybe[k] = true
			}
		case must:
			if locks == nil {
				locks = make(LockSet)
			}
			locks[k] = weakerMode(entryMode, st.mode)
			if st.mixed || e.Maybe[k] || (st.mode != facts.LockNone && st.mode != entryMode) {
				if maybe == nil {
					maybe = make(KeySet)
				}
				maybe[k] = true
			}
		case may:
			if maybe == nil {
				maybe = make(KeySet)
			}
			maybe[k] = true
		}
	}
	for k := range e.Locks {
		visit(k)
	}
	for k := range e.Maybe {
		if _, ok := e.Locks[k]; !ok {
			visit(k)
		}
	}
	for k := range h.locks {
		if _, ok := e.Locks[k]; !ok && !e.Maybe[k] {
			visit(k)
		}
	}
	return locks, maybe, e.Unknown || h.unknown
}
