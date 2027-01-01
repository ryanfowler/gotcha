package lockset

import (
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

func key(path string) engine.LockKey {
	return engine.LockKey{Origin: engine.LockOriginParamField, FieldPath: path}
}

func acquire(path string, mode facts.LockMode) Effect {
	return acquireEffect(key(path), mode)
}

func release(path string) Effect {
	return releaseEffect(key(path))
}

// extend returns the final lock state of st in a function that starts
// with the given entry locks, in the form "must | maybe".
func extend(st *State, entry ...string) string {
	e := Entry{Locks: LockSet{}}
	for _, k := range entry {
		e.Locks[key(k)] = facts.LockExclusive
	}
	locks, maybe, _ := e.extend(st.Snapshot())
	return locks.String() + " | " + maybe.String()
}

func TestLockSetMeet(t *testing.T) {
	a := LockSet{key("mu"): facts.LockExclusive, key("rw"): facts.LockExclusive, key("a"): facts.LockShared}
	b := LockSet{key("mu"): facts.LockExclusive, key("rw"): facts.LockShared, key("b"): facts.LockShared}
	got := a.Meet(b)
	if got.String() != "p0.mu:X p0.rw:R" {
		t.Errorf("Meet = %q, want %q", got, "p0.mu:X p0.rw:R")
	}
	if a.Meet(nil).String() != "" {
		t.Error("Meet with an empty set is not empty")
	}
}

func TestApplyLockAndUnlock(t *testing.T) {
	st := newState()
	st.Apply(acquire("mu", facts.LockExclusive), false)
	if st.MustHeld()[key("mu")] != facts.LockExclusive {
		t.Fatal("lock not held after acquire")
	}
	st.Apply(release("mu"), false)
	if got := extend(st); got != " | " {
		t.Errorf("after lock/unlock, free on entry: %q", got)
	}
	// A caller that holds the lock cannot get past the Lock call, so the
	// balanced pair does not read as a release of the caller's lock.
	if got := extend(st, "mu"); got != "p0.mu:X | " {
		t.Errorf("after lock/unlock, held on entry: %q", got)
	}
}

// TestReleaseAndReacquire checks the unlock/relock pattern of a function
// that runs with a lock of its caller.
func TestReleaseAndReacquire(t *testing.T) {
	st := newState()
	st.Apply(release("mu"), false)
	if got := extend(st, "mu"); got != " | " {
		t.Errorf("after release of an entry lock: %q", got)
	}
	st.Apply(acquire("mu", facts.LockExclusive), false)
	if got := extend(st, "mu"); got != "p0.mu:X | " {
		t.Errorf("after reacquire: %q", got)
	}
	if !st.Snapshot().keepsEntryLocks() {
		t.Error("a reacquired entry lock is kept")
	}
	// The caller must hold the lock, so the net effect is "no change"
	// and not "acquire".
	if got := st.status(key("mu")).netBits(); got != facts.EffectIdentity {
		t.Errorf("net effect of release and reacquire = %04b, want identity", got)
	}
	// A balanced lock and unlock is no release of the lock of a caller.
	st = newState()
	st.Apply(acquire("mu", facts.LockExclusive), false)
	st.Apply(release("mu"), false)
	if got := st.status(key("mu")).netBits(); got != facts.EffectIdentity {
		t.Errorf("net effect of lock and unlock = %04b, want identity", got)
	}

	// A balanced RLock/RUnlock (direct or conditional with defer) must clear
	// local mode so a caller holding LockExclusive is not downgraded to Shared.
	st = newState()
	st.Apply(acquire("rw", facts.LockShared), false)
	st.Apply(release("rw"), false)
	if got := extend(st, "rw"); got != "p0.rw:X | " {
		t.Errorf("after balanced RLock/RUnlock with exclusive entry: %q, want %q", got, "p0.rw:X | ")
	}

	d := new(ssa.Defer)
	a, b := newState(), newState()
	a.Apply(acquire("rw", facts.LockShared), false)
	a.PushDefer(d, release("rw"))
	j := Join(a, b)
	j.RunDefers(nil)
	if got := extend(j, "rw"); got != "p0.rw:X | " {
		t.Errorf("after conditional RLock/defer RUnlock with exclusive entry: %q, want %q", got, "p0.rw:X | ")
	}
}

func TestApplyMaybe(t *testing.T) {
	st := newState()
	st.Apply(acquire("mu", facts.LockExclusive), true)
	if len(st.MustHeld()) != 0 {
		t.Error("a possible acquire must not be guaranteed")
	}
	if got := extend(st); got != " | p0.mu" {
		t.Errorf("after a possible acquire: %q", got)
	}
	// The lock of a caller stays held.
	if got := extend(st, "mu"); got != "p0.mu:X | " {
		t.Errorf("possible acquire with the lock held on entry: %q", got)
	}

	st = newState()
	st.Apply(acquire("mu", facts.LockExclusive), false)
	st.Apply(release("mu"), true)
	if got := extend(st); got != " | p0.mu" {
		t.Errorf("after a possible release: %q", got)
	}
}

func TestUnknownLocks(t *testing.T) {
	st := newState()
	for range 2 * maxUnknown {
		st.Apply(Effect{UnknownAcquired: true}, false)
	}
	if st.unknown != maxUnknown {
		t.Errorf("unknown = %d, want the cap %d", st.unknown, maxUnknown)
	}
	if !st.Snapshot().unknown {
		t.Error("snapshot does not report the unknown lock")
	}

	// A release without a name balances an acquire without a name.
	st = newState()
	st.Apply(acquire("mu", facts.LockExclusive), false)
	st.Apply(Effect{UnknownAcquired: true}, false)
	st.Apply(Effect{UnknownReleased: true}, false)
	if st.unknown != 0 || st.weak {
		t.Errorf("balanced unnamed lock: unknown %d, weak %v", st.unknown, st.weak)
	}
	if got := extend(st); got != "p0.mu:X | " {
		t.Errorf("named lock after a balanced unnamed lock: %q", got)
	}

	// With no unnamed lock held, the release can be of any lock.
	st.Apply(Effect{UnknownReleased: true}, false)
	if got := extend(st, "other"); got != " | p0.mu p0.other" {
		t.Errorf("after an unnamed release: %q", got)
	}
	if st.Snapshot().keepsEntryLocks() {
		t.Error("an unnamed release can release an entry lock")
	}
	// A lock acquired later is held for certain again.
	st.Apply(acquire("mu", facts.LockShared), false)
	if got := extend(st); got != "p0.mu:R | " {
		t.Errorf("acquire after an unnamed release: %q", got)
	}
}

func TestJoin(t *testing.T) {
	a, b := newState(), newState()
	a.Apply(acquire("mu", facts.LockExclusive), false)
	a.Apply(acquire("rw", facts.LockExclusive), false)
	a.Apply(release("entry1"), false)
	b.Apply(acquire("rw", facts.LockShared), false)
	b.Apply(Effect{UnknownAcquired: true}, false)

	j := Join(a, b)
	if j.MustHeld().String() != "p0.rw:R" {
		t.Errorf("MustHeld = %q, want p0.rw:R", j.MustHeld())
	}
	if got := extend(j, "entry1"); got != "p0.rw:R | p0.entry1 p0.mu p0.rw" {
		t.Errorf("joined state = %q", got)
	}
	if j.unknown != 1 {
		t.Errorf("unknown = %d, want 1", j.unknown)
	}
	// Join must not modify its inputs.
	if a.MustHeld().String() != "p0.mu:X p0.rw:X" || b.MustHeld().String() != "p0.rw:R" {
		t.Error("Join modified an input state")
	}
	if !Join(a, a).Equal(a) {
		t.Error("Join(a, a) != a")
	}
	if !Join(a, b).Equal(Join(b, a)) {
		t.Error("Join is not commutative")
	}

	// A weak state joined with a normal one: the default status of the
	// result is weak, and named locks keep their own status.
	w := newState()
	w.Apply(Effect{UnknownReleased: true}, false)
	jw := Join(a, w)
	if got := extend(jw, "other"); got != " | p0.mu p0.other p0.rw" {
		t.Errorf("join with a weak state = %q", got)
	}
	if !Join(a, w).Equal(Join(w, a)) {
		t.Error("Join with a weak state is not commutative")
	}
}

func TestDeferStack(t *testing.T) {
	d1, d2 := new(ssa.Defer), new(ssa.Defer)

	st := newState()
	st.Apply(acquire("a", facts.LockExclusive), false)
	st.Apply(acquire("b", facts.LockExclusive), false)
	st.PushDefer(d1, release("a"))
	st.PushDefer(d2, release("b"))
	st.PushDefer(d1, release("a")) // the same statement again, as in a loop
	if len(st.DeferStack) != 2 {
		t.Fatalf("stack has %d entries, want 2", len(st.DeferStack))
	}

	var order []*ssa.Defer
	var heldAtFirst string
	st.RunDefers(func(site *ssa.Defer, at *State, _ bool) {
		if len(order) == 0 {
			heldAtFirst = at.MustHeld().String()
		}
		order = append(order, site)
	})
	if len(order) != 2 || order[0] != d2 || order[1] != d1 {
		t.Error("defers did not run in LIFO order")
	}
	if heldAtFirst != "p0.a:X p0.b:X" {
		t.Errorf("state at first deferred call = %q", heldAtFirst)
	}
	if len(st.MustHeld()) != 0 || len(st.DeferStack) != 0 {
		t.Errorf("after RunDefers: held %v, stack %d", st.MustHeld(), len(st.DeferStack))
	}
}

func TestJoinDivergentDefers(t *testing.T) {
	d1, d2 := new(ssa.Defer), new(ssa.Defer)

	// Path a: lock and defer unlock. Path b: neither.
	a, b := newState(), newState()
	a.Apply(acquire("mu", facts.LockExclusive), false)
	a.PushDefer(d1, release("mu"))
	// Both paths share an earlier defer.
	shared := newState()
	shared.Apply(acquire("rw", facts.LockShared), false)
	shared.PushDefer(d2, release("rw"))
	a2, b2 := shared.Clone(), shared.Clone()
	a2.Apply(acquire("mu", facts.LockExclusive), false)
	a2.PushDefer(d1, release("mu"))

	j := Join(a, b)
	if len(j.DeferStack) != 1 || !j.DeferStack[0].Maybe {
		t.Fatalf("divergent defer must stay as a Maybe entry: %+v", j.DeferStack)
	}
	j.RunDefers(nil)
	if got := extend(j); got != " | " {
		t.Errorf("after a conditional lock with its deferred unlock: %q", got)
	}
	if got := extend(j, "mu"); got != "p0.mu:X | " {
		t.Errorf("a conditional lock/unlock pair must keep the lock of the caller: %q", got)
	}

	j2 := Join(a2, b2)
	if len(j2.DeferStack) != 2 || j2.DeferStack[0].Maybe || !j2.DeferStack[1].Maybe {
		t.Fatalf("shared defer must stay definite: %+v", j2.DeferStack)
	}
	j2.RunDefers(nil)
	if len(j2.MustHeld()) != 0 {
		t.Errorf("held after defers: %v", j2.MustHeld())
	}
	if !Join(a, b).Equal(Join(a, Join(a, b))) {
		t.Error("Join is not idempotent with a Maybe entry")
	}
}

func TestEntryExtend(t *testing.T) {
	entry := Entry{
		Locks: LockSet{key("mu"): facts.LockExclusive, key("rw"): facts.LockShared},
		Maybe: KeySet{key("some"): true},
	}
	st := newState()
	st.Apply(release("mu"), false)
	st.Apply(acquire("x", facts.LockExclusive), false)

	locks, maybe, unknown := entry.extend(st.Snapshot())
	if locks.String() != "p0.rw:R p0.x:X" || maybe.String() != "p0.some" || unknown {
		t.Errorf("extend = %q, %q, %v", locks, maybe, unknown)
	}
	if _, _, unknown := (Entry{Unknown: true}).extend(st.Snapshot()); !unknown {
		t.Error("an unknown entry must give an unknown result")
	}
}

// TestStatusThen checks the composition of effects against a direct
// simulation of both entry conditions.
func TestStatusThen(t *testing.T) {
	all := make([]facts.EffectBits, 0, 16)
	for b := facts.EffectBits(0); b < 16; b++ {
		// "Must" without "may" is not a consistent status.
		if b&facts.MustIfFree != 0 && b&facts.MayIfFree == 0 || b&facts.MustIfHeld != 0 && b&facts.MayIfHeld == 0 {
			continue
		}
		all = append(all, b)
	}
	id := status{bits: facts.EffectIdentity}
	for _, b := range all {
		s := status{bits: b}
		if got := id.then(s); got.bits != b {
			t.Errorf("identity.then(%04b) = %04b", b, got.bits)
		}
		if got := s.then(id); got.bits != b {
			t.Errorf("%04b.then(identity) = %04b", b, got.bits)
		}
		if got := s.join(s); got.bits != b {
			t.Errorf("%04b.join(itself) = %04b", b, got.bits)
		}
		if got := s.then(status{bits: facts.EffectAcquire}); got.bits != facts.EffectAcquire {
			t.Errorf("%04b.then(acquire) = %04b", b, got.bits)
		}
		if got := s.then(status{bits: facts.EffectRelease}); got.bits != facts.EffectRelease {
			t.Errorf("%04b.then(release) = %04b", b, got.bits)
		}
	}
}

func TestHeldLocalModeAndDefinitelyNotLocal(t *testing.T) {
	k := key("rw")

	st := newState()
	if !st.Snapshot().DefinitelyNotLocal(k) {
		t.Error("fresh state should be DefinitelyNotLocal")
	}
	if _, ok := st.Snapshot().LocalMode(k); ok {
		t.Error("fresh state should have no LocalMode")
	}

	st.Apply(acquire("rw", facts.LockExclusive), false)
	if mode, ok := st.Snapshot().LocalMode(k); !ok || mode != facts.LockExclusive {
		t.Errorf("after Lock: LocalMode = (%v, %v), want (LockExclusive, true)", mode, ok)
	}
	if st.Snapshot().DefinitelyNotLocal(k) {
		t.Error("after Lock: should not be DefinitelyNotLocal")
	}

	// Sequential non-overwriting effect with a differing mode must set mixed,
	// clearing LocalMode rather than downgrading Exclusive to Shared.
	st.Apply(Effect{Locks: []facts.LockEffect{{
		Lock: k,
		Mode: facts.LockShared,
		Bits: facts.MayIfFree | facts.MustIfHeld | facts.MayIfHeld,
	}}}, false)
	if _, ok := st.Snapshot().LocalMode(k); ok {
		t.Error("after mixing Exclusive with uncertain Shared effect: LocalMode should be false")
	}

	// Explicit release clears MayIfFree -> DefinitelyNotLocal becomes true.
	st.Apply(release("rw"), false)
	if !st.Snapshot().DefinitelyNotLocal(k) {
		t.Error("after release: should be DefinitelyNotLocal")
	}

	// Conditional acquire sets MayIfFree -> DefinitelyNotLocal becomes false.
	st.Apply(acquire("rw", facts.LockShared), true)
	if st.Snapshot().DefinitelyNotLocal(k) {
		t.Error("after maybe-acquire: should not be DefinitelyNotLocal")
	}
	if _, ok := st.Snapshot().LocalMode(k); ok {
		t.Error("after maybe-acquire: LocalMode should be false")
	}

	// Unknown acquire or release disables DefinitelyNotLocal.
	st2 := newState()
	st2.Apply(Effect{UnknownAcquired: true}, false)
	if st2.Snapshot().DefinitelyNotLocal(k) {
		t.Error("with unknown acquired: should not be DefinitelyNotLocal")
	}
	st3 := newState()
	st3.Apply(acquire("rw", facts.LockShared), false)
	st3.Apply(Effect{UnknownReleased: true}, false)
	if _, ok := st3.Snapshot().LocalMode(k); ok {
		t.Error("after unknown release: LocalMode should be false")
	}
	if st3.Snapshot().DefinitelyNotLocal(k) {
		t.Error("after unknown release: should not be DefinitelyNotLocal")
	}
}

// TestDeferredUnknownRelease tests locks without a name that a deferred call releases, on some paths or in a loop.
func TestDeferredUnknownRelease(t *testing.T) {
	lock := func(st *State, site *ssa.Defer) {
		st.Apply(Effect{UnknownAcquired: true}, false)
		st.PushDefer(site, Effect{UnknownReleased: true})
	}
	conditional := func(before *State) *State {
		locked := before.Clone()
		lock(locked, new(ssa.Defer))
		return Join(before, locked)
	}
	loop := func(before *State) *State {
		site := new(ssa.Defer)
		st := before
		for range 3 {
			next := st.Clone()
			lock(next, site)
			st = Join(st, next)
		}
		return st
	}
	kept := newState()
	kept.Apply(Effect{UnknownAcquired: true}, false)
	// The two conditions are different.
	unpaired := Join(newState(), kept)
	released := unpaired.Clone()
	released.PushDefer(new(ssa.Defer), Effect{UnknownReleased: true})
	unpaired = Join(unpaired, released)
	later := loop(newState())
	later.Apply(Effect{UnknownAcquired: true}, false)
	for _, tc := range []struct {
		name   string
		state  *State
		before int
	}{
		{"on some paths", conditional(newState()), 0},
		{"on some paths, with a different lock", conditional(kept), 1},
		{"in a loop", loop(newState()), 0},
		{"in a loop, with a different lock", loop(kept), 1},
		{"on other paths", unpaired, 1},
		{"in a loop before a different lock", later, 1},
	} {
		if !tc.state.Snapshot().MayHold() {
			t.Errorf("%s: the function does not hold the lock before it returns", tc.name)
		}
		tc.state.RunDefers(nil)
		if tc.state.unknown != tc.before || tc.state.weak {
			t.Errorf("%s: %d locks after the deferred calls, want %d (weak: %v)", tc.name, tc.state.unknown, tc.before, tc.state.weak)
		}
	}
}

// TestStatusJoinOrder checks that the order of the joins does not change the result, for each status that a short function can have.
func TestStatusJoinOrder(t *testing.T) {
	effects := []status{
		{bits: facts.EffectAcquire, mode: facts.LockExclusive},
		{bits: facts.EffectAcquire, mode: facts.LockShared},
		{bits: facts.EffectRelease},
		{bits: facts.EffectRelease, took: true},
		{bits: facts.MayIfHeld},
	}
	all := []status{{bits: facts.EffectIdentity}}
	seen := map[status]bool{all[0]: true}
	add := func(s status) {
		if !seen[s] {
			seen[s] = true
			all = append(all, s)
		}
	}
	for i := 0; i < len(all); i++ {
		for _, e := range effects {
			add(all[i].then(e))
		}
		for j := range i {
			add(all[i].join(all[j]))
		}
	}
	for _, a := range all {
		if a.join(a) != a {
			t.Fatalf("%+v: the join with itself is %+v", a, a.join(a))
		}
		for _, b := range all {
			ab := a.join(b)
			if ab != b.join(a) {
				t.Fatalf("%+v and %+v: the order changes the join", a, b)
			}
			if ab.join(b) != ab {
				t.Fatalf("%+v and %+v: a second join changes the result", a, b)
			}
			for _, c := range all {
				if ab.join(c) != a.join(b.join(c)) {
					t.Fatalf("%+v, %+v, and %+v: %+v is not %+v", a, b, c, ab.join(c), a.join(b.join(c)))
				}
			}
		}
	}
	t.Logf("%d statuses", len(all))
}
