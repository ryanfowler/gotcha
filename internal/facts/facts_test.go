package facts

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func paramKey(idx int, path string) engine.LockKey {
	return engine.LockKey{Origin: engine.LockOriginParamField, ParamIdx: idx, FieldPath: path}
}

func globalKey(sym string) engine.LockKey {
	return engine.LockKey{Origin: engine.LockOriginGlobal, PkgPath: "example.com/p", Symbol: sym}
}

func TestLockSummaryRoundTrip(t *testing.T) {
	in := &LockSummary{
		Acquires:  []LockTransition{{paramKey(0, "mu"), LockExclusive}},
		Releases:  []LockTransition{{globalKey("globalMu"), LockShared}},
		Uncertain: []LockEffect{{Lock: paramKey(2, "rw"), Mode: LockShared, Bits: MayIfFree | EffectIdentity}},
		FieldTouches: []FieldTouch{{
			Field:     engine.FieldKey{PkgPath: "example.com/p", TypeName: "Store", FieldName: "data"},
			Kind:      AccessWrite,
			Held:      []LockTransition{{paramKey(0, "mu"), LockExclusive}, {globalKey("globalMu"), LockShared}},
			File:      "store.go",
			PosOffset: 120,
			InInit:    true,
			Atomic:    true,
			Once:      true,
			Ambiguous: true,
		}},
		UnknownAcquired:    true,
		UnknownReleased:    true,
		IsLockWrapper:      true,
		WrapperParam:       1,
		WrapperLocks:       []LockTransition{{paramKey(0, "mu"), LockExclusive}},
		ReturnsFresh:       true,
		MutatesRecv:        true,
		MutatesChanOrWhole: true,
		ReturnedAliases: []ReturnAlias{
			{ResultIdx: 1, ParamIdx: 0, FieldPath: "z", Datum: "p.Store.z", GuardLock: "p.Store.mu", Mutated: false},
			{ResultIdx: 0, ParamIdx: 0, FieldPath: "m", Datum: "p.Store.m", GuardLock: "p.Store.mu", Mutated: true},
			{ResultIdx: 0, ParamIdx: 0, FieldPath: "m", Datum: "p.Store.m", GuardLock: "p.Store.mu", Mutated: true},
		},
		Opaque: true,
	}
	in.Normalize()

	data, err := Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	out := new(LockSummary)
	if err := Decode(data, out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip mismatch:\n in: %+v\nout: %+v", in, out)
	}
	if len(out.ReturnedAliases) != 2 || out.ReturnedAliases[0].ResultIdx != 0 || out.ReturnedAliases[1].ResultIdx != 1 {
		t.Errorf("ReturnedAliases not sorted/deduplicated: %+v", out.ReturnedAliases)
	}
}

func TestEmptySummaries(t *testing.T) {
	lock := &LockSummary{Acquires: []LockTransition{}, FieldTouches: []FieldTouch{}}
	lock.Normalize()
	if !lock.IsZero() {
		t.Error("empty LockSummary is not zero")
	}
	if (&LockSummary{MutatesRecv: true}).IsZero() {
		t.Error("LockSummary with MutatesRecv is reported zero")
	}
	if (&LockSummary{MutatesChanOrWhole: true}).IsZero() {
		t.Error("LockSummary with MutatesChanOrWhole is reported zero")
	}

}

func TestNormalizeSortsAndDeduplicates(t *testing.T) {
	s := &LockSummary{
		Acquires: []LockTransition{
			{paramKey(1, "mu"), LockExclusive},
			{paramKey(0, "mu"), LockExclusive},
			{paramKey(0, "mu"), LockShared},
			{globalKey("g"), LockExclusive},
		},
		FieldTouches: []FieldTouch{{
			Field: engine.FieldKey{TypeName: "T", FieldName: "f"},
			Kind:  AccessRead,
			Held:  []LockTransition{{paramKey(1, "mu"), LockExclusive}, {paramKey(0, "mu"), LockExclusive}, {paramKey(1, "mu"), LockShared}},
		}},
		WrapperParam: 3, // ignored: IsLockWrapper is false
	}
	s.Normalize()

	wantAcquires := []LockTransition{
		{paramKey(0, "mu"), LockShared}, // the weaker mode wins
		{paramKey(1, "mu"), LockExclusive},
		{globalKey("g"), LockExclusive},
	}
	if !reflect.DeepEqual(s.Acquires, wantAcquires) {
		t.Errorf("Acquires = %v, want %v", s.Acquires, wantAcquires)
	}
	wantHeld := []LockTransition{{paramKey(0, "mu"), LockExclusive}, {paramKey(1, "mu"), LockShared}}
	if held := s.FieldTouches[0].Held; !reflect.DeepEqual(held, wantHeld) {
		t.Errorf("touch held = %v, want %v", held, wantHeld)
	}
	if s.WrapperParam != 0 {
		t.Errorf("WrapperParam = %d, want 0 for a non-wrapper", s.WrapperParam)
	}
}

func TestSummaryStrings(t *testing.T) {
	s := &LockSummary{
		Acquires:      []LockTransition{{paramKey(0, "mu"), LockExclusive}},
		IsLockWrapper: true,
		WrapperParam:  1,
		WrapperLocks:  []LockTransition{{paramKey(0, "mu"), LockShared}},
	}
	if got, want := s.String(), "acquires[p0.mu:X] wrapper(p1)[p0.mu:R]"; got != want {
		t.Errorf("LockSummary.String = %q, want %q", got, want)
	}
	if got := (&LockSummary{}).String(); got != "none" {
		t.Errorf("empty LockSummary.String = %q", got)
	}
}

func TestNormalizeFieldTouchesIsCanonical(t *testing.T) {
	field := engine.FieldKey{TypeName: "T", FieldName: "f"}
	locked := FieldTouch{Field: field, Kind: AccessRead,
		Held: []LockTransition{{paramKey(0, "mu"), LockExclusive}}}
	unlocked := FieldTouch{Field: field, Kind: AccessRead}

	a := &LockSummary{FieldTouches: []FieldTouch{locked, unlocked, locked}}
	b := &LockSummary{FieldTouches: []FieldTouch{unlocked, locked}}
	a.Normalize()
	b.Normalize()
	if len(a.FieldTouches) != 2 {
		t.Errorf("duplicate touch kept: %d touches", len(a.FieldTouches))
	}
	encA, errA := Encode(a)
	encB, errB := Encode(b)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	if string(encA) != string(encB) {
		t.Error("equal summaries encode to different bytes")
	}
}

func TestEffectBitsJoin(t *testing.T) {
	tests := []struct {
		name       string
		a, b, want EffectBits
	}{
		{"identity with acquire: held only if it was held", EffectIdentity, EffectAcquire, EffectIdentity | MayIfFree},
		{"identity with release: possibly held if it was held", EffectIdentity, EffectRelease, MayIfHeld},
		{"acquire with release: possibly held", EffectAcquire, EffectRelease, MayIfFree | MayIfHeld},
		{"acquire with acquire", EffectAcquire, EffectAcquire, EffectAcquire},
	}
	for _, tt := range tests {
		if got := tt.a.Join(tt.b); got != tt.want {
			t.Errorf("%s: Join = %04b, want %04b", tt.name, got, tt.want)
		}
		if got := tt.b.Join(tt.a); got != tt.want {
			t.Errorf("%s: Join is not commutative", tt.name)
		}
	}
}

func TestSummaryEffects(t *testing.T) {
	s := &LockSummary{
		Acquires:  []LockTransition{{paramKey(0, "a"), LockShared}},
		Releases:  []LockTransition{{paramKey(0, "b"), LockNone}},
		Uncertain: []LockEffect{{Lock: paramKey(0, "c"), Bits: MayIfHeld}},
	}
	want := []LockEffect{
		{Lock: paramKey(0, "a"), Mode: LockShared, Bits: EffectAcquire},
		{Lock: paramKey(0, "b"), Bits: EffectRelease},
		{Lock: paramKey(0, "c"), Bits: MayIfHeld},
	}
	if got := s.Effects(); !reflect.DeepEqual(got, want) {
		t.Errorf("Effects = %+v, want %+v", got, want)
	}
}

// The order in which an analyzer finds the parts of a summary must not change the
// encoded fact.
func TestNormalizeIsDeterministic(t *testing.T) {
	field := func(name string) engine.FieldKey { return engine.FieldKey{TypeName: "T", FieldName: name} }
	lock := LockSummary{
		Acquires:     []LockTransition{{paramKey(0, "a"), LockShared}, {paramKey(0, "a"), LockExclusive}, {globalKey("g"), LockShared}},
		Releases:     []LockTransition{{paramKey(1, "b"), LockNone}, {paramKey(0, "b"), LockNone}, {paramKey(1, "b"), LockNone}},
		Uncertain:    []LockEffect{{Lock: paramKey(0, "c"), Bits: MayIfFree}, {Lock: paramKey(0, "c"), Bits: MayIfHeld}, {Lock: globalKey("c")}},
		WrapperLocks: []LockTransition{{paramKey(0, "w"), LockExclusive}, {paramKey(0, "w"), LockShared}, {paramKey(0, "v"), LockShared}},
		FieldTouches: []FieldTouch{
			{Field: field("f"), Kind: AccessRead},
			{Field: field("f"), Kind: AccessRead, Atomic: true},
			{Field: field("f"), Kind: AccessRead, Held: []LockTransition{{paramKey(1, "m"), LockShared}, {paramKey(0, "m"), LockExclusive}}},
		},
		ReturnedAliases: []ReturnAlias{{ResultIdx: 1}, {ResultIdx: 0, Mutated: true}, {ResultIdx: 0, Shallow: true}},
		IsLockWrapper:   true,
	}

	var wantLock []byte
	for _, p := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		l := lock
		l.Acquires = permuted(lock.Acquires, p)
		l.Releases = permuted(lock.Releases, p)
		l.Uncertain = permuted(lock.Uncertain, p)
		l.WrapperLocks = permuted(lock.WrapperLocks, p)
		l.FieldTouches = permuted(lock.FieldTouches, p)
		l.ReturnedAliases = permuted(lock.ReturnedAliases, p)
		for range 2 { // the second time, the summary is already in its canonical form
			l.Normalize()
			gotLock, err := Encode(&l)
			if err != nil {
				t.Fatal(err)
			}
			if wantLock == nil {
				wantLock = gotLock
			}
			if !bytes.Equal(gotLock, wantLock) {
				t.Errorf("order %v: LockSummary = %+v", p, l)
			}
		}
	}
}

// permuted returns a new list with the elements of list in another order.
func permuted[T any](list []T, order [3]int) []T {
	return []T{list[order[0]], list[order[1]], list[order[2]]}
}
