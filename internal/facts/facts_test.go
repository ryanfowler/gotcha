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
			HeldLocks: []engine.LockKey{paramKey(0, "mu"), globalKey("globalMu")},
			HeldModes: []LockMode{LockExclusive, LockShared},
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

func TestEmptySummariesRoundTrip(t *testing.T) {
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
	data, err := Encode(lock)
	if err != nil {
		t.Fatal(err)
	}
	gotLock := new(LockSummary)
	if err := Decode(data, gotLock); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(lock, gotLock) {
		t.Errorf("empty LockSummary changed: %+v", gotLock)
	}

	unsafeSum := &UnsafeSummary{MutatesByteSliceParam: []int{}}
	unsafeSum.Normalize()
	if !unsafeSum.IsZero() {
		t.Error("empty UnsafeSummary is not zero")
	}
	data, err = Encode(unsafeSum)
	if err != nil {
		t.Fatal(err)
	}
	gotUnsafe := new(UnsafeSummary)
	if err := Decode(data, gotUnsafe); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(unsafeSum, gotUnsafe) {
		t.Errorf("empty UnsafeSummary changed: %+v", gotUnsafe)
	}
}

func TestUnsafeSummaryRoundTrip(t *testing.T) {
	in := &UnsafeSummary{
		ReturnsDerivedUintptr: true,
		ReturnsReadOnlyBytes:  true,
		MutatesByteSliceParam: []int{2, 0, 2},
		Opaque:                true,
	}
	in.Normalize()
	if want := []int{0, 2}; !reflect.DeepEqual(in.MutatesByteSliceParam, want) {
		t.Fatalf("Normalize: got %v, want %v", in.MutatesByteSliceParam, want)
	}
	data, err := Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	out := new(UnsafeSummary)
	if err := Decode(data, out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip mismatch:\n in: %+v\nout: %+v", in, out)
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
			Field:     engine.FieldKey{TypeName: "T", FieldName: "f"},
			Kind:      AccessRead,
			HeldLocks: []engine.LockKey{paramKey(1, "mu"), paramKey(0, "mu"), paramKey(1, "mu")},
			HeldModes: []LockMode{LockShared, LockExclusive, LockExclusive},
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
	touch := s.FieldTouches[0]
	wantLocks := []engine.LockKey{paramKey(0, "mu"), paramKey(1, "mu")}
	wantModes := []LockMode{LockExclusive, LockShared}
	if !reflect.DeepEqual(touch.HeldLocks, wantLocks) || !reflect.DeepEqual(touch.HeldModes, wantModes) {
		t.Errorf("touch held = %v %v, want %v %v", touch.HeldLocks, touch.HeldModes, wantLocks, wantModes)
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
	u := &UnsafeSummary{ReturnsDerivedUintptr: true, MutatesByteSliceParam: []int{0}}
	u.Normalize()
	if got, want := u.String(), "returns-uintptr mutates[0]"; got != want {
		t.Errorf("UnsafeSummary.String = %q, want %q", got, want)
	}
	u = &UnsafeSummary{DerivedResults: []int{1}, ReadOnlyResults: []int{2, 0}, ForeignResults: []int{0}}
	u.Normalize()
	if got, want := u.String(), "returns-uintptr[1] returns-readonly[0 2] returns-foreign"; got != want {
		t.Errorf("UnsafeSummary.String = %q, want %q", got, want)
	}
	if !u.ReturnsDerivedUintptr || !u.ReturnsReadOnlyBytes {
		t.Error("Normalize must set the booleans from the index lists")
	}
}

func TestNormalizeFieldTouchesIsCanonical(t *testing.T) {
	field := engine.FieldKey{TypeName: "T", FieldName: "f"}
	locked := FieldTouch{Field: field, Kind: AccessRead,
		HeldLocks: []engine.LockKey{paramKey(0, "mu")}, HeldModes: []LockMode{LockExclusive}}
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

func TestNormalizeDropsLockWithoutMode(t *testing.T) {
	s := &LockSummary{FieldTouches: []FieldTouch{{
		HeldLocks: []engine.LockKey{paramKey(0, "mu"), paramKey(1, "mu")},
		HeldModes: []LockMode{LockShared},
	}}}
	s.Normalize()
	touch := s.FieldTouches[0]
	if len(touch.HeldLocks) != 1 || len(touch.HeldModes) != 1 || touch.HeldModes[0] != LockShared {
		t.Errorf("held = %v %v, want one shared lock", touch.HeldLocks, touch.HeldModes)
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
			{Field: field("f"), Kind: AccessRead, HeldLocks: []engine.LockKey{paramKey(1, "m"), paramKey(0, "m")}, HeldModes: []LockMode{LockShared, LockExclusive}},
		},
		ReturnedAliases: []ReturnAlias{{ResultIdx: 1}, {ResultIdx: 0, Mutated: true}, {ResultIdx: 0, Shallow: true}},
		IsLockWrapper:   true,
	}
	unsafeSum := UnsafeSummary{
		DerivedResults:        []int{2, 0, 2},
		ReadOnlyResults:       []int{1, 3, 1},
		ForeignResults:        []int{5, 4, 4},
		MutatesByteSliceParam: []int{0, 7, 6},
	}

	var wantLock, wantUnsafe []byte
	for _, p := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		l := lock
		l.Acquires = permuted(lock.Acquires, p)
		l.Releases = permuted(lock.Releases, p)
		l.Uncertain = permuted(lock.Uncertain, p)
		l.WrapperLocks = permuted(lock.WrapperLocks, p)
		l.FieldTouches = permuted(lock.FieldTouches, p)
		l.ReturnedAliases = permuted(lock.ReturnedAliases, p)
		u := UnsafeSummary{
			DerivedResults:        permuted(unsafeSum.DerivedResults, p),
			ReadOnlyResults:       permuted(unsafeSum.ReadOnlyResults, p),
			ForeignResults:        permuted(unsafeSum.ForeignResults, p),
			MutatesByteSliceParam: permuted(unsafeSum.MutatesByteSliceParam, p),
		}
		for range 2 { // the second time, the summary is already in its canonical form
			l.Normalize()
			u.Normalize()
			gotLock, err := Encode(&l)
			if err != nil {
				t.Fatal(err)
			}
			gotUnsafe, err := Encode(&u)
			if err != nil {
				t.Fatal(err)
			}
			if wantLock == nil {
				wantLock, wantUnsafe = gotLock, gotUnsafe
			}
			if !bytes.Equal(gotLock, wantLock) {
				t.Errorf("order %v: LockSummary = %+v", p, l)
			}
			if !bytes.Equal(gotUnsafe, wantUnsafe) {
				t.Errorf("order %v: UnsafeSummary = %+v", p, u)
			}
		}
	}
}

// permuted returns a new list with the elements of list in another order.
func permuted[T any](list []T, order [3]int) []T {
	return []T{list[order[0]], list[order[1]], list[order[2]]}
}
