package provenance

import (
	"go/token"
	"go/types"
	"testing"
)

func TestJoin(t *testing.T) {
	intT, strT := types.Typ[types.Int], types.Typ[types.String]
	clean := Provenance{Kind: ProvClean}
	derived := Provenance{Kind: ProvDerivedUintptr, OriginType: intT, OriginPos: 10}
	crossed := Provenance{Kind: ProvDerivedUintptr, OriginType: intT, OriginPos: 20, SafepointHit: 30}
	readOnly := Provenance{Kind: ProvReadOnlyBytes, OriginPos: 40}
	goPtr := Provenance{Kind: ProvGoPtr, OriginType: intT}
	foreign := Provenance{Kind: ProvForeign}

	for _, tc := range []struct {
		name string
		a, b Provenance
		want ProvKind
		hit  token.Pos
	}{
		{"same kind", goPtr, goPtr, ProvGoPtr, 0},
		{"safepoint wins", derived, crossed, ProvDerivedUintptr, 30},
		{"safepoint wins, other order", crossed, derived, ProvDerivedUintptr, 30},
		{"read-only taints clean", readOnly, clean, ProvReadOnlyBytes, 0},
		{"clean is tainted by read-only", clean, readOnly, ProvReadOnlyBytes, 0},
		{"derived taints clean", clean, derived, ProvDerivedUintptr, 0},
		{"clean and pointer", clean, goPtr, ProvUnknown, 0},
		{"Go and foreign memory", goPtr, foreign, ProvUnknown, 0},
		{"read-only taints other memory", readOnly, goPtr, ProvReadOnlyBytes, 0},
		{"read-only taints unknown", Provenance{Kind: ProvUnknown}, readOnly, ProvReadOnlyBytes, 0},
		{"unknown stays unknown", Provenance{Kind: ProvUnknown}, clean, ProvUnknown, 0},
	} {
		got := Join(tc.a, tc.b)
		if got.Kind != tc.want || got.SafepointHit != tc.hit {
			t.Errorf("%s: Join = %v (hit %d), want %v (hit %d)", tc.name, got.Kind, got.SafepointHit, tc.want, tc.hit)
		}
		if back := Join(tc.b, tc.a); back.Kind != got.Kind || back.SafepointHit != got.SafepointHit {
			t.Errorf("%s: Join is not commutative", tc.name)
		}
	}

	// Two origins of different types leave the type unknown.
	other := Provenance{Kind: ProvGoPtr, OriginType: strT}
	if got := Join(goPtr, other); got.Kind != ProvGoPtr || got.OriginType != nil {
		t.Errorf("Join of two origin types = %v with type %v", got.Kind, got.OriginType)
	}
	if got := Join(goPtr, goPtr); got.OriginType != intT {
		t.Errorf("Join of equal origin types lost the type")
	}
}

func TestKindString(t *testing.T) {
	seen := make(map[string]ProvKind)
	for k := ProvClean; k <= ProvForeign; k++ {
		name := k.String()
		if prev, dup := seen[name]; dup {
			t.Errorf("kinds %d and %d share the name %q", prev, k, name)
		}
		seen[name] = k
	}
}

func TestStateJoin(t *testing.T) {
	// One value, with the nil key, is enough here.
	h1, h2 := hit{pos: 5, label: "first"}, hit{pos: 9, label: "second"}
	crossed := state{nil: taint{origin: 1}}
	crossed.cross(h1)
	crossed.cross(h2)
	if crossed[nil].hit != h1 {
		t.Errorf("cross must keep the first safepoint, got %+v", crossed[nil])
	}
	fresh := state{nil: taint{origin: 1}}
	if got := joinStates(fresh, crossed); got[nil].hit != h1 {
		t.Errorf("a crossed value must win a join, got %+v", got[nil])
	}
	if got := joinStates(crossed, fresh); got[nil].hit != h1 {
		t.Errorf("a crossed value must win a join in both orders, got %+v", got[nil])
	}
	if got := joinStates(state{nil: taint{hit: h2}}, state{nil: taint{hit: h1}}); got[nil].hit != h1 {
		t.Errorf("the join keeps the earlier position, got %+v", got[nil])
	}
	// A value that is an address on one path only is an address.
	if got := joinStates(state{}, fresh); len(got) != 1 {
		t.Errorf("an address on one path must win a join, got %v", got)
	}
}
