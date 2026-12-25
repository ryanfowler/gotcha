package provenance

import (
	"go/constant"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/ssa"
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
		{"read-only and other memory", readOnly, goPtr, ProvUnknown, 0},
		{"read-only and unknown", Provenance{Kind: ProvUnknown}, readOnly, ProvUnknown, 0},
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

func TestJoinCommutativeAndSound(t *testing.T) {
	intT := types.Typ[types.Int]
	strT := types.Typ[types.String]
	intPtrT := types.NewPointer(intT)
	intPtrT2 := types.NewPointer(intT)

	values := []Provenance{
		{Kind: ProvClean},
		{Kind: ProvGoPtr},
		{Kind: ProvGoPtr, OriginType: intT, OriginPos: 10},
		{Kind: ProvGoPtr, OriginType: strT, OriginPos: 20},
		{Kind: ProvGoPtr, OriginType: intPtrT, OriginPos: 15},
		{Kind: ProvGoPtr, OriginType: intPtrT2, OriginPos: 25},
		{Kind: ProvUnsafePtr},
		{Kind: ProvUnsafePtr, OriginType: intT, OriginPos: 10},
		{Kind: ProvUnsafePtr, OriginType: strT, OriginPos: 20},
		{Kind: ProvDerivedUintptr, OriginPos: 10},
		{Kind: ProvDerivedUintptr, OriginType: intT, OriginPos: 10},
		{Kind: ProvDerivedUintptr, OriginType: strT, OriginPos: 20},
		{Kind: ProvDerivedUintptr, OriginPos: 10, SafepointHit: 30},
		{Kind: ProvDerivedUintptr, OriginType: intT, OriginPos: 10, SafepointHit: 30},
		{Kind: ProvDerivedUintptr, OriginType: strT, OriginPos: 20, SafepointHit: 15},
		{Kind: ProvReadOnlyBytes, OriginPos: 40},
		{Kind: ProvReadOnlyBytes, OriginPos: 50},
		{Kind: ProvUnknown},
		{Kind: ProvForeign, OriginPos: 60},
	}

	sameType := func(a, b types.Type) bool {
		if a == nil || b == nil {
			return a == b
		}
		return types.Identical(a, b)
	}

	for i, a := range values {
		for j, b := range values {
			ab := Join(a, b)
			ba := Join(b, a)
			if ab.Kind != ba.Kind || ab.SafepointHit != ba.SafepointHit || ab.OriginPos != ba.OriginPos || !sameType(ab.OriginType, ba.OriginType) {
				t.Errorf("Join not commutative for (%d, %d): Join(a,b)=%+v, Join(b,a)=%+v", i, j, ab, ba)
			}
		}
	}

	// Joining a known OriginType with nil must clear OriginType in both orders.
	typed := Provenance{Kind: ProvGoPtr, OriginType: intT}
	untyped := Provenance{Kind: ProvGoPtr}
	if got := Join(typed, untyped); got.OriginType != nil {
		t.Errorf("Join(typed, untyped).OriginType = %v, want nil", got.OriginType)
	}
	if got := Join(untyped, typed); got.OriginType != nil {
		t.Errorf("Join(untyped, typed).OriginType = %v, want nil", got.OriginType)
	}

	// Joining ProvDerivedUintptr with different OriginTypes where only one
	// crossed a safepoint must keep SafepointHit AND clear OriginType in both orders.
	freshInt := Provenance{Kind: ProvDerivedUintptr, OriginType: intT, OriginPos: 10}
	crossedStr := Provenance{Kind: ProvDerivedUintptr, OriginType: strT, OriginPos: 20, SafepointHit: 30}
	crossedNil := Provenance{Kind: ProvDerivedUintptr, OriginPos: 20, SafepointHit: 30}
	for _, pair := range [][2]Provenance{
		{freshInt, crossedStr},
		{crossedStr, freshInt},
		{freshInt, crossedNil},
		{crossedNil, freshInt},
	} {
		got := Join(pair[0], pair[1])
		if got.Kind != ProvDerivedUintptr || got.SafepointHit != 30 || got.OriginType != nil {
			t.Errorf("Join(%+v, %+v) = %+v, want derived hit=30 OriginType=nil", pair[0], pair[1], got)
		}
	}
}

func TestIsAlignMask(t *testing.T) {
	sizes32 := types.SizesFor("gc", "386")
	sizes64 := types.SizesFor("gc", "amd64")

	mkConst := func(v constant.Value, typ types.Type) *ssa.Const {
		return ssa.NewConst(v, typ)
	}

	cases := []struct {
		name  string
		val   ssa.Value
		sizes types.Sizes
		want  bool
	}{
		{
			name:  "32-bit ^uintptr(7)",
			val:   mkConst(constant.MakeUint64(0xfffffff8), types.Typ[types.Uintptr]),
			sizes: sizes32,
			want:  true,
		},
		{
			name:  "64-bit 0xfffffff8 is not align mask",
			val:   mkConst(constant.MakeUint64(0xfffffff8), types.Typ[types.Uintptr]),
			sizes: sizes64,
			want:  false,
		},
		{
			name:  "64-bit ^uintptr(7)",
			val:   mkConst(constant.MakeUint64(0xfffffffffffffff8), types.Typ[types.Uintptr]),
			sizes: sizes64,
			want:  true,
		},
		{
			name:  "uint32 ^uint32(7) on 32-bit",
			val:   mkConst(constant.MakeUint64(0xfffffff8), types.Typ[types.Uint32]),
			sizes: sizes32,
			want:  true,
		},
		{
			name:  "uint32 ^uint32(7) on 64-bit",
			val:   mkConst(constant.MakeUint64(0xfffffff8), types.Typ[types.Uint32]),
			sizes: sizes64,
			want:  true,
		},
		{
			name:  "32-bit uint ^uint(7)",
			val:   mkConst(constant.MakeUint64(0xfffffff8), types.Typ[types.Uint]),
			sizes: sizes32,
			want:  true,
		},
		{
			name:  "64-bit uint 0xfffffff8 is not align mask",
			val:   mkConst(constant.MakeUint64(0xfffffff8), types.Typ[types.Uint]),
			sizes: sizes64,
			want:  false,
		},
		{
			name:  "low-bit mask 7 on 32-bit",
			val:   mkConst(constant.MakeUint64(7), types.Typ[types.Uintptr]),
			sizes: sizes32,
			want:  false,
		},
		{
			name:  "low-bit mask 7 on 64-bit",
			val:   mkConst(constant.MakeUint64(7), types.Typ[types.Uintptr]),
			sizes: sizes64,
			want:  false,
		},
		{
			name:  "signed -8 on 32-bit",
			val:   mkConst(constant.MakeInt64(-8), types.Typ[types.Int]),
			sizes: sizes32,
			want:  true,
		},
		{
			name:  "signed -8 on 64-bit",
			val:   mkConst(constant.MakeInt64(-8), types.Typ[types.Int64]),
			sizes: sizes64,
			want:  true,
		},
		{
			name:  "signed +7",
			val:   mkConst(constant.MakeInt64(7), types.Typ[types.Int]),
			sizes: sizes32,
			want:  false,
		},
	}

	for _, tc := range cases {
		if got := isAlignMask(tc.val, tc.sizes); got != tc.want {
			t.Errorf("%s: isAlignMask = %v, want %v", tc.name, got, tc.want)
		}
	}

	// Verify binOp preserves derived uintptr taint on 32-bit AND with ^uintptr(7).
	lhs := &ssa.Parameter{}
	mask32 := mkConst(constant.MakeUint64(0xfffffff8), types.Typ[types.Uintptr])
	op := &ssa.BinOp{Op: token.AND, X: lhs, Y: mask32}
	st := state{lhs: taint{source: fromPointer, origin: 42}}
	got, ok := binOp(op, st, sizes32)
	if !ok || got.origin != 42 {
		t.Errorf("binOp 32-bit align mask: got (%+v, %v), want (origin=42, true)", got, ok)
	}
	if _, ok := binOp(op, st, sizes64); ok {
		t.Errorf("binOp 64-bit with 32-bit mask unexpectedly preserved taint")
	}
}
