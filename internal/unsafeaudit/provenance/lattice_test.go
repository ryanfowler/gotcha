package provenance

import (
	"go/constant"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

func TestJoinValues(t *testing.T) {
	intT, strT := types.Typ[types.Int], types.Typ[types.String]
	clean := &value{kind: ProvClean}
	readOnly := &value{kind: ProvReadOnlyBytes, pos: 40}
	sometimes := &value{kind: ProvReadOnlyBytes, pos: 40, sometimes: true}
	goPtr := &value{kind: ProvGoPtr, origin: intT}
	foreign := &value{kind: ProvForeign}
	unknown := &value{kind: ProvUnknown}

	for _, tc := range []struct {
		name       string
		a, b, want *value
	}{
		{"same kind", goPtr, goPtr, goPtr},
		{"no information", nil, goPtr, goPtr},
		{"no information on both paths", nil, nil, nil},
		{"read-only taints clean", readOnly, clean, sometimes},
		{"sometimes read-only taints read-only", readOnly, sometimes, sometimes},
		{"clean and pointer", clean, goPtr, unknown},
		{"Go and foreign memory", goPtr, foreign, unknown},
		{"read-only and other memory", readOnly, goPtr, unknown},
		{"read-only and unknown", unknown, readOnly, unknown},
		{"unknown stays unknown", unknown, clean, unknown},
		{"equal types", goPtr, &value{kind: ProvGoPtr, origin: intT, pos: 9}, &value{kind: ProvGoPtr, origin: intT, pos: 9}},
		{"different types", goPtr, &value{kind: ProvGoPtr, origin: strT}, &value{kind: ProvGoPtr}},
		{"known and unknown type", goPtr, &value{kind: ProvGoPtr}, &value{kind: ProvGoPtr}},
		{
			"flags need both paths",
			&value{kind: ProvGoPtr, static: true, stringData: true},
			&value{kind: ProvUnsafePtr, static: true},
			&value{kind: ProvUnknown, static: true},
		},
	} {
		if got := joinValues(tc.a, tc.b); !got.equal(tc.want) {
			t.Errorf("%s: joinValues = %+v, want %+v", tc.name, got, tc.want)
		}
		if got := joinValues(tc.b, tc.a); !got.equal(tc.want) {
			t.Errorf("%s, other order: joinValues = %+v, want %+v", tc.name, got, tc.want)
		}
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

func TestJoinValuesCommutative(t *testing.T) {
	intT := types.Typ[types.Int]
	strT := types.Typ[types.String]
	values := []*value{
		nil,
		{kind: ProvClean},
		{kind: ProvGoPtr},
		{kind: ProvGoPtr, origin: intT, pos: 10},
		{kind: ProvGoPtr, origin: strT, pos: 20, static: true},
		{kind: ProvGoPtr, origin: types.NewPointer(intT), pos: 15, stringData: true},
		{kind: ProvGoPtr, origin: types.NewPointer(intT), pos: 25},
		{kind: ProvUnsafePtr},
		{kind: ProvUnsafePtr, origin: intT, pos: 10, stringData: true},
		{kind: ProvUnsafePtr, origin: strT, pos: 20, static: true},
		{kind: ProvReadOnlyBytes, pos: 40},
		{kind: ProvReadOnlyBytes, pos: 50},
		{kind: ProvUnknown},
		{kind: ProvForeign, pos: 60},
	}
	for i, a := range values {
		for j, b := range values {
			if ab, ba := joinValues(a, b), joinValues(b, a); !ab.equal(ba) {
				t.Errorf("joinValues not commutative for (%d, %d): %+v and %+v", i, j, ab, ba)
			}
		}
	}
}

// TestWideWithoutSizes checks that a pass without sizes gives a 64-bit platform.
func TestWideWithoutSizes(t *testing.T) {
	a := &pkgAnalysis{pass: new(analysis.Pass)}
	for kind, want := range map[types.BasicKind]bool{
		types.Uintptr: true, types.Uint64: true, types.Int: true, types.Uint32: false, types.Uint8: false,
	} {
		if got := a.wide(types.Typ[kind]); got != want {
			t.Errorf("wide(%s) = %v, want %v", types.Typ[kind], got, want)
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
	st := state{lhs: taint{source: FromPointer, origin: 42}}
	got, ok := binOp(op, st, sizes32)
	if !ok || got.origin != 42 {
		t.Errorf("binOp 32-bit align mask: got (%+v, %v), want (origin=42, true)", got, ok)
	}
	if _, ok := binOp(op, st, sizes64); ok {
		t.Errorf("binOp 64-bit with 32-bit mask unexpectedly preserved taint")
	}
}
