package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"testing"
)

func TestImplies(t *testing.T) {
	t.Parallel()
	is := func(op token.Token, n int64) []test { return []test{{op: op, value: constant.MakeInt64(n)}} }
	for _, tc := range []struct {
		name        string
		kind        types.BasicKind
		known, want []test
		implies     bool
	}{
		{"negative", types.Int, is(token.LSS, 5), is(token.GEQ, 0), false},
		{"unsigned", types.Uint, is(token.LSS, 5), is(token.GEQ, 0), true},
		{"larger", types.Int, is(token.GTR, 5), is(token.GTR, 0), true},
		{"smaller", types.Int, is(token.GTR, 0), is(token.GTR, 5), false},
		{"nothing known", types.Uint, nil, is(token.GEQ, 0), false},
		{"no number", types.Uint, is(token.LSS, 0), is(token.GEQ, 0), false},
	} {
		if got := implies(numbersOf(types.Typ[tc.kind]), tc.known, tc.want); got != tc.implies {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.implies)
		}
	}
}
