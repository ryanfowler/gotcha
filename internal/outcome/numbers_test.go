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

// TestAnyOf asks for numbers that no int64 is, and for a value that is not a number.
func TestAnyOf(t *testing.T) {
	t.Parallel()
	large := powerOfTwo(64)
	for _, tc := range []struct {
		name string
		want test
		can  Possibility
	}{
		{"bool", test{op: token.EQL, value: constant.MakeBool(true)}, Unclear},
		{"text", test{op: token.NEQ, value: constant.MakeString("a")}, Unclear},
		{"less than a large number", test{op: token.LSS, value: large}, Possible},
		{"more than a large number", test{op: token.GTR, value: large}, Unclear},
		{"less than a small number", test{op: token.LSS, value: constant.UnaryOp(token.SUB, large, 0)}, Unclear},
	} {
		if got := anyOf(types.Typ[types.Int], []test{tc.want}).can; got != tc.can {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.can)
		}
	}
}
