package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"math"
	"slices"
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

// TestHasNumberFor compares the answer for each two tests with the numbers next to the limits of the type.
func TestHasNumberFor(t *testing.T) {
	t.Parallel()
	ops := []token.Token{token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ}
	for kind, all := range limitsOf {
		var near []constant.Value // the limits of the tests
		for _, end := range []constant.Value{all.low, constant.MakeInt64(0), constant.MakeInt64(math.MaxInt64), all.end} {
			for delta := int64(-2); delta <= 2; delta++ {
				near = append(near, constant.BinaryOp(end, token.ADD, constant.MakeInt64(delta)))
			}
		}
		var numbers []constant.Value // two tests that some number fulfills have one of these
		for _, n := range near {
			for delta := int64(-2); delta <= 2; delta++ {
				if x := constant.BinaryOp(n, token.ADD, constant.MakeInt64(delta)); fits(x, all.tests()) == Possible {
					numbers = append(numbers, x)
				}
			}
		}
		var tests []test
		for _, op := range ops {
			for _, n := range near {
				tests = append(tests, test{op: op, value: n})
			}
		}
		for _, a := range tests {
			for _, b := range tests {
				want := []test{a, b}
				possible := slices.ContainsFunc(numbers, func(x constant.Value) bool { return fits(x, want) == Possible })
				if got := hasNumberFor(types.Typ[kind], want); got != possible {
					t.Fatalf("%s: %s is %t", types.Typ[kind], testsText(want), got)
				}
			}
		}
	}
}
