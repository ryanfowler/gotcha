package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

func findMarkerCalls(t *testing.T, fn *ssa.Function) (a, b ssa.Instruction) {
	t.Helper()
	for _, blk := range fn.Blocks {
		for _, instr := range blk.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			callee := call.Call.StaticCallee()
			if callee == nil {
				continue
			}
			switch callee.Name() {
			case "markA":
				a = call
			case "markB":
				b = call
			}
		}
	}
	if a == nil || b == nil {
		t.Fatalf("missing markers in %s: a=%v b=%v", fn.Name(), a, b)
	}
	return a, b
}

func findTestFunc(t *testing.T, prog *Program, name string) *ssa.Function {
	t.Helper()
	for _, fn := range prog.Funcs {
		if fn.Name() == name {
			return fn
		}
	}
	t.Fatalf("function %s not found", name)
	return nil
}

func TestMutuallyExclusive(t *testing.T) {
	prog := buildProgram(t, `package p

func markA() {}
func markB() {}

func BoolIfElse(flag bool) {
	if flag {
		markA()
	} else {
		markB()
	}
}

func SeparateNegatedBool(flag bool) {
	if flag {
		markA()
	}
	if !flag {
		markB()
	}
}

func SeparateNilChecks(p *int) {
	if p == nil {
		markA()
	}
	if p != nil {
		markB()
	}
}

func SwitchConstCases(mode int) {
	switch mode {
	case 1:
		markA()
	case 2:
		markB()
	}
}

func SeparateConstStrings(kind string) {
	if kind == "read" {
		markA()
	}
	if kind == "write" {
		markB()
	}
}

func RelationalSwapped(x, y int) {
	if x < y {
		markA()
	}
	if y < x {
		markB()
	}
}

func RelationalComplement(x, y int) {
	if x < y {
		markA()
	}
	if x >= y {
		markB()
	}
}

func DisjointIntervals(n int) {
	if n < 5 {
		markA()
	}
	if n >= 5 {
		markB()
	}
}

func ConstVsInterval(n int) {
	if n == 1 {
		markA()
	}
	if n > 5 {
		markB()
	}
}

func OverlappingIntervals(n int) {
	if n <= 5 {
		markA()
	}
	if n >= 5 {
		markB()
	}
}

func IndependentFlags(a, b bool) {
	if a {
		markA()
	}
	if b {
		markB()
	}
}

func FloatOrderedNotExclusive(x, y float64) {
	if x < y {
		markA()
	}
	if !(x < y) {
		// Same branch cond peeled via ! is still mutually exclusive on one execution,
		// so test two separate ordered comparisons instead.
		_ = x
	}
	if x >= y {
		markB()
	}
}

func FloatEqlNeq(x, y float64) {
	if x == y {
		markA()
	}
	if x != y {
		markB()
	}
}

func SameFunctionSeq() {
	markA()
	markB()
}

func ConstOnLHS(n int) {
	if 5 < n {
		markA()
	}
	if n < 5 {
		markB()
	}
}

func NilOnLHS(p *int) {
	if nil == p {
		markA()
	}
	if p != nil {
		markB()
	}
}

func IntervalBoundaryDisjoint(n int) {
	if n <= 5 {
		markA()
	}
	if n > 5 {
		markB()
	}
}

func IntervalBoundaryOverlapEq(n int) {
	if n <= 5 {
		markA()
	}
	if n == 5 {
		markB()
	}
}

func EqVsNeqSameConst(n int) {
	if n == 1 {
		markA()
	}
	if n != 1 {
		markB()
	}
}

func EqVsNeqDiffConst(n int) {
	if n == 1 {
		markA()
	}
	if n != 2 {
		markB()
	}
}

func NegatedOrderedInt(x, y int) {
	if x < y {
		markA()
	}
	if !(x < y) {
		markB()
	}
}

func FloatConstConservative(x float64) {
	if x == 1.0 {
		markA()
	}
	if x == 2.0 {
		markB()
	}
}
`)

	cases := []struct {
		fn   string
		want bool
	}{
		{"BoolIfElse", true},
		{"SeparateNegatedBool", true},
		{"SeparateNilChecks", true},
		{"SwitchConstCases", true},
		{"SeparateConstStrings", true},
		{"RelationalSwapped", true},
		{"RelationalComplement", true},
		{"DisjointIntervals", true},
		{"ConstVsInterval", true},
		{"OverlappingIntervals", false},
		{"IndependentFlags", false},
		{"FloatOrderedNotExclusive", false},
		{"FloatEqlNeq", true},
		{"SameFunctionSeq", false},
		{"ConstOnLHS", true},
		{"NilOnLHS", true},
		{"IntervalBoundaryDisjoint", true},
		{"IntervalBoundaryOverlapEq", false},
		{"EqVsNeqSameConst", true},
		{"EqVsNeqDiffConst", false},
		{"NegatedOrderedInt", true},
		{"FloatConstConservative", false},
	}

	for _, tc := range cases {
		t.Run(tc.fn, func(t *testing.T) {
			fn := findTestFunc(t, prog, tc.fn)
			a, b := findMarkerCalls(t, fn)
			if got := MutuallyExclusive(a, b); got != tc.want {
				t.Errorf("MutuallyExclusive(%s: a, b) = %v, want %v", tc.fn, got, tc.want)
			}
			if got := MutuallyExclusive(b, a); got != tc.want {
				t.Errorf("MutuallyExclusive(%s: b, a) = %v, want %v (must be symmetric)", tc.fn, got, tc.want)
			}
		})
	}

	// Cross-function and nil/same-instruction edge cases.
	fn1 := findTestFunc(t, prog, "BoolIfElse")
	fn2 := findTestFunc(t, prog, "SeparateNegatedBool")
	a1, _ := findMarkerCalls(t, fn1)
	a2, _ := findMarkerCalls(t, fn2)
	if MutuallyExclusive(a1, a2) {
		t.Error("expected false for instructions in different functions")
	}
	if MutuallyExclusive(a1, a1) {
		t.Error("expected false for identical instruction")
	}
	if MutuallyExclusive(nil, a1) || MutuallyExclusive(a1, nil) {
		t.Error("expected false for nil instruction")
	}
}

// TestExclusions compares the exclusions of all pairs of blocks with MutuallyExclusive.
func TestExclusions(t *testing.T) {
	prog := buildProgram(t, `package p

func use(int) {}

func Nested(a, b bool, n int) {
	defer func() { recover() }()
	if a && n > 3 {
		for i := range n {
			if i == 1 || !b {
				use(1)
			} else if n < 2 {
				use(2) // no path gets here
			}
		}
	} else if a {
		use(3)
	}
	if !a {
		if a {
			use(4) // no path gets here
		}
		use(5)
	}
	switch {
	case n == 7:
		use(6)
	case n <= 3 && b:
		use(7)
	}
}

func Cases(n int, s string, p *int) int {
	switch n {
	case 1, 2:
		return 1
	case 3:
		if s == "a" {
			return 2
		}
	case 4:
		if p != nil {
			return 3
		}
	}
	if n == 3 && s != "a" || p == nil {
		return 4
	}
	return 5
}
`)
	excluded := 0
	for _, name := range []string{"Nested", "Cases"} {
		fn := findTestFunc(t, prog, name)
		x := NewExclusions(fn)
		for _, a := range fn.Blocks {
			for _, b := range fn.Blocks {
				if a == b {
					continue
				}
				want := MutuallyExclusive(a.Instrs[0], b.Instrs[0])
				if got := x.Of(a).Has(b); got != want {
					t.Errorf("%s: blocks %d and %d: got %v, want %v", name, a.Index, b.Index, got, want)
				}
				if want {
					excluded++
				}
			}
		}
	}
	if excluded == 0 {
		t.Error("no blocks exclude each other")
	}
}
