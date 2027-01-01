package inspect

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

// Each function gives the list to the function use. The test examines the size of the list at this call.
func TestLeastSize(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
func use(s []int) {}

func require(s []int) {
	if len(s) < 3 {
		panic("too short")
	}
}

func requireCap(s []int) {
	if 3 > cap(s) {
		panic("too small")
	}
}

func requireNotEmpty(s []int) {
	if len(s) == 0 {
		panic("empty")
	}
}

func Unknown(s []int) { use(s) }

func Required(s []int) {
	require(s)
	use(s)
}

func CapOnly(s []int) {
	requireCap(s)
	use(s)
}

func NotEmpty(s []int) {
	requireNotEmpty(s)
	use(s)
}

func Both(s []int) {
	requireNotEmpty(s)
	requireCap(s)
	use(s)
}

func Made() { use(make([]int, 2, 4)) }

func Cut() { use(make([]int, 5, 8)[1:3:6]) }

// The function examines the list that the variable has later.
func ReadBefore(s, other []int) {
	defer func() { println(len(s)) }()
	old := s
	s = other
	require(s)
	use(old)
}

func ReadAgain(s, other []int) {
	defer func() { println(len(s)) }()
	s = other
	require(s)
	use(s)
}

func ChangedAfter(s, other []int) {
	defer func() { println(len(s)) }()
	require(s)
	s = other
	use(s)
}

func ChangedByCall(s []int) {
	change := func() { s = nil }
	require(s)
	change()
	use(s)
}

func Loop(s []int) {
	require(s)
	for len(s) > 0 {
		use(s)
		s = s[1:]
	}
}

// Each of the two functions calls the other one.
func even(s []int, n int) {
	if n > 0 {
		odd(s, n-1)
	}
	require(s)
}

func odd(s []int, n int) {
	if n > 0 {
		even(s, n-1)
	}
}

func Even(s []int) {
	even(s, 2)
	use(s)
}

func Odd(s []int) {
	odd(s, 2)
	use(s)
}
`)
	for name, want := range map[string]Size{
		"Unknown":       {},
		"Required":      {3, 3},
		"CapOnly":       {0, 3},
		"NotEmpty":      {1, 1},
		"Both":          {1, 3},
		"Made":          {2, 4},
		"Cut":           {2, 5},
		"ReadBefore":    {},
		"ReadAgain":     {3, 3},
		"ChangedAfter":  {},
		"ChangedByCall": {},
		"Loop":          {1, 1},
		"Even":          {3, 3},
		"Odd":           {},
	} {
		for _, call := range instrs[*ssa.Call](c.function(t, name)) {
			if callee := call.Call.StaticCallee(); callee == nil || callee.Name() != "use" {
				continue
			}
			if got := c.LeastSize(call.Call.Args[0], call); got != want {
				t.Errorf("%s: the size is %+v, want %+v", name, got, want)
			}
		}
	}
}
