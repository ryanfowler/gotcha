package inspect

import (
	"math"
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

// The loop removes elements from the list.
func LoopShrinks(more func() bool) {
	s := make([]int, 3, 4)
	for more() {
		s = s[1:]
	}
	use(s)
}

func LoopShrinksInside(more func() bool) {
	s := make([]int, 3, 4)
	for more() {
		use(s)
		s = s[:len(s)-1]
	}
}

// The start of the loop has a longer list, and the capacity in the loop is not known while the search is in progress.
func LoopCuts(more func() bool) {
	s := make([]int, 3, 4)
	for more() {
		s = s[:2]
	}
	use(s)
}

func LoopReplaces(more func() bool) {
	s := make([]int, 3, 4)
	for more() {
		s = make([]int, 2, 8)
	}
	use(s)
}

// Two lists change places in a loop.
func LoopSwaps(more func() bool) {
	s, other := make([]int, 3, 4), make([]int, 1, 9)
	for more() {
		s, other = other, s
	}
	use(s)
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
		"Unknown":           {},
		"Required":          {3, 3},
		"CapOnly":           {0, 3},
		"NotEmpty":          {1, 1},
		"Both":              {1, 3},
		"Made":              {2, 4},
		"Cut":               {2, 5},
		"ReadBefore":        {},
		"ReadAgain":         {3, 3},
		"ChangedAfter":      {},
		"ChangedByCall":     {},
		"Loop":              {1, 1},
		"LoopShrinks":       {},
		"LoopShrinksInside": {},
		"LoopCuts":          {2, 2},
		"LoopReplaces":      {2, 4},
		"LoopSwaps":         {},
		"Even":              {3, 3},
		"Odd":               {},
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

func TestLeastOther(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		n        int64
		excluded []int64
		want     int64
	}{
		{0, nil, 0},
		{0, []int64{1}, 0},
		{0, []int64{1, 0, 3}, 2},
		{math.MaxInt64 - 1, []int64{math.MaxInt64 - 1}, math.MaxInt64},
		// The code never runs. The search must end.
		{math.MaxInt64, []int64{math.MaxInt64}, math.MaxInt64},
		{math.MaxInt64 - 1, []int64{math.MaxInt64, math.MaxInt64 - 1}, math.MaxInt64},
	} {
		if got := leastOther(test.n, test.excluded); got != test.want {
			t.Errorf("leastOther(%d, %v) = %d, want %d", test.n, test.excluded, got, test.want)
		}
	}
}
