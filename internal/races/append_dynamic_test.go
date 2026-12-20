package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSliceDynamicBoundsAndHelpers tests Phase 8 slice analysis:
// dynamic spare capacity, forced growth, full slice expressions, disjoint
// ranges, empty operations, unknown bounds, and helper-returned slice aliases.
func TestSliceDynamicBoundsAndHelpers(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"slicedyn/slicedyn.go": `package slicedyn

// --- Positives ---

// 1. Dynamic spare capacity: make([]int, n, n+4) has 4 spare elements.
func DynamicSpareCapacityRace(n int) {
	s := make([]int, n, n+4)
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2) // want "is written here and written"
}

// 2. Overlapping dynamic reslices with spare capacity.
func DynamicResliceOverlapRace(n int) {
	s := make([]int, n, n+4)
	a := s[:n : n+2]
	b := s[:n : n+2]
	go func() {
		_ = append(a, 1)
	}()
	_ = append(b, 2) // want "is written here and written"
}

// 3. Returned slice alias through local helper preserving spare capacity.
func prefixOne(s []int) []int {
	return s[:1]
}

func HelperReturnedAliasRace() {
	s := make([]int, 1, 4)
	a := prefixOne(s)
	b := prefixOne(s)
	go func() {
		_ = append(a, 1)
	}()
	_ = append(b, 2) // want "is written here and written"
}

// 4. len(s)+1 arithmetic reslice overlap.
func DynamicLenPlusOneRace(n int) {
	s := make([]int, n, n+4)
	a := s[:len(s)+1]
	b := s[:len(s)+1]
	go func() {
		_ = append(a, 1)
	}()
	_ = append(b, 2) // want "is written here and written"
}

// --- Negatives ---

// Safe: uint8 wraparound (n-1 == n+255 mod 256, zero spare capacity).
func SafeUint8Wraparound(n uint8) {
	s := make([]int, n-1, n+255)
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2)
}

// Safe: helper conditionally returning nil does not alias on nil path.
func maybeSlice(s []int, wantNil bool) []int {
	if wantNil {
		return nil
	}
	return s
}

func SafeConditionalNilHelper() {
	s := make([]int, 1, 4)
	a := maybeSlice(s, true)
	b := maybeSlice(s, false)
	go func() {
		_ = append(a, 1)
	}()
	_ = append(b, 2)
}

// Safe: helper with defer mutating named return result.
func clearedResult(s []int) (r []int) {
	defer func() { r = nil }()
	return s
}

func SafeDeferredResultMutation() {
	s := make([]int, 1, 4)
	a := clearedResult(s)
	b := s
	go func() {
		_ = append(a, 1)
	}()
	_ = append(b, 2)
}

// Safe: impossible dynamic guard (len(s) == cap(s) is false for make([]int, n, n+4)).
func SafeImpossibleDynamicGuard(n int) {
	s := make([]int, n, n+4)
	if len(s) == cap(s) {
		go func() {
			_ = append(s, 1)
		}()
		_ = append(s, 2)
	}
}

// Safe: forced growth (cap == len == n, zero spare capacity).
func SafeDynamicForcedGrowth(n int) {
	s := make([]int, n, n)
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2)
}

// Safe: full slice expression caps capacity at n, forcing growth on append.
func SafeDynamicFullSliceForcedGrowth(n int) {
	s := make([]int, n, n+4)
	a := s[:n:n]
	b := s[:n:n]
	go func() {
		_ = append(a, 1)
	}()
	_ = append(b, 2)
}

// Safe: disjoint dynamic ranges (a appends at n+1, b appends at n+2).
func SafeDynamicDisjointRanges(n int) {
	s := make([]int, n, n+4)
	a := s[:n+1]
	b := s[:n+2]
	go func() {
		_ = append(a, 1)
	}()
	_ = append(b, 2)
}

// Safe: empty append writes nothing.
func SafeDynamicEmptyAppend(n int) {
	s := make([]int, n, n+4)
	go func() {
		_ = append(s)
	}()
	_ = append(s, 2)
}

// Safe: unknown dynamic bounds (m unrelated to n).
func SafeDynamicUnknownBounds(n, m int) {
	s := make([]int, n, m)
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2)
}

// Safe: helper returns full slice expression with zero spare capacity.
func exactOne(s []int) []int {
	return s[:1:1]
}

func SafeHelperForcedGrowth() {
	s := make([]int, 1, 4)
	a := exactOne(s)
	b := exactOne(s)
	go func() {
		_ = append(a, 1)
	}()
	_ = append(b, 2)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analysistest.Run(t, dir, diagOnly(a), "slicedyn")
}
