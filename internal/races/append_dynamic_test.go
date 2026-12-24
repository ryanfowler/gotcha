package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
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

// --- Parameter prefix reslice and len(x)+k capacity ---

func RaceParamPrefixReslice(s []int) {
	if len(s) == 0 {
		return
	}
	prefix := s[:len(s)-1]
	go func() {
		_ = append(prefix, 1)
	}()
	_ = append(prefix, 2) // want "append reuses spare capacity"
}

func RaceMakeZeroLenPlusK(items []int) {
	s := make([]int, 0, len(items)+2)
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2) // want "append reuses spare capacity"
}

func RaceMakeLenToLenPlusK(items []int) {
	s := make([]int, len(items), len(items)+2)
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2) // want "append reuses spare capacity"
}

func RaceMakeSubPrefix(n int) {
	s := make([]int, n, n)
	if len(s) == 0 {
		return
	}
	sub := s[:len(s)-1]
	go func() {
		_ = append(sub, 1)
	}()
	_ = append(sub, 2) // want "append reuses spare capacity"
}

// Lower-bound cap(s) >= 2 does NOT make cap(s) > 2 impossible.
func RaceCapGreaterThanLowerBound(items []int) {
	s := make([]int, 0, len(items)+2)
	if cap(s) > 2 {
		go func() {
			_ = append(s, 1)
		}()
		_ = append(s, 2) // want "append reuses spare capacity"
	}
}

// Safe: three-index slice caps capacity at len(s)-1.
func SafeParamPrefixThreeIndex(s []int) {
	if len(s) == 0 {
		return
	}
	prefix := s[:len(s)-1:len(s)-1]
	go func() {
		_ = append(prefix, 1)
	}()
	_ = append(prefix, 2)
}

// Safe: disjoint offsets [len(s)-2, len(s)-1) and [len(s)-1, len(s)).
func SafeParamDisjointPrefixes(s []int) {
	if len(s) < 2 {
		return
	}
	a := s[:len(s)-2]
	b := s[:len(s)-1]
	go func() {
		_ = append(a, 1)
	}()
	_ = append(b, 2)
}

// Safe: len(items) may be 0, so spare capacity is not guaranteed.
func SafeMakeZeroLenOnly(items []int) {
	s := make([]int, 0, len(items))
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2)
}

// Safe: arbitrary int n may be -2, so n+2 may be 0.
func SafeMakeZeroArbitraryIntPlusK(n int) {
	s := make([]int, 0, n+2)
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2)
}

// Safe: impossible guard (prefix has cap >= len + 1).
func SafeParamImpossibleCapGuard(s []int) {
	if len(s) == 0 {
		return
	}
	prefix := s[:len(s)-1]
	if len(prefix) == cap(prefix) {
		go func() {
			_ = append(prefix, 1)
		}()
		_ = append(prefix, 2)
	}
}

// Safe: map length mutates between two len(m) calls, so cap(s) == len(s) == 1.
func SafeMutatedMapLen() {
	m := map[int]int{0: 1}
	n := len(m)
	delete(m, 0)
	s := make([]int, n, len(m)+1)
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2)
}

// Safe: equal lower-bound guard cap(s) >= 2 is always true, so code after return is dead.
func SafeEqualLowerBoundGuard(items []int) {
	s := make([]int, 0, len(items)+2)
	if cap(s) >= 2 {
		return
	}
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2)
}

// Safe: equal lower-bound guard with reversed operands (2 <= cap(s)).
func SafeEqualLowerBoundGuardReversed(items []int) {
	s := make([]int, 0, len(items)+2)
	if 2 <= cap(s) {
		return
	}
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2)
}

// Race: three-index slice raising explicit cap on a lower-bound slice.
func RaceLowerBoundThreeIndexCap(x []int) {
	b := make([]int, 0, len(x)+2)
	s := b[:0:3]
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2) // want "append reuses spare capacity"
}

// Race: non-zero low index with len(x)-1 high bound.
func RaceParamNonZeroLowPrefix(x []int) {
	if len(x) < 2 {
		return
	}
	s := x[1 : len(x)-1]
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2) // want "append reuses spare capacity"
}

// Race: make([]int, 0, len(b)+2) where b := make([]int, n).
func RaceMakeZeroLenOfMakeSlice(n int) {
	b := make([]int, n)
	s := make([]int, 0, len(b)+2)
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2) // want "append reuses spare capacity"
}

// Race: reslicing a constant-length slice derived from a lower-bound make.
func RaceResliceConstantLenFromLowerBound(x []int) {
	b := make([]int, 0, len(x)+2)
	b = b[:2]
	s := b[:len(b)-1]
	go func() {
		_ = append(s, 1)
	}()
	_ = append(s, 2) // want "append reuses spare capacity"
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "slicedyn")
}
