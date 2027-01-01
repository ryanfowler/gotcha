package prooftest

import (
	"slices"
	"testing"
)

// TestValuesOccur checks conditions that need a value which the code possibly never gives: after a store through a pointer, after a conversion,
// and for the first iteration of a loop.
func TestValuesOccur(t *testing.T) {
	t.Parallel()
	checkPaths(t, slices.Concat(otherPointerCases, conversionCases, emptyLoopCases(), rangeCases(), callerRangeCases()))
}
