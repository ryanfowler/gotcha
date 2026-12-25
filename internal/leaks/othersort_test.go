package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestOtherSliceSortPackageVarClosure(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleOtherSliceSort, `package p

import "sort"

var badSort = func(a, b []int) {
	sort.Slice(a, func(i, j int) bool {
		return b[i] < b[j] // want "the sort moves the elements of a, but this function compares the elements of b"
	})
}

var goodSortRelated = func(a []int) {
	b := a[1:]
	sort.Slice(a, func(i, j int) bool {
		return b[i] < b[j]
	})
}

var goodSortNestedRelated = func(a []int) {
	b := a[1:]
	f := func() {
		sort.Slice(a, func(i, j int) bool {
			return b[i] < b[j]
		})
	}
	f()
}
`)
}
