package driver

import (
	"testing"

	"golang.org/x/tools/go/analysis"
)

func TestNewActions(t *testing.T) {
	base := &analysis.Analyzer{Name: "base"}
	mid := &analysis.Analyzer{Name: "mid", Requires: []*analysis.Analyzer{base}}
	dup := &analysis.Analyzer{Name: "dup", Requires: []*analysis.Analyzer{base, base}}
	top := &analysis.Analyzer{Name: "top", Requires: []*analysis.Analyzer{mid, dup}}

	actions := newActions([]*analysis.Analyzer{top, mid})
	for a, want := range map[*analysis.Analyzer]int32{
		top:  1, // the caller
		mid:  2, // the caller and top
		dup:  1, // top
		base: 3, // mid, and dup two times
	} {
		if got := actions[a].users.Load(); got != want {
			t.Errorf("%s has %d users, want %d", a.Name, got, want)
		}
	}
}
