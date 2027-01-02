package engine

import (
	"go/types"
	"testing"

	"golang.org/x/tools/go/ssa"
)

const capacitySrc = `package p

var globalSlice []int

func sliceGenericPartial[A [4]int](a A) {
	globalSlice = a[:2]
}

func sliceGenericFull[A [4]int](a A) {
	globalSlice = a[:]
}

func appendGeneric[A [4]int](a A) {
	globalSlice = append([]int(nil), a[:]...)
}

func sliceConcretePartial(a [4]int) {
	globalSlice = a[:2]
}

func sliceConcreteFull(a [4]int) {
	globalSlice = a[:]
}

func appendConcreteExact(a [4]int) {
	globalSlice = append([]int(nil), a[:]...)
}

func sliceToCapacity(b []int) {
	globalSlice = b[:1][:cap(b[:1])]
}

func sliceToOwnCapacity(b []int) {
	b = append(b, 1)
	globalSlice = b[:cap(b)]
}

func sliceToLength(b []int) {
	globalSlice = b[:len(b)]
}

func sliceToOtherCapacity(b, c []int) {
	globalSlice = b[:cap(c)]
}
`

func TestGivesSpareCapacityGenericArray(t *testing.T) {
	res := buildSSA(t, capacitySrc)
	tests := []struct {
		fn   string
		want bool
	}{
		{"sliceGenericPartial", true},
		{"sliceGenericFull", false},
		{"appendGeneric", true},
		{"sliceConcretePartial", true},
		{"sliceConcreteFull", false},
		{"appendConcreteExact", false},
		{"sliceToCapacity", true}, // two slices for the function
		{"sliceToOwnCapacity", false},
		{"sliceToLength", false},
		{"sliceToOtherCapacity", true},
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			fn := srcFunc(t, res, tt.fn)
			store, ok := findInstr(fn, func(s *ssa.Store) bool {
				g, ok := s.Addr.(*ssa.Global)
				return ok && g.Name() == "globalSlice"
			})
			if !ok {
				t.Fatalf("no store to globalSlice found in %s", tt.fn)
			}
			if got := GivesSpareCapacity(store, types.SizesFor("gc", "amd64")); got != tt.want {
				t.Errorf("GivesSpareCapacity = %v, want %v", got, tt.want)
			}
		})
	}
}

// Three int values fill a block of 24 bytes on amd64, but not a block of 16 bytes
// on 386.
func TestGivesSpareCapacityWithSizes(t *testing.T) {
	fn := srcFunc(t, buildSSA(t, `package p
var globalSlice []int
func f(a [3]int) { globalSlice = append([]int(nil), a[:]...) }
`), "f")
	store, ok := findInstr(fn, func(s *ssa.Store) bool {
		_, ok := s.Addr.(*ssa.Global)
		return ok
	})
	if !ok {
		t.Fatal("no store found")
	}
	for arch, want := range map[string]bool{"amd64": false, "386": true} {
		if got := GivesSpareCapacity(store, types.SizesFor("gc", arch)); got != want {
			t.Errorf("%s: got %v, want %v", arch, got, want)
		}
	}
}
