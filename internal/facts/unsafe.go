package facts

import (
	"fmt"
	"strings"
)

// UnsafeSummary describes the unsafe-pointer behavior of one function.
//
// The index lists name the results that the two booleans are about. A
// function with several results of one type needs them: only one of the
// two uintptr results of func() (addr, size uintptr) is an address.
type UnsafeSummary struct {
	// ReturnsDerivedUintptr is true if a result is a uintptr that was
	// made from a Go pointer. DerivedResults lists those results.
	ReturnsDerivedUintptr bool
	DerivedResults        []int
	// ReturnsReadOnlyBytes is true if a result is a []byte that shares
	// the memory of a string. ReadOnlyResults lists those results.
	ReturnsReadOnlyBytes bool
	ReadOnlyResults      []int
	// SometimesReadOnly lists those of ReadOnlyResults for which a different return gives other memory.
	SometimesReadOnly []int
	// ForeignResults lists the results that point to memory that Go
	// does not manage, such as the result of a wrapper of C.malloc.
	ForeignResults []int
	// MutatesByteSliceParam lists the []byte parameters whose elements
	// the function changes. Index 0 is the receiver of a method.
	MutatesByteSliceParam []int
}

// AFact marks UnsafeSummary as an analysis fact.
func (*UnsafeSummary) AFact() {}

// String gives the compact form that tests match against.
func (s *UnsafeSummary) String() string {
	var parts []string
	// The index list is printed only if it says more than "result 0".
	result := func(name string, idx []int) {
		switch {
		case len(idx) == 1 && idx[0] == 0:
			parts = append(parts, name)
		case len(idx) > 0:
			parts = append(parts, fmt.Sprintf("%s%v", name, idx))
		}
	}
	result("returns-uintptr", s.DerivedResults)
	result("returns-readonly", s.ReadOnlyResults)
	result("returns-foreign", s.ForeignResults)
	if len(s.MutatesByteSliceParam) > 0 {
		parts = append(parts, fmt.Sprintf("mutates%v", s.MutatesByteSliceParam))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, " ")
}

// UnsafePkgFlags is a package fact summarizing whether any exported function
// or method in the package exports non-empty UnsafeSummary result or
// byte-slice mutation flags. Downstream provenance passes read this via
// AllPackageFacts instead of resolving all imported UnsafeSummary object
// facts via objectpath.
type UnsafePkgFlags struct {
	ReadOnlyResult   bool
	ForeignResult    bool
	DerivedResult    bool
	MutatesByteSlice bool
}

// AFact marks UnsafePkgFlags as an analysis fact.
func (*UnsafePkgFlags) AFact() {}

// String returns a compact human-readable form for tests.
func (f *UnsafePkgFlags) String() string {
	var parts []string
	if f.DerivedResult {
		parts = append(parts, "pkg-uintptr")
	}
	if f.ReadOnlyResult {
		parts = append(parts, "pkg-readonly")
	}
	if f.ForeignResult {
		parts = append(parts, "pkg-foreign")
	}
	if f.MutatesByteSlice {
		parts = append(parts, "pkg-mutates")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, " ")
}
