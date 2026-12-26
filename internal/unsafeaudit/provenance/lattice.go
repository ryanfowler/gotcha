// Package provenance tracks where unsafe.Pointer, uintptr, and byte-slice
// values come from. It records uintptr values that are derived from a Go
// pointer and converted back to a pointer after a GC safepoint, and it
// gives the provenance of every value to the checks of the unsafe module.
package provenance

import (
	"go/token"
	"go/types"
)

// ProvKind classifies the origin of a value.
type ProvKind uint8

const (
	// ProvClean is a value without pointer provenance: a plain number,
	// nil, or a byte slice that is safe to change.
	ProvClean ProvKind = iota
	// ProvGoPtr is a pointer to memory that Go manages.
	ProvGoPtr
	// ProvUnsafePtr is an unsafe.Pointer made from a Go pointer.
	ProvUnsafePtr
	// ProvDerivedUintptr is a uintptr made from an unsafe.Pointer. The
	// garbage collector does not see it as a reference.
	ProvDerivedUintptr
	// ProvReadOnlyBytes is a []byte that shares the memory of a string.
	ProvReadOnlyBytes
	// ProvUnknown is a value whose origin the analysis does not know.
	ProvUnknown
	// ProvForeign is a pointer to memory that Go does not manage: a C
	// allocation, or an address that was never a Go pointer. This kind
	// is an addition to the specification. The cgo check needs it, and
	// it keeps addresses from mmap out of the uintptr check.
	ProvForeign
)

func (k ProvKind) String() string {
	switch k {
	case ProvClean:
		return "clean"
	case ProvGoPtr:
		return "go-pointer"
	case ProvUnsafePtr:
		return "unsafe-pointer"
	case ProvDerivedUintptr:
		return "derived-uintptr"
	case ProvReadOnlyBytes:
		return "read-only-bytes"
	case ProvForeign:
		return "foreign"
	}
	return "unknown"
}

// Provenance is the abstract value of one SSA value.
type Provenance struct {
	Kind ProvKind
	// OriginType is the type T of the Go pointer *T that the value was
	// made from, for ProvGoPtr, ProvUnsafePtr, and ProvDerivedUintptr.
	// It is nil if the type is not known.
	OriginType types.Type
	// OriginPos is the position where the provenance started.
	OriginPos token.Pos
	// Sometimes is true if a value with the kind ProvReadOnlyBytes shares the memory of a string only on some paths.
	Sometimes bool
	// SafepointHit is the position of a GC safepoint that a
	// ProvDerivedUintptr value crossed, or NoPos.
	SafepointHit token.Pos
}

// joinValues returns the provenance of a value that is a or b, as at a
// phi node. A nil value is "no information yet" and is the identity of the
// join.
//
//   - Two values of the same kind keep the kind.
//   - Read-only bytes joined with a clean value, such as a nil slice,
//     stay read-only, but only sometimes: one bad path is enough.
//   - Any other pair of kinds gives ProvUnknown. Read-only bytes joined
//     with a slice that the code allocated are therefore unknown: code
//     that copies a string before the first write is valid.
//
// The kind ProvDerivedUintptr does not occur here: joinStates merges the
// derived uintptr values.
func joinValues(a, b *value) *value {
	switch {
	case a == nil:
		return b
	case b == nil || a.equal(b):
		return a
	case a.kind == ProvReadOnlyBytes && b.kind == ProvClean:
		return a.onSomePaths()
	case b.kind == ProvReadOnlyBytes && a.kind == ProvClean:
		return b.onSomePaths()
	}
	out := &value{
		kind:       ProvUnknown,
		stringData: a.stringData && b.stringData,
		static:     a.static && b.static,
		sometimes:  a.sometimes || b.sometimes,
	}
	if a.kind == b.kind {
		out.kind, out.pos = a.kind, a.pos
		if b.pos.IsValid() && (!a.pos.IsValid() || b.pos < a.pos) {
			out.pos = b.pos
		}
		if a.origin != nil && b.origin != nil && types.Identical(a.origin, b.origin) {
			out.origin = a.origin
		}
	}
	return out
}

// onSomePaths returns v for a value that is v only on some paths.
func (v *value) onSomePaths() *value {
	some := *v
	some.sometimes = true
	return &some
}
