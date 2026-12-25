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
	// SafepointHit is the position of a GC safepoint that a
	// ProvDerivedUintptr value crossed, or NoPos.
	SafepointHit token.Pos
	// Chain lists the positions that explain the value, in order.
	Chain []token.Pos
}

// Join returns the provenance of a value that is a or b, as at a phi
// node.
//
//   - Two values of the same kind keep the kind. A derived uintptr that
//     crossed a safepoint wins over one that did not.
//   - Read-only bytes joined with a clean value, such as a nil slice,
//     stay read-only, and a derived uintptr joined with a clean value
//     stays derived: one bad path is enough.
//   - Any other pair of kinds gives ProvUnknown. Read-only bytes joined
//     with a slice that the code allocated are therefore unknown: code
//     that copies a string before the first write is valid.
func Join(a, b Provenance) Provenance {
	switch {
	case a.Kind == b.Kind:
		out := a
		if a.Kind == ProvDerivedUintptr && b.SafepointHit.IsValid() && (!a.SafepointHit.IsValid() || b.SafepointHit < a.SafepointHit) {
			out.SafepointHit = b.SafepointHit
		}
		if b.OriginPos.IsValid() && (!a.OriginPos.IsValid() || b.OriginPos < a.OriginPos) {
			out.OriginPos = b.OriginPos
		}
		if a.OriginType == nil || b.OriginType == nil || !types.Identical(a.OriginType, b.OriginType) {
			out.OriginType = nil
		}
		return out
	case a.Kind == ProvReadOnlyBytes && b.Kind == ProvClean:
		return a
	case b.Kind == ProvReadOnlyBytes && a.Kind == ProvClean:
		return b
	case a.Kind == ProvClean && b.Kind == ProvDerivedUintptr:
		return b
	case b.Kind == ProvClean && a.Kind == ProvDerivedUintptr:
		return a
	}
	return Provenance{Kind: ProvUnknown}
}
