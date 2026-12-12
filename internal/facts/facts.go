// Package facts defines the per-function summaries that goguard exports
// across package boundaries.
//
// Every type here is gob-serializable: all fields are exported and hold
// only primitives, strings, and slices or structs of those. A fact never
// holds a types.Object or an ssa.Value.
package facts

import (
	"fmt"
	"strings"

	"github.com/ryanfowler/goguard/internal/engine"
)

// LockMode is the strength with which a lock is held.
type LockMode uint8

const (
	LockNone      LockMode = iota
	LockShared             // RLock
	LockExclusive          // Lock
)

func (m LockMode) String() string {
	switch m {
	case LockShared:
		return "R"
	case LockExclusive:
		return "X"
	}
	return "-"
}

// AccessKind tells whether a field access reads or writes.
type AccessKind uint8

const (
	AccessRead AccessKind = iota + 1
	AccessWrite
)

func (k AccessKind) String() string {
	if k == AccessWrite {
		return "write"
	}
	return "read"
}

// LockTransition names one lock and the mode in which a function holds,
// acquires, releases, or requires it. The key is relative to the frame of
// the summarized function.
type LockTransition struct {
	Lock engine.LockKey
	Mode LockMode
}

func (t LockTransition) String() string { return t.Lock.String() + ":" + t.Mode.String() }

// FieldTouch records one access to a struct field.
type FieldTouch struct {
	Field     engine.FieldKey
	Kind      AccessKind
	HeldLocks []engine.LockKey // sorted, deduplicated
	HeldModes []LockMode       // parallel slice to HeldLocks
	File      string           // base name of the source file
	PosOffset int              // byte offset of the access within File
	InInit    bool             // true if inside a constructor or init before escape
	Atomic    bool             // true if the access goes through sync/atomic
}

// LockSummary describes the locking behavior of one function.
type LockSummary struct {
	Acquires      []LockTransition // net locks acquired and not released
	Releases      []LockTransition // net locks released that the caller held
	RequiredLocks []LockTransition // locks required on entry (inferred for unexported helpers)
	FieldTouches  []FieldTouch

	// IsLockWrapper is true for a function such as
	// func (s *S) withLock(fn func()) that calls a function-typed
	// parameter while it holds locks. WrapperParam is the index of that
	// parameter. WrapperLocks lists the locks held during the call.
	IsLockWrapper bool
	WrapperParam  int
	WrapperLocks  []LockTransition

	// ReturnsFresh is true if every value the function returns as its
	// first result is a new allocation that no other goroutine can see.
	ReturnsFresh bool

	// Opaque is true if the analysis bailed out. A caller must not draw
	// conclusions from the other fields of an opaque summary.
	Opaque bool
}

// AFact marks LockSummary as an analysis fact.
func (*LockSummary) AFact() {}

// String gives the compact form that tests match against.
func (s *LockSummary) String() string {
	var parts []string
	add := func(label string, ts []LockTransition) {
		if len(ts) == 0 {
			return
		}
		items := make([]string, len(ts))
		for i, t := range ts {
			items[i] = t.String()
		}
		parts = append(parts, fmt.Sprintf("%s[%s]", label, strings.Join(items, " ")))
	}
	add("acquires", s.Acquires)
	add("releases", s.Releases)
	add("requires", s.RequiredLocks)
	if s.IsLockWrapper {
		add(fmt.Sprintf("wrapper(p%d)", s.WrapperParam), s.WrapperLocks)
	}
	if s.ReturnsFresh {
		parts = append(parts, "fresh")
	}
	if s.Opaque {
		parts = append(parts, "opaque")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, " ")
}

// UnsafeSummary describes the unsafe-pointer behavior of one function.
type UnsafeSummary struct {
	ReturnsDerivedUintptr bool
	ReturnsReadOnlyBytes  bool
	MutatesByteSliceParam []int // parameter indices of []byte mutated by callee
	Opaque                bool
}

// AFact marks UnsafeSummary as an analysis fact.
func (*UnsafeSummary) AFact() {}

// String gives the compact form that tests match against.
func (s *UnsafeSummary) String() string {
	var parts []string
	if s.ReturnsDerivedUintptr {
		parts = append(parts, "returns-uintptr")
	}
	if s.ReturnsReadOnlyBytes {
		parts = append(parts, "returns-readonly")
	}
	if len(s.MutatesByteSliceParam) > 0 {
		parts = append(parts, fmt.Sprintf("mutates%v", s.MutatesByteSliceParam))
	}
	if s.Opaque {
		parts = append(parts, "opaque")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, " ")
}
