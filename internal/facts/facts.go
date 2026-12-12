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

// EffectBits describes what a piece of code does to one lock, as a
// function of whether the lock was held before the code ran. "Must" means
// the lock is held afterwards on every path, "May" on at least one path.
type EffectBits uint8

const (
	MustIfFree EffectBits = 1 << iota // held after, if it was not held before
	MayIfFree                         // possibly held after, if it was not held before
	MustIfHeld                        // still held after, if it was held before
	MayIfHeld                         // possibly still held after, if it was held before
)

const (
	// EffectIdentity leaves the lock as it was.
	EffectIdentity = MustIfHeld | MayIfHeld
	// EffectAcquire holds the lock afterwards in every case.
	EffectAcquire = MustIfFree | MayIfFree | MustIfHeld | MayIfHeld
	// EffectRelease does not hold the lock afterwards in any case.
	EffectRelease EffectBits = 0

	effectMust = MustIfFree | MustIfHeld
	effectMay  = MayIfFree | MayIfHeld
)

// Join merges the effects of two alternative paths: the lock is held for
// certain only if both paths hold it, and possibly held if either does.
func (b EffectBits) Join(o EffectBits) EffectBits {
	return (b&o)&effectMust | (b|o)&effectMay
}

// LockEffect is the effect of a function on one lock.
type LockEffect struct {
	Lock engine.LockKey
	// Mode is the weakest mode in which the function itself acquires
	// the lock, or LockNone if it never does.
	Mode LockMode
	Bits EffectBits
}

func (e LockEffect) String() string { return e.Lock.String() }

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
	Once      bool             // true if the access runs inside sync.Once
	// Ambiguous is true if more locks may be held than HeldLocks lists.
	// An ambiguous access is not evidence of an unlocked access.
	Ambiguous bool
}

// LockSummary describes the locking behavior of one function.
//
// The net effect of the function on each lock is in exactly one of
// Acquires, Releases, and Uncertain. A lock that appears in none of them
// is left as it was.
type LockSummary struct {
	Acquires      []LockTransition // locks held on return in every case
	Releases      []LockTransition // locks not held on return in any case
	Uncertain     []LockEffect     // locks whose state on return depends on the path
	RequiredLocks []LockTransition // locks required on entry (inferred for unexported helpers)
	FieldTouches  []FieldTouch

	// UnknownAcquired is true if the function may return while it holds
	// a lock that the summary cannot name, such as locks[key].
	UnknownAcquired bool
	// UnknownReleased is true if the function may release a lock that
	// the summary cannot name. The caller cannot rely on any lock that
	// it held before the call.
	UnknownReleased bool

	// IsLockWrapper is true for a function such as
	// func (s *S) withLock(fn func()) that calls a function-typed
	// parameter while it holds locks. WrapperParam is the index of that
	// parameter. WrapperLocks lists the locks held during the call.
	IsLockWrapper bool
	WrapperParam  int
	WrapperLocks  []LockTransition

	// ReturnsFresh is true if the function returns, as its first
	// result, a new allocation that no other goroutine can see.
	ReturnsFresh bool
	// MaybeFresh is true if the first result is a new allocation on
	// some paths only, as for a function that takes an object from a
	// free list or else allocates one.
	MaybeFresh bool

	// Opaque is true if the analysis bailed out. A caller must not draw
	// conclusions from the other fields of an opaque summary.
	Opaque bool
}

// Effects returns the net effect of the function on every lock that it
// changes, in one list.
func (s *LockSummary) Effects() []LockEffect {
	out := make([]LockEffect, 0, len(s.Acquires)+len(s.Releases)+len(s.Uncertain))
	for _, t := range s.Acquires {
		out = append(out, LockEffect{Lock: t.Lock, Mode: t.Mode, Bits: EffectAcquire})
	}
	for _, t := range s.Releases {
		out = append(out, LockEffect{Lock: t.Lock, Bits: EffectRelease})
	}
	return append(out, s.Uncertain...)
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
	if len(s.Uncertain) > 0 {
		items := make([]string, len(s.Uncertain))
		for i, e := range s.Uncertain {
			items[i] = e.String()
		}
		parts = append(parts, fmt.Sprintf("uncertain[%s]", strings.Join(items, " ")))
	}
	add("requires", s.RequiredLocks)
	if s.UnknownAcquired {
		parts = append(parts, "acquires-unknown")
	}
	if s.UnknownReleased {
		parts = append(parts, "releases-unknown")
	}
	if s.IsLockWrapper {
		add(fmt.Sprintf("wrapper(p%d)", s.WrapperParam), s.WrapperLocks)
	}
	if s.ReturnsFresh {
		parts = append(parts, "fresh")
	}
	if s.MaybeFresh {
		parts = append(parts, "maybe-fresh")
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
	// ForeignResults lists the results that point to memory that Go
	// does not manage, such as the result of a wrapper of C.malloc.
	ForeignResults []int
	// MutatesByteSliceParam lists the []byte parameters whose elements
	// the function changes. Index 0 is the receiver of a method.
	MutatesByteSliceParam []int
	Opaque                bool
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
	if s.Opaque {
		parts = append(parts, "opaque")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, " ")
}
