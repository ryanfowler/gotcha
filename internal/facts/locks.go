// Package facts defines the per-function summaries that gotcha exports
// across package boundaries.
//
// Every type here is gob-serializable: all fields are exported and hold
// only primitives, strings, and slices or structs of those. A fact never
// holds a types.Object or an ssa.Value.
//
// A fact does not change after its export. An imported fact is a shallow copy:
// its slices and pointers are those of the original, which the passes of other
// packages read at the same time. Thus an analyzer must not change the elements
// of an imported fact, or append to its slices. The Normalize methods change
// slices in place, so only the analyzer that makes a summary can call them, and
// only before the export.
package facts

import (
	"fmt"
	"strings"

	"github.com/ryanfowler/gotcha/internal/engine"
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
	// If has a bit for each boolean parameter that is true when the function changes the lock, as in
	// func (db *DB) Txn(write bool). Bit 0 is the receiver, if there is one.
	If uint64
	// Sure is true if the function makes this change each time that all parameters of If are true. Without it, there can be a different
	// condition too.
	Sure bool
	// Result is the number of the result, from 1, that tells that the function took the lock: it is true, or an error that is nil. It is 0
	// if no result tells this.
	Result int
	// Takes is true if the function releases the lock of its caller on some paths, and takes the lock itself on others, as in
	// func (s *S) step(held bool). A caller without the lock can also call it.
	Takes bool
}

func (e LockEffect) String() string { return e.Lock.String() }

// FieldTouch records one access to a struct field.
type FieldTouch struct {
	Field     engine.FieldKey
	Kind      AccessKind
	Held      []LockTransition // sorted, one entry for each lock
	File      string           // base name of the source file
	PosOffset int              // byte offset of the access within File
	InInit    bool             // true if inside a constructor or init before escape
	Atomic    bool             // true if the access goes through sync/atomic
	Once      bool             // true if the access runs inside sync.Once
	// Ambiguous is true if more locks may be held than Held lists.
	// An ambiguous access is not evidence of an unlocked access.
	Ambiguous bool
}

// ReturnAlias describes a return value that aliases a parameter or a field
// read under a lock that the function releases before returning.
type ReturnAlias struct {
	ResultIdx int    // 0-based return value index
	ParamIdx  int    // parameter index (-1 if global)
	FieldPath string // dot-separated path from ParamIdx ("" for direct pass-through)
	Datum     string // canonical datum name, e.g. "pkg.Store.m" or "pkg.Store.m[*]"
	GuardLock string // lock class held at read & released before return ("" for pure pass-through)
	Mutated   bool   // true if another function in the declaring package mutates Datum under GuardLock
	Shallow   bool   // true if returned via a shallow copy (elements still shared)
}

// LockSummary describes the locking behavior of one function.
//
// The net effect of the function on each lock is in exactly one of
// Acquires, Releases, and Uncertain. A lock that appears in none of them
// is left as it was.
type LockSummary struct {
	Acquires     []LockTransition // locks held on return in every case
	Releases     []LockTransition // locks not held on return in any case
	Uncertain    []LockEffect     // locks whose state on return depends on the path or on the caller
	FieldTouches []FieldTouch

	// Direct lists the locks of the effects that are in a package variable, with no pointer between the variable and the lock. Two of them
	// are two locks. A caller cannot see this, because it does not know the type of a variable that is not exported.
	Direct []engine.LockKey

	// Pointers lists the locks of the effects that are in a package variable, and to which the last step is a pointer or an interface. Such a lock
	// can be a mutex with a different name. The type of the variable does not tell a caller this; see Direct.
	Pointers []engine.LockKey

	// UnknownAcquired is true if the function may return while it holds
	// a lock that the summary cannot name, such as locks[key].
	UnknownAcquired bool
	// UnknownSurely is true if the function holds such a lock each time it returns.
	UnknownSurely bool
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

	// MutatesRecv is true for a method that performs an unlocked, non-atomic
	// write to state reachable from its receiver without holding any lock
	// acquired inside the method.
	MutatesRecv bool
	// MutatesIf has a bit for each boolean parameter that is true when the method
	// does this write. Bit 0 is the receiver.
	MutatesIf uint64

	// MutatesChanOrWhole is true for a method that stores to a channel-typed
	// field of its receiver or overwrites the entire receiver struct (*r = ...).
	MutatesChanOrWhole bool

	// ReturnedAliases records return values that pass through a parameter
	// or return a live reference read under a lock released before return.
	ReturnedAliases []ReturnAlias

	// Waits is true if the function possibly waits for another goroutine before it returns, or
	// takes a lock that the other fields do not have; see engine.Program.WaitsBefore.
	Waits bool
	// Claims is true if a result possibly tells the caller that it has its turn; see engine.Program.Claimed.
	Claims bool

	// Opaque is true if the analysis bailed out. A caller must not draw
	// conclusions from the other fields of an opaque summary.
	Opaque bool
}

// NoWait is a compact package fact listing the exported functions and methods
// of a package that are proven unable to wait for another goroutine (other
// than acquiring a mutex).
type NoWait struct {
	Funcs []string
}

func (*NoWait) AFact() {}

func (n *NoWait) String() string {
	return fmt.Sprintf("nowait(%d)", len(n.Funcs))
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
