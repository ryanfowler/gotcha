package facts

import (
	"fmt"
	"go/token"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// RaceSummary is the exported races-module summary of one function, used to
// detect races and track synchronization across package boundaries.
type RaceSummary struct {
	// Acquire and Release are channel bitmasks of what the function can
	// wait on or signal.
	Acquire uint8
	Release uint8
	// Waits is true if the function possibly stops until an other goroutine does something. The rule unrelated-wait-race sets it.
	Waits bool
	// Through is the signals bitmask of channel sets that a call can avoid.
	Through uint16
	// Ends is true if a call of the function ends the process.
	Ends bool
	// TruncatedAccesses and TruncatedSpawns report whether the local summary
	// or exported fact omitted accesses or spawns due to size bounds.
	TruncatedAccesses bool
	TruncatedSpawns   bool
	// PoolPutParam is the 1-indexed parameter (0 = none) that a no-result
	// wrapper (single non-receiver parameter or receiver-only method)
	// unconditionally passes to (*sync.Pool).Put on all non-nil paths without
	// detaching its backing storage first.
	PoolPutParam int
	// Accesses are parameter-rooted accesses made by the calling goroutine.
	Accesses []RaceAccess
	// Spawns are goroutines started by the function with parameter-rooted accesses.
	Spawns []RaceSpawn
	// Onces holds the parameter-rooted sync.Once values whose function has
	// certainly run when the function returns.
	Onces []RaceOnce
	// Callbacks records how the function invokes function-typed parameters.
	Callbacks []RaceCallback
}

func (*RaceSummary) AFact() {}

func (s *RaceSummary) String() string {
	return fmt.Sprintf("acq=%d rel=%d acc=%d spawns=%d cbs=%d", s.Acquire, s.Release, len(s.Accesses), len(s.Spawns), len(s.Callbacks))
}

// RaceAccess is one parameter- or result-rooted memory, channel, or test access.
// A large program has many of them in memory. Thus the small fields are together.
type RaceAccess struct {
	AppendLen int64 // number of elements appended to a slice argument
	ParamIdx  int
	Path      string
	Locks     []RaceLock
	// Once is the sync.Once that guards the access, or nil.
	Once *RaceOnce
	// Beside has the sync.Once values that order the access.
	Beside []OnceBeside
	// Effect is the consequence of a race on the memory, or "". Open is true
	// if the access depends on which function a dynamic call runs.
	Effect      string
	Enter       uint16
	Use         uint8
	Release     uint8
	Open        bool
	IsResult    bool
	Write       bool
	Atomic      bool
	Maybe       bool
	Split       bool
	UnknownLock bool
	// PossibleLock is true if it is not sure that the function holds such a lock.
	PossibleLock bool
	// Claimed is true if possibly only one of several goroutines makes the access; see engine.Program.Claimed.
	Claimed bool
}

// RaceOnce is the sync.Once that guards an access or the start of a
// goroutine. Unknown is true if a caller cannot name it.
type RaceOnce struct {
	ParamIdx int
	IsResult bool
	Path     string
	Unknown  bool
}

// OnceBeside is a sync.Once that is a field of the same struct as the memory of an access. If Inside is true, the function of the
// sync.Once makes the access, and no code replaces the sync.Once. If not, the access comes after a call of Do.
type OnceBeside struct {
	Name   string
	Inside bool
}

// RaceLock is a parameter- or result-rooted lock held at a RaceAccess.
type RaceLock struct {
	ParamIdx  int
	IsResult  bool
	Path      string
	Exclusive bool
	Possible  bool // it is not sure that the function holds the lock
}

// RaceSpawn is one goroutine started by an exported function.
type RaceSpawn struct {
	Starts uint16
	// Waits has the parameters for which the function waits before it starts the goroutine, as in RaceCallback.
	Waits           []int
	Leaves          uint16
	ParallelSubtest bool
	Once            *RaceOnce // guards the start of the goroutine, or nil
	Accesses        []RaceAccess
}

// RaceCallback records how an exported function invokes a function-typed
// parameter or struct-field callback (synchronously or asynchronously in a
// new goroutine).
type RaceCallback struct {
	ParamIdx int
	Field    string
	Async    bool
	// Needs are the conditions on the parameters with which the function runs the callback. Conditional is true if it has a different
	// condition too, and a caller possibly makes it false.
	Needs       []RaceNeed
	Conditional bool
	// Starts and Leaves are about the start of the new goroutine, as in RaceSpawn. Only an asynchronous callback has them.
	Starts uint16
	Leaves uint16
	// Enter and Release are about the goroutine that runs the callback, as in RaceAccess: Enter has the channel sets that it can avoid
	// before the callback, and Release has the channels on which it can signal after the callback.
	Enter   uint16
	Release uint8
	// Waits has the parameters for which the function waits before the callback. It does nothing else with them, and it waits one time
	// for each. A different callback that the function calls first is also one: it can wait. Waits is nil if the function has a wait for
	// something else too. This does not include a lock: only Enter tells that the function takes one.
	Waits []int
	// Locks are the locks that the function can hold at the call. UnknownLock is true if it can hold one that a caller cannot name.
	// UnknownExclusive is true if such a lock can be exclusive.
	Locks            []RaceLock
	UnknownLock      bool
	UnknownExclusive bool
}

// RaceNeed compares a parameter with a constant: an integer, a bool with the value 0 or 1, or nil with the value 0. If Called is true, the
// condition is about the result with the index Result of the function in the parameter, or of the method Err of the context in it. Holds is the
// necessary result of the comparison.
type RaceNeed struct {
	Param  int
	Called bool
	Result int
	Op     token.Token
	Value  int64
	Holds  bool
}

// AtomicFields is the exported package fact listing exported struct fields
// of a package that are accessed with or without sync/atomic.
type AtomicFields struct {
	Fields []AtomicField
	Plain  []PlainField
}

func (*AtomicFields) AFact() {}

// AtomicField summarizes the sync/atomic accesses to one exported struct field.
type AtomicField struct {
	Key           engine.FieldKey
	Write         bool
	Unlocked      bool
	UnlockedWrite bool
	AtomicType    string
}

// PlainField summarizes non-atomic accesses to one exported atomic-word struct field.
type PlainField struct {
	Key           engine.FieldKey
	Write         bool
	Unlocked      bool
	UnlockedWrite bool
}
