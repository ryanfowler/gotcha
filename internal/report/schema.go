// Package report defines the unified finding format of gotcha and its
// machine-readable encodings.
package report

import (
	"go/ast"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// Severity levels of a finding.
const (
	SeverityError   = "error"
	SeverityWarning = "warning"
)

// Rule identifiers.
const (
	RuleUnlockedFieldAccess    = "unlocked-field-access"
	RuleUnlockedOutlier        = "unlocked-access-outlier"
	RuleWriteUnderRLock        = "write-under-rlock"
	RuleProtectedData          = "protected-data"
	RuleMapAfterUnlock         = "map-use-after-unlock"
	RuleSelfDeadlock           = "self-deadlock"
	RuleLockOrder              = "lock-order-inversion"
	RuleWaitWithLock           = "wait-with-lock"
	RuleLostMapEntry           = "lost-map-entry"
	RuleConnWrite              = "unlocked-conn-write"
	RuleMismatchedUnlock       = "mismatched-unlock"
	RuleDoubleUnlock           = "double-unlock"
	RuleMissingUnlock          = "missing-unlock"
	RuleCondWaitUnlocked       = "cond-wait-unlocked"
	RuleUintptrSafepoint       = "uintptr-safepoint"
	RuleUnsafeAlign            = "unsafe-align"
	RuleAtomicAlign32          = "atomic-align-32"
	RuleReadonlyMutation       = "readonly-mutation"
	RuleLegacyHeader           = "legacy-header"
	RuleCgoNestedPtr           = "cgo-nested-ptr"
	RuleGoroutineRace          = "goroutine-race"
	RuleRequestRace            = "request-race"
	RuleLazyInitRace           = "lazy-init-race"
	RuleCloseRace              = "close-send-race"
	RuleDoubleClose            = "double-close"
	RuleSendAfterClose         = "send-after-close"
	RuleMixedAtomic            = "mixed-atomic-access"
	RuleTestEnd                = "test-use-after-end"
	RuleTestFatal              = "test-fatal-in-goroutine"
	RuleWGAddInGoroutine       = "wg-add-in-goroutine"
	RuleWGAddAfterGo           = "wg-add-after-go"
	RulePoolUseAfterPut        = "pool-use-after-put"
	RulePoolAfterFailure       = "pool-put-after-failed-request"
	RulePackageAppend          = "append-to-package-slice"
	RuleWriteAfterCopy         = "write-through-shallow-copy"
	RuleGoroutineLeak          = "goroutine-leak"
	RuleMissingSignal          = "missing-signal"
	RuleShutdownWait           = "shutdown-without-wait"
	RuleRequestUse             = "request-use-after-return"
	RuleHTTPBodyLeak           = "http-body-leak"
	RuleResourceLeak           = "resource-leak"
	RuleEarlyUse               = "use-before-error-check"
	RuleUseAfterError          = "use-after-error"
	RuleAfterCancel            = "use-after-cancel"
	RuleEndedContext           = "ended-context"
	RuleReplyAfterError        = "reply-after-error"
	RuleHeaderAfterReply       = "header-after-reply"
	RuleWaitBeforeRead         = "wait-before-read"
	RuleIterationError         = "unchecked-iteration-error"
	RuleCommitError            = "unchecked-commit-error"
	RuleStaleError             = "stale-error-check"
	RuleNilError               = "nil-error-return"
	RuleNilUse                 = "nil-error-use"
	RuleShadowedError          = "shadowed-error"
	RuleOnceError              = "lost-once-error"
	RuleUnflushedWriter        = "unflushed-writer"
	RuleMissingTruncate        = "missing-truncate"
	RuleTransportPerCall       = "transport-per-call"
	RuleShortRead              = "short-read"
	RuleSpinAfterDone          = "spin-after-done"
	RuleBusyWait               = "busy-wait"
	RuleUnclosedPipe           = "unclosed-pipe"
	RuleDrainedReader          = "drained-reader"
	RuleWaitBeforeReceive      = "wait-before-receive"
	RuleConstantIV             = "constant-iv"
	RuleWrongTokenTime         = "wrong-token-time"
	RuleNoneCookie             = "insecure-none-cookie"
	RuleReflectedOrigin        = "reflected-origin"
	RulePredictableSecret      = "predictable-secret"
	RuleWeakPasswordHash       = "weak-password-hash"
	RulePlainPassword          = "plain-password"
	RuleRequestInHTML          = "request-in-html"
	RuleArchivePath            = "archive-path-escape"
	RuleTimingCompare          = "timing-mac-compare"
	RuleConstantTokenKey       = "constant-token-key"
	RuleRequestInRedirect      = "request-in-redirect"
	RuleRequestInCommand       = "request-in-command"
	RuleCountAfterOffset       = "count-after-offset"
	RuleRequestInPath          = "request-in-path"
	RuleRequestInSQL           = "request-in-sql"
	RuleZeroField              = "ignored-zero-field"
	RuleTokenKey               = "wrong-token-key"
	RuleEarlyEnv               = "early-env-read"
	RuleWildcardCredentials    = "wildcard-credentials"
	RuleMiddlewareWithoutAbort = "middleware-without-abort"
	RuleReplyAfterBind         = "reply-after-bind"
	RuleTargetWithoutPointer   = "target-without-pointer"
	RuleEmptyJSON              = "empty-json"
	RuleFatalInHandler         = "fatal-in-handler"
	RuleWrongAddress           = "wrong-address"
	RuleMixedTimeUnits         = "mixed-time-units"
	RuleNoContentBody          = "no-content-body"
	RuleIgnoredTagOption       = "ignored-tag-option"
	RuleErrorAsJSON            = "error-as-json"
	RuleRecursiveGlob          = "recursive-glob"
	RuleUntrimmedLine          = "untrimmed-line"
	RuleWrongLetterCase        = "wrong-letter-case"
	RuleWriteToReadOnlyFile    = "write-to-read-only-file"
	RuleRefusedCommand         = "refused-command"
	RuleLocalTimeAsUTC         = "local-time-as-utc"
	RuleUselessCount           = "useless-count"
	RuleJoinedURL              = "joined-url"
	RuleShellSyntax            = "shell-syntax"
	RuleSQLCount               = "sql-count"
	RuleImpossibleNotFound     = "impossible-not-found"
	RuleLostBuffer             = "lost-buffer"
	RuleEndlessMarshal         = "endless-marshal"
	RuleUnparsedFlag           = "unparsed-flag"
	RuleUselessRecover         = "useless-recover"
	RuleUnhashedData           = "unhashed-data"
	RuleChainedContext         = "chained-context"
	RuleSwappedArguments       = "swapped-arguments"
	RuleRangeVariableChange    = "range-variable-change"
	RuleFreshErrorCompare      = "fresh-error-compare"
	RuleClosedResult           = "closed-result"
	RuleStuckFlag              = "stuck-flag"
	RuleUnreleasedSlot         = "unreleased-slot"
	RuleNilMapWrite            = "nil-map-write"
	RuleUncheckedWalkError     = "unchecked-walk-error"
	RuleFailedRetry            = "failed-retry"
	RuleNilResultUse           = "nil-result-use"
	RuleWrappedErrorTest       = "wrapped-error-test"
	RuleDurationProduct        = "duration-product"
	RuleUncheckedSearch        = "unchecked-search"
	RuleIndexPastCheck         = "index-past-check"
	RuleInvertedGuard          = "inverted-guard"
	RuleAlwaysTrueCheck        = "always-true-check"
	RuleCommandWithArguments   = "command-with-arguments"
	RuleSwappedErrorTarget     = "swapped-error-target"
	RuleRandomMissesLast       = "random-misses-last"
	RuleLostFraction           = "lost-fraction"
	RuleOtherSliceSort         = "other-slice-sort"
	RuleCopyToEmpty            = "copy-to-empty"
	RuleAppendAfterZeros       = "append-after-zeros"
	RuleDecimalFileMode        = "decimal-file-mode"
	RuleTimeLayout             = "time-layout"
	RuleTrimCutset             = "trim-cutset"
	RuleUnitlessDuration       = "unitless-duration"
	RuleDeferredNilError       = "deferred-nil-error"
	RuleLostResult             = "lost-result"
	RuleLostFieldWrite         = "lost-field-write"
	RuleAtomicCheck            = "atomic-check-then-set"
	RuleOverwrittenElement     = "overwritten-element"
	RuleRemovalInLoop          = "removal-in-loop"
	RuleTypedNil               = "typed-nil-error"
	RuleDeferredError          = "lost-deferred-error"
	RuleOutsideTransaction     = "outside-transaction"
	RuleDeferInLoop            = "defer-in-loop"
)

// Module names, as used by the -enable and -disable flags.
const (
	ModuleLocks    = "locks"
	ModuleUnsafe   = "unsafe"
	ModuleRaces    = "races"
	ModuleLeaks    = "leaks"
	ModuleSecurity = "security"
)

// Selection tells when a run reports the findings of a rule.
//
// A finding of a default run that is not a defect is a bug in gotcha.
type Selection int

const (
	// ByDefault: a default run, or a run of the module, reports all findings.
	ByDefault Selection = iota
	// IfSupported: such a run reports only the findings that the whole program
	// supports; see Claim. The name of the rule selects the other ones also.
	IfSupported
	// OnRequest: the rule runs only if the configuration names it. It finds
	// suspicious code and cannot tell if the code is correct.
	OnRequest
)

// RuleInfo describes one rule for documentation and for SARIF output.
type RuleInfo struct {
	ID       string
	Module   string
	Severity string
	Summary  string
	// Cause explains the defect. It is empty if Summary is sufficient.
	Cause string
	// Fix tells in a few words how to correct the code. The pretty output
	// shows it below each finding, without Cause.
	Fix       string
	Selection Selection
}

// Help returns the complete help text of the rule: the cause and the fix.
func (r RuleInfo) Help() string {
	return strings.TrimSpace(r.Cause + " " + r.Fix)
}

// Rules lists every rule that gotcha can report.
var Rules = []RuleInfo{
	{RuleUnlockedFieldAccess, ModuleLocks, SeverityWarning,
		"Struct field used without its mutex in a function that locks it",
		"The function uses this field without the mutex that it acquires or releases for the same field elsewhere in the function. Another goroutine can change the field concurrently.",
		"Acquire the mutex before accessing the field, or copy the value while the mutex is held.", ByDefault},
	{RuleUnlockedOutlier, ModuleLocks, SeverityWarning,
		"Struct field accessed without the mutex that most accesses hold",
		"Most accesses to this field, or all its writes, hold one mutex. This access does not. The code can be correct, for example if no other goroutine runs yet.",
		"Hold the mutex here, or make the field safe to use without it.", IfSupported},
	{RuleProtectedData, ModuleLocks, SeverityWarning,
		"Data used without the lock that protects it",
		"Every write to this data holds one lock, and this access does not hold that lock. Or, this code changes an object that other code can read without the lock, because a function or an atomic variable gave it away. Or, a function replaces data that its goroutine of the last run can still read. Pass a value to a goroutine as a parameter. To give data away, make a copy under the lock. To change data that other code has, change a copy and store the copy.",
		"Hold the lock for each use and each change of the data, pass a value to a goroutine as a parameter, or change a copy of the data and not the shared data.", IfSupported},
	{RuleMapAfterUnlock, ModuleLocks, SeverityError,
		"Map read under a lock, and then used after the release of the lock",
		"An assignment of a map does not copy it. Other code changes the same map with the lock held, and the program stops with a fatal error if the two accesses run at the same time.",
		"Use the map while the lock is held, or make a copy with maps.Clone under the lock.", ByDefault},
	{RuleWriteUnderRLock, ModuleLocks, SeverityError,
		"Struct field written while only a read lock is held",
		"A read lock lets other readers run at the same time.",
		"Take the write lock before you change the field.", ByDefault},
	{RuleUintptrSafepoint, ModuleUnsafe, SeverityError,
		"uintptr derived from a Go pointer is live across a GC safepoint",
		"The garbage collector does not treat a uintptr as a reference.",
		"Convert to uintptr and back to unsafe.Pointer in one expression, or use unsafe.Add.", ByDefault},
	{RuleUnsafeAlign, ModuleUnsafe, SeverityWarning,
		"unsafe.Pointer cast that accesses memory after an object, or misaligns a pointer",
		"The object is too small, or not aligned, for the target type.",
		"Make the object with the target type, or use encoding/binary to read and write its bytes.", ByDefault},
	{RuleAtomicAlign32, ModuleUnsafe, SeverityWarning,
		"64-bit atomic operation on a field that is not 64-bit aligned on 32-bit platforms",
		"",
		"Move the field to the start of the struct, or use atomic.Int64 or atomic.Uint64.", ByDefault},
	{RuleReadonlyMutation, ModuleUnsafe, SeverityError,
		"Write to a byte slice that aliases a string",
		"String memory is immutable.",
		"Copy the string to a new byte slice before you change it.", ByDefault},
	{RuleLegacyHeader, ModuleUnsafe, SeverityWarning,
		"Slice or string made from a reflect.SliceHeader or reflect.StringHeader variable",
		"The header holds the address as a uintptr, which does not keep the data alive.",
		"Use unsafe.Slice or unsafe.String.", ByDefault},
	{RuleCgoNestedPtr, ModuleUnsafe, SeverityError,
		"Go memory that contains Go pointers is passed to C",
		"The cgo rules forbid this.",
		"Copy the data to C memory, or pass a runtime/cgo.Handle.", ByDefault},
	{RuleGoroutineRace, ModuleRaces, SeverityError,
		"Variable shared between goroutines without synchronization",
		"Two goroutines can use this variable at the same time, and one of them writes it.",
		"Hold one mutex for both accesses, send the value on a channel, or wait for the goroutine before the next access.", ByDefault},
	{RuleRequestRace, ModuleRaces, SeverityError,
		"Data of a server that changes without a lock while requests use it",
		"A server runs its handlers at the same time, and at the same time as the goroutines in the background. They use the same object.",
		"Hold one mutex for each access to the data, or keep the data in the request.", ByDefault},
	{RuleLazyInitRace, ModuleRaces, SeverityWarning,
		"Value that the first request sets without a lock",
		"Two requests can find that the value is not set, and both set it.",
		"Set the value before the server starts, or use sync.Once.", OnRequest},
	{RuleCloseRace, ModuleRaces, SeverityError,
		"Channel closed while another goroutine can send on it or close it",
		"A send on a closed channel panics, and so does a second close.",
		"Close the channel in the goroutine that sends, or wait for all the senders first.", ByDefault},
	{RuleDoubleClose, ModuleRaces, SeverityError,
		"Channel closed more than once on the same execution path",
		"Closing a channel that has already been closed panics.",
		"Remove the duplicate close, or avoid combining an explicit close with a deferred close on the same path.", ByDefault},
	{RuleSendAfterClose, ModuleRaces, SeverityError,
		"Send on a channel after it was already closed on the same execution path",
		"Sending on a closed channel panics.",
		"Move the close after all sends, or stop sending once the channel is closed.", ByDefault},
	{RulePoolUseAfterPut, ModuleRaces, SeverityError,
		"Object used or returned after being put back into a sync.Pool",
		"Once an object is passed to sync.Pool.Put, another goroutine can obtain and modify it immediately.",
		"Copy any needed data before calling Put, and do not return a pooled object or slice backed by it when Put is deferred.", ByDefault},
	{RulePoolAfterFailure, ModuleRaces, SeverityWarning,
		"Request body put back into a pool after the HTTP request failed",
		"If a request fails, the HTTP transport can still read the request body in another goroutine after the call returns. Other code can then get the buffer from the pool and change it at the same time. The code can be correct if the transport does not read the body after an error.",
		"Put the buffer back only if the request succeeded, or give the request a copy.", OnRequest},
	{RuleWriteAfterCopy, ModuleRaces, SeverityWarning,
		"Write through a shallow copy that changes the original object",
		"A copy of a struct shares the objects behind its pointers, maps, and slices with the original. If other goroutines use the original, this write is a data race. The code can be correct if no other goroutine uses the original at the same time.",
		"Copy the object behind the reference before you change it.", OnRequest},
	{RulePackageAppend, ModuleRaces, SeverityWarning,
		"Append to the slice of a package variable without an assignment to it",
		"If the slice in a package variable has spare capacity, append writes to its array. Two calls at the same time then write to the same elements. The code can be correct if the slice has no spare capacity, or if only one goroutine calls the function.",
		"Clip the slice with slices.Clip, or copy it, before you append.", OnRequest},
	{RuleMixedAtomic, ModuleRaces, SeverityWarning,
		"Struct field accessed both with and without sync/atomic",
		"An atomic access does not protect against a plain access at the same time. The code can be correct if the plain access cannot run at the same time as another goroutine.",
		"Use sync/atomic for every access, or give the field a type of sync/atomic, such as atomic.Int64.", IfSupported},
	{RuleTestEnd, ModuleRaces, SeverityWarning,
		"Goroutine can use a test after the test ends",
		"A call such as t.Log panics after the test ends, and the panic can stop another test.",
		"Wait for the goroutine before the test returns.", ByDefault},
	{RuleTestFatal, ModuleRaces, SeverityError,
		"Goroutine calls Fatal, FailNow, or Skip on a test",
		"Fatal, Fatalf, FailNow, Skip, Skipf, and SkipNow call runtime.Goexit and must only be called from the goroutine running the test or benchmark.",
		"Report the error with t.Error or send it back to the test goroutine on a channel.", ByDefault},
	{RuleSelfDeadlock, ModuleLocks, SeverityError,
		"Mutex acquired while already held by the same goroutine",
		"sync.Mutex and sync.RWMutex are not reentrant, and upgrading an RLock to Lock or calling RLock recursively can deadlock.",
		"Release the lock first, or split the locked logic into an internal helper.", ByDefault},
	{RuleLockOrder, ModuleLocks, SeverityWarning,
		"Two mutexes are acquired in opposite orders",
		"Acquiring two mutexes in opposite orders in different code paths can cause an AB/BA deadlock. The code can be correct if the two paths cannot run at the same time.",
		"Establish a consistent lock acquisition order.", OnRequest},
	{RuleWaitWithLock, ModuleLocks, SeverityError,
		"Wait for a goroutine while holding a mutex that the goroutine needs",
		"The function holds the mutex until the goroutine ends, and the goroutine cannot end before it gets the mutex.",
		"Release the mutex before the wait.", ByDefault},
	{RuleLostMapEntry, ModuleLocks, SeverityWarning,
		"New map entry can replace the entry that another goroutine made",
		"The function finds no entry for a key, releases the lock, and then stores a new entry. Two goroutines can do this at the same time. The second store replaces the first entry, and the changes to the first entry are lost. The code can be correct if two goroutines never use the same key.",
		"Look for the key again after you take the lock for the store, or hold one lock for the lookup and the store. For a sync.Map, use LoadOrStore.", OnRequest},
	{RuleConnWrite, ModuleLocks, SeverityWarning,
		"Write to a connection without the mutex that other writes hold",
		"Only one goroutine at a time can write to a connection of gorilla/websocket, to a gRPC stream, or to an http.ResponseWriter. Two writes at the same time cause a panic or damaged data. The code can be correct if the write occurs before other goroutines get the connection.",
		"Hold the mutex for each write, or let one goroutine do all writes.", OnRequest},
	{RuleMismatchedUnlock, ModuleLocks, SeverityError,
		"Mutex released with the wrong unlock method",
		"Calling Unlock on a mutex acquired with RLock, or RUnlock on a mutex acquired with Lock, causes a fatal runtime error.",
		"Match Lock with Unlock and RLock with RUnlock.", ByDefault},
	{RuleDoubleUnlock, ModuleLocks, SeverityError,
		"Mutex released after it was already unlocked",
		"Unlocking a mutex that has already been released can cause a fatal runtime error.",
		"Remove the duplicate unlock or avoid combining an explicit unlock with a deferred unlock on the same path.", ByDefault},
	{RuleMissingUnlock, ModuleLocks, SeverityError,
		"Mutex acquired in a function is not released on a return path",
		"Returning while a locally acquired mutex is still held leaves it locked permanently and deadlocks subsequent callers.",
		"Release the mutex before returning, or use defer.", ByDefault},
	{RuleCondWaitUnlocked, ModuleLocks, SeverityError,
		"sync.Cond.Wait called without holding its associated mutex in the required mode",
		"sync.Cond.Wait atomically unlocks c.L when called and causes a fatal runtime error if c.L is not held (or is held with RLock instead of Lock).",
		"Acquire c.L before calling Wait.", ByDefault},
	{RuleWGAddInGoroutine, ModuleRaces, SeverityError,
		"sync.WaitGroup.Add called inside a goroutine that Wait may outrun",
		"",
		"Call wg.Add before the go statement (or use wg.Go) so that wg.Wait cannot return before the goroutine calls wg.Add.", ByDefault},
	{RuleWGAddAfterGo, ModuleRaces, SeverityError,
		"sync.WaitGroup.Add called after a go statement whose goroutine calls Done",
		"",
		"Call wg.Add before the go statement (or use wg.Go) so that wg.Done cannot run before wg.Add and panic with a negative WaitGroup counter.", ByDefault},
	{RuleGoroutineLeak, ModuleLeaks, SeverityError,
		"Goroutine blocks forever on a local channel",
		"The goroutine sends to or receives from a channel that only its caller uses, but the caller can return first (for example on a timeout or an error).",
		"For a send, buffer the channel with capacity 1. For a receive, defer the close of the channel. Or select on ctx.Done() in the goroutine.", ByDefault},
	{RuleMissingSignal, ModuleLeaks, SeverityError,
		"Goroutine can return without the signal that other code waits for",
		"One path of the goroutine sends a value, closes a channel, or calls WaitGroup.Done. Another path returns without it, and the code that waits then blocks forever.",
		"Give the signal in a defer statement at the start of the goroutine.", ByDefault},
	{RuleShutdownWait, ModuleLeaks, SeverityWarning,
		"Shutdown does not wait for the active requests or for other work",
		"The method Shutdown of a server waits for the active requests until its context is done. The Shutdown methods of other objects, such as a trace provider, use the context in the same way. The context whose end started the shutdown is already done, and so is each child of it. If a goroutine calls Shutdown of an http.Server, the Serve method returns immediately. The program can then end before Shutdown is complete.",
		"Give Shutdown a context that is not done yet, and let the main function wait until Shutdown returns.", ByDefault},
	{RuleRequestUse, ModuleLeaks, SeverityWarning,
		"Goroutine that uses a request after its handler can return",
		"A server ends a request when its handler returns. It then cancels the context of the request, closes the body, and uses the response, or the context object of the web framework, for other requests.",
		"Read all the data before the go statement. Give the goroutine a context that does not end with the request, such as context.WithoutCancel(r.Context()). Or let the handler wait for the goroutine.", ByDefault},
	{RuleHTTPBodyLeak, ModuleLeaks, SeverityWarning,
		"HTTP response body is not closed on a return path",
		"An unclosed *http.Response.Body leaks connections, memory, and transport goroutines.",
		"Call defer resp.Body.Close() immediately after checking err == nil.", ByDefault},
	{RuleResourceLeak, ModuleLeaks, SeverityWarning,
		"File, root, zip reader, network connection/listener, or database resource that is not closed on a return path",
		"A database connection, result set, statement, or transaction that is open keeps a connection of the database pool, and an open file, root, zip reader, or network connection/listener keeps a descriptor.",
		"Release it on each path, also on the paths that return an error, for example with a defer statement after the error check.", ByDefault},
	{RuleEarlyUse, ModuleLeaks, SeverityError,
		"Response or resource that the code uses before the error check",
		"If the call fails, it gives nil and an error. The code uses the value before it examines the error, or ignores the error, for example in defer resp.Body.Close(). A method or a field of nil then causes a panic.",
		"Move the use after the error check.", ByDefault},
	{RuleUseAfterError, ModuleLeaks, SeverityError,
		"Nil result of a call that the code uses after an error",
		"The code examines the error of a call, but continues after it. For example, it writes the error to a log and does not return, or it handles only os.IsNotExist. The result of the call is then nil, and a method or a field of nil causes a panic.",
		"Return, or stop, if the error is not nil.", ByDefault},
	{RuleAfterCancel, ModuleLeaks, SeverityError,
		"Response, result set, or stream that the code uses after the end of its context",
		"The body of a response, a result set, a transaction, or a stream works only while the context of its call is alive. The function cancels the context, often in a defer statement, and then uses the value or returns it. A read then fails with the error of the context. The code can appear to work if the data is small. The same occurs if the function starts a goroutine with the context, and then returns: call the cancel function in the goroutine.",
		"Read all the data before the context ends, give the cancel function to the caller, or call it in the goroutine that uses the context.", ByDefault},
	{RuleEndedContext, ModuleLeaks, SeverityError,
		"Call that gets a context that already ended",
		`The function knows that the context ended: it received from ctx.Done(), it called the cancel function, or it called Wait of the errgroup that owns the context. It then gives the same context to a call that needs it. The call fails at once with the error "context canceled". For example, Shutdown of an HTTP server then does not wait for the active requests.`,
		"Make a new context for the call, for example with context.WithoutCancel and a timeout.", ByDefault},
	{RuleReplyAfterError, ModuleLeaks, SeverityError,
		"Handler that continues after it sends an error",
		"http.Error and http.Redirect, and the methods of a gin or echo context, do not stop the handler. The handler sends an error or a redirect, and then continues, because a return statement is missing. It then uses the response again: the client gets the text of two responses with the status code of the first one. The handler also does its work for a request that it refused, for example for a user without permission.",
		"Add a return statement after the error.", ByDefault},
	{RuleHeaderAfterReply, ModuleLeaks, SeverityError,
		"Header or status code that the handler sets after it sent the response",
		"The first write to the body of a response, and the method WriteHeader, send the status code and the headers. A header, a cookie, or a status code that the handler sets later has no effect: the client does not get it, and there is no error.",
		"Set the headers first, then call WriteHeader, and then write the body.", ByDefault},
	{RuleIterationError, ModuleLeaks, SeverityWarning,
		"Loop over a result set without a check of its error",
		"The method Next of a result set gives false after the last row, and also if the connection fails, if the context ends, or if the data is not correct. The code does not call Err after the loop. It then uses a part of the rows as if it had all of them, and there is no sign of the failure. Such a failure can come from a timeout or a canceled request, so it is more frequent under load. A bufio.Scanner also stops at a line that is longer than its limit, 64 KB by default.",
		"Examine the result of Err after the loop.", ByDefault},
	{RuleCommitError, ModuleLeaks, SeverityError,
		"Commit of a transaction without a check of its error",
		"The changes of a transaction become permanent only if Commit succeeds. Commit fails if the connection is lost, if the context of the transaction ended, or if the database finds a conflict with a different transaction. The code ignores the error. It then continues as if the database has the changes, but the changes are lost.",
		"Examine the error of Commit, and give it to the caller.", ByDefault},
	{RuleStaleError, ModuleLeaks, SeverityError,
		"Check of an old error after a call whose error the code ignores",
		"The code examines the same error two times. A different call runs between the two checks, and the code does not store its error in the variable. The second check is thus always false. If the call fails, the function continues with a result that is empty or not complete. A frequent cause is a missing assignment, or a new name for the variable of the error.",
		"Assign the error of the call, and examine it.", ByDefault},
	{RuleNilError, ModuleLeaks, SeverityError,
		"Return of an error that is nil after a failure",
		"The function finds a failure, such as a wrong status of a response or a different error, and returns the variable of an earlier error. That error is always nil here, because the code examined it before. The caller thus sees a success with an empty result. It can then lose data, or panic because a pointer is nil.",
		"Return a new error that describes the failure, or the error of the check.", ByDefault},
	{RuleNilUse, ModuleLeaks, SeverityError,
		"Use of a nil error in the description of a failure",
		"The code finds a failure, and describes it with the variable of an earlier error. That error is nil here, because the code examined it before, or because the failure comes from a different condition of the same if statement. A call of Error then panics. A message from fmt.Errorf with the verb %w contains %!w(<nil>), and a log contains <nil>, so the cause of the failure is lost.",
		"Use the error of the last check, or describe the failure without an error.", ByDefault},
	{RuleShadowedError, ModuleLeaks, SeverityError,
		"Return of an outer error variable that an inner one hides",
		"The statement := in an inner block declares a new variable, also if an outer variable has the same name. The call in the inner block fails, and its error stays in the inner variable. The return statement after the block returns the outer variable, which is always nil at this point. The caller sees a success.",
		"Declare the other results before the call and use = in place of :=, or return the error in the inner block.", OnRequest},
	{RuleOnceError, ModuleLeaks, SeverityError,
		"Error of a sync.Once that only the first caller gets",
		"A sync.Once runs its function one time, also if the function fails. The closure stores its error in a local variable, so only the first caller gets it. Each later caller gets a nil error and continues, but the object is not ready, for example because a pointer is nil.",
		"Store the error in a variable next to the sync.Once, or use sync.OnceValue or sync.OnceValues, which give the same result to each caller.", ByDefault},
	{RuleUnflushedWriter, ModuleLeaks, SeverityError,
		"Buffer that the code reads before its writer is complete",
		"A writer that compresses data, makes an archive or a form, or collects small writes keeps the last part of the data until Close or Flush. The code reads the buffer before this call, so the data is not complete. A frequent cause is a deferred Close: it runs after the return statement reads the buffer.",
		"Call Close or Flush, examine its error, and then read the buffer.", ByDefault},
	{RuleMissingTruncate, ModuleLeaks, SeverityWarning,
		"File that the code writes again without a truncation",
		"os.OpenFile with O_CREATE and without O_TRUNC keeps the content of a file that exists. If the new content is shorter, the end of the old content stays after it. The result is, for example, a configuration that is not valid JSON, or a wrong process ID. The defect does not show in a test that starts with no file.",
		"Add os.O_TRUNC, or use os.Create or os.WriteFile. Use O_EXCL if the file must be new.", ByDefault},
	{RuleTransportPerCall, ModuleLeaks, SeverityWarning,
		"New http.Transport for each call of a function",
		"An http.Transport keeps the connection of a request open for the next request. The zero value of IdleConnTimeout gives no limit for this time. If a function makes a transport for its own requests, no later request can use the connection. The connection, its file descriptor, and two goroutines stay until the server closes the connection. Also, each call makes a new connection and a new TLS handshake.",
		"Make one client and use it for all requests. If this is not possible, set IdleConnTimeout or DisableKeepAlives, or call CloseIdleConnections.", ByDefault},
	{RuleShortRead, ModuleLeaks, SeverityError,
		"Read whose number of bytes the code ignores",
		"A stream, such as a network connection or the body of a response, gives its data in parts. One call of Read can fill only the start of the buffer, and only its first result tells how many bytes are new. The code ignores this number and uses the buffer, so the rest contains zeros or old data. The code usually works in a test, and fails with a slow network or with large data.",
		"Use io.ReadFull to fill the buffer, or use only the first n bytes.", ByDefault},
	{RuleWaitBeforeRead, ModuleLeaks, SeverityError,
		"Wait for a command before a goroutine has read all its output",
		"The method Wait of an exec.Cmd closes the pipes of StdoutPipe and StderrPipe when the command ends. A goroutine that still reads such a pipe then gets an error, and the last part of the output is lost. This occurs only sometimes, and more often on a busy computer.",
		"Wait for the end of the goroutine before you call Wait, or assign a writer to the fields Stdout and Stderr of the command.", ByDefault},
	{RuleSpinAfterDone, ModuleLeaks, SeverityError,
		"Loop that continues after the end of its context, or after the close of its channel",
		"The channel of ctx.Done() stays ready after the context ended, and a closed channel is always ready. A loop that sees the end of the context, or that a channel is closed, and then does not stop, runs again and again without a pause. It uses a complete CPU, and its goroutine does not end. This also applies to a channel with a name such as stopCh. A frequent cause is a break statement, which stops only the select statement. If the loop also closes a channel each time, the second close panics.",
		"Return from the function, or stop the loop with a label.", ByDefault},
	{RuleBusyWait, ModuleLeaks, SeverityError,
		"Loop that waits without a pause",
		"The loop looks if a channel is ready, or if a variable changed, and does nothing if not. It then looks again at once. Such a loop uses a complete CPU until a different goroutine changes the state. A frequent cause is an empty default case in a select statement.",
		"Remove the default case, or wait with a channel, a sync.Cond, or a sync.WaitGroup.", ByDefault},
	{RuleUnclosedPipe, ModuleLeaks, SeverityError,
		"Goroutine that can end without closing its pipe",
		"A read from a pipe of io.Pipe waits until the writer writes data or closes the pipe. If the goroutine that writes returns without a close, for example after an error, the reader waits forever.",
		"Call CloseWithError with the error before each return, or defer Close.", OnRequest},
	{RuleDrainedReader, ModuleLeaks, SeverityError,
		"Second read of a stream that has no more data",
		"The body of a request or a response, and a reader such as bytes.Reader, give their data only one time. The code reads the stream, and then reads it again. The second read gets no data: a decoder gives io.EOF, io.ReadAll gives an empty slice, and a request goes out with an empty body. A frequent cause is a log of the body before the code decodes it, or a loop that sends the same reader again after a failure.",
		"Keep the data of the first read and use it, make a new reader for each request, or store a new reader in the field Body.", ByDefault},
	{RuleWaitBeforeReceive, ModuleLeaks, SeverityError,
		"Wait for goroutines that wait at a full channel",
		"A send to a channel waits if the channel is full. The code calls Wait for the goroutines that send, and it receives from the channel only after Wait. If the goroutines send more values than the channel has room for, one of them waits at its send forever, and Wait never returns. A frequent cause is a channel for errors with room for one value, and more than one goroutine that can fail.",
		"Make room for one value from each goroutine, or call Wait and close the channel in a different goroutine while the code receives.", ByDefault},
	{RuleDeferredError, ModuleLeaks, SeverityError,
		"Error that a deferred function assigns after the results are set",
		"A return statement sets the results of the function before the deferred calls run, and after a panic a result without a name keeps its zero value. A deferred function can change only a named result. The code assigns an error to a local variable in a deferred function, for example after recover, or after a failed Close. No code reads this value: the caller gets a nil error and sees a success after a failure.",
		"Give the result a name and assign that name.", ByDefault},
	{RuleTypedNil, ModuleLeaks, SeverityError,
		"Error that is not nil because it contains a nil pointer",
		"An interface is nil only if it contains no type and no value. If the code converts a nil pointer of an error type, such as a *ValidationError, to the type error, the result has a type and is thus not equal to nil. The caller then sees a failure when there is none, and a call of a method of the error can panic. This occurs if a function with the result error returns the result of a function that gives a pointer, or a variable with a pointer type.",
		"Declare the result and the variable with the type error, or return nil itself if there is no failure.", OnRequest},
	{RuleRemovalInLoop, ModuleLeaks, SeverityError,
		"Loop that removes elements from the slice that it reads",
		"A removal moves each later element one place to the front, but the loop continues with the next index. The loop thus never examines the element after the removed one. A range statement also computes the length only one time: after a removal, the last indexes are past the end, so the loop examines an element again, or the next removal panics.",
		"Use slices.DeleteFunc, make a new slice with the elements to keep, or go through the slice from its end.", ByDefault},
	{RuleOverwrittenElement, ModuleLeaks, SeverityError,
		"Kept element that the next iteration overwrites",
		"The loop adds a pointer or a slice to a collection, sends it on a channel, or gives it to a goroutine, but each iteration uses the same memory: a variable that the code declares before the loop, a buffer that the loop fills again, or the buffer of a bufio.Scanner. The next iteration overwrites this memory, so all the kept elements show the last value, or a mix of values.",
		"Declare the variable inside the loop, or make a copy, for example with bytes.Clone.", ByDefault},
	{RuleAtomicCheck, ModuleLeaks, SeverityError,
		"Check and change of an atomic flag in two steps",
		"The code loads an atomic flag, and then sets it with a separate store. Each step is atomic, but the two steps together are not: two goroutines can both load the old value before one of them stores the new one. Both then do the work that must run only one time. A second close of a channel panics, and a second goroutine does the same work again.",
		"Use CompareAndSwap, which does the check and the change in one step, or a sync.Once.", OnRequest},
	{RuleLostFieldWrite, ModuleLeaks, SeverityError,
		"Write to a field of a copy",
		"The variable of a range loop, the result of a map lookup, and a receiver that is not a pointer are copies of a struct. The code writes a field of the copy, and no code reads the copy after that. The element, the map, or the object of the caller keeps the old value, so the change is lost.",
		"Write to the element itself, as in items[i].done = true, store the copy again, or use a pointer.", ByDefault},
	{RuleLostResult, ModuleLeaks, SeverityError,
		"Unused result of a function that only makes a new value",
		"The function does not change its input. It gives a new value, and this code drops the value, so the call has no effect. Examples are req.WithContext(ctx), t.Add(d), an append whose result no code reads, and a zerolog event without Msg or Send.",
		"Use the result: assign it, return it, or call the function that completes the work.", ByDefault},
	{RuleDeferredNilError, ModuleLeaks, SeverityError,
		"Deferred call that gets the error too early, so the error is always nil",
		"A defer statement computes the arguments of the call immediately, and not when the function returns. This error is always nil at the defer statement, so the deferred call does not see an error that occurs later. It then, for example, commits a transaction or records a success after a failure.",
		"Put the call in a function literal, as in defer func() { finish(err) }(), or give the call a pointer to the error.", ByDefault},
	{RuleUnitlessDuration, ModuleLeaks, SeverityError,
		"Duration without a unit, so it is a number of nanoseconds",
		"The type time.Duration counts nanoseconds. A number without a unit, such as 30, is thus 30 nanoseconds: a timeout then always occurs immediately, and a pause has no effect.",
		"Multiply the number by a unit, as in 30 * time.Second.", ByDefault},
	{RuleTrimCutset, ModuleLeaks, SeverityError,
		"Set of characters that looks like a prefix or a suffix",
		`strings.TrimLeft, strings.TrimRight, and the same functions of the package bytes remove all the characters of a set, and not a text. For example, strings.TrimRight(name, ".json") changes person.json to per.`,
		"Use strings.TrimPrefix or strings.TrimSuffix.", ByDefault},
	{RuleTimeLayout, ModuleLeaks, SeverityError,
		"Time layout with a wrong element",
		"The elements of a layout are the parts of one fixed time: Mon Jan 2 15:04:05 2006. This layout has an element that means something else, or that means nothing. For example, 03 is the hour of a 12-hour clock, so 15:00 becomes 03:00 if the layout has no PM.",
		"Use the elements of the package time, or a constant such as time.DateTime.", ByDefault},
	{RuleDecimalFileMode, ModuleLeaks, SeverityError,
		"Decimal number as a file mode",
		"The digits of a file mode are octal. Without a 0 at the start, 644 is a decimal number, and it is equal to the octal mode 1204. The file then has wrong permissions: for example, the owner cannot read it.",
		"Write 0644 or 0o644.", ByDefault},
	{RuleAppendAfterZeros, ModuleLeaks, SeverityError,
		"Loop that appends to a slice of empty elements",
		"make([]T, n) gives a slice with n empty elements, and append adds the new elements after them. The result starts with n empty elements that no code sets.",
		"Use make([]T, 0, n), or set the elements by their index.", ByDefault},
	{RuleCopyToEmpty, ModuleLeaks, SeverityError,
		"Copy to a slice without elements",
		"copy copies only as many elements as the shorter slice has. The target has the length 0, so the call copies nothing, although the slice can have a capacity.",
		"Use make([]T, len(source)), slices.Clone, or append.", ByDefault},
	{RuleOtherSliceSort, ModuleLeaks, SeverityError,
		"Sort that compares the elements of a different slice",
		"The function argument of sort.Slice gets the present indexes of two elements of the slice that the call sorts. The elements of a different slice do not move, so the function compares wrong elements, and the result has a wrong order.",
		"Compare the elements of the slice that the call sorts, or use slices.SortFunc.", OnRequest},
	{RuleLostFraction, ModuleLeaks, SeverityError,
		"Integer division that removes a necessary fraction",
		"The division of two integers has an integer result. A conversion to float64 after the division does not bring back the fraction. Thus math.Ceil and math.Round have no effect, and a percentage is 0 or a multiple of 100.",
		"Convert the numbers before the division, or multiply before you divide.", ByDefault},
	{RuleRandomMissesLast, ModuleLeaks, SeverityError,
		"Random index that never selects the last element",
		"Functions such as rand.Intn(n) give a number from 0 to n-1. With the argument len(list)-1, the number is never the index of the last element. If the list has one element, the argument is 0, and the function panics.",
		"Use rand.Intn(len(list)).", ByDefault},
	{RuleSwappedErrorTarget, ModuleLeaks, SeverityError,
		"Arguments of errors.Is in the wrong order",
		"errors.Is(err, target) examines err and each error that err wraps. In the wrong order, it examines the fixed error, which wraps nothing. The call is then false for each error that wraps the fixed error.",
		"Give the error of the call as the first argument.", ByDefault},
	{RuleCommandWithArguments, ModuleLeaks, SeverityError,
		"Name of a program that contains the arguments",
		`exec.Command does not use a shell. Its first argument is the name of one program, and spaces are a part of the name. A text such as "git status" thus names a program that does not exist, and the command always fails.`,
		"Give each argument separately.", ByDefault},
	{RuleAlwaysTrueCheck, ModuleLeaks, SeverityError,
		"Condition that is always true or always false",
		"A variable cannot be equal to two different values at the same time. Thus err != a || err != b is always true, and err == a && err == b is always false. The operator is probably wrong.",
		"Use && between comparisons with !=, and || between comparisons with ==.", OnRequest},
	{RuleInvertedGuard, ModuleLeaks, SeverityError,
		"Condition that uses a value only if it is nil or empty",
		`Go evaluates the second part of a && b only if a is true, and the second part of a || b only if a is false. Thus user == nil && user.Name == "" reads the name only if the user is nil, and then panics. The operator is probably wrong, or the comparison.`,
		"Exchange && and ||, or correct the comparison with nil or the empty value.", OnRequest},
	{RuleIndexPastCheck, ModuleLeaks, SeverityError,
		"Index that is not less than the examined length",
		"The index of the last element is one less than the length. After a check that a list has at least 2 elements, the largest correct index is 1. A larger index panics for the shortest list that passes the check.",
		"Correct the limit in the check of the length, or use a smaller index.", ByDefault},
	{RuleUncheckedSearch, ModuleLeaks, SeverityError,
		"Slice expression with the result of a search that can fail",
		"Functions such as strings.Index give -1 if they find nothing. A slice expression with a limit of -1 panics. Thus an input without the separator stops the program.",
		"Examine if the result is negative before the slice expression, or use a function such as strings.Cut.", OnRequest},
	{RuleDurationProduct, ModuleLeaks, SeverityError,
		"Duration that the code multiplies by a unit two times",
		"A time.Duration already has a unit. The product of 10 seconds and time.Second is not 10 seconds, but more than 300 years. Most of these products do not fit in 64 bits, and their value is then wrong or negative.",
		"Remove the second unit, or multiply a plain number by the unit.", OnRequest},
	{RuleWrappedErrorTest, ModuleLeaks, SeverityError,
		"Test that does not find a wrapped error",
		"os.IsNotExist, the operator ==, and a type assertion examine only the outer error. If the called function always puts the error inside a new one, for example with fmt.Errorf, the test never succeeds. The code for this error then never runs.",
		"Use errors.Is or errors.As, which also examine the wrapped errors.", OnRequest},
	{RuleNilResultUse, ModuleLeaks, SeverityError,
		"Result that the code uses although it can be nil without an error",
		"The function gives nil and no error if it finds nothing. The code examines only the error, and then uses the nil result, so it panics.",
		"Examine if the result is nil. If each caller needs the value, let the function give an error instead.", ByDefault},
	{RuleFailedRetry, ModuleLeaks, SeverityError,
		"Retry that always fails",
		`An exec.Cmd can start only one time, and an HTTP request can send its body only one time. A loop that uses the same object again after a failure thus never succeeds: the command gives "exec: already started", and the request goes out without its body.`,
		"Make a new command or a new request for each try.", ByDefault},
	{RuleUncheckedWalkError, ModuleLeaks, SeverityError,
		"Use of the file information of filepath.Walk before a check of the error",
		"If filepath.Walk cannot examine a file, it calls the function with an error and with nil for the file information. This occurs if the top directory does not exist, and also if a different program removes a file during the walk. A function that ignores the error then panics.",
		"Return the error before you use the file information.", ByDefault},
	{RuleNilMapWrite, ModuleLeaks, SeverityError,
		"Write to a map that no code makes",
		"A write to a nil map panics. No code in the package assigns this field or variable, so the map is always nil.",
		"Make the map in the constructor, or before the first write.", OnRequest},
	{RuleUnreleasedSlot, ModuleLeaks, SeverityError,
		"Slot of a semaphore that a return path does not release",
		"A channel with a buffer, or a semaphore.Weighted, limits the number of operations at the same time. A return path that keeps the slot decreases this limit each time it runs. After some failures there are no more slots, and each caller waits forever.",
		"Release the slot in a defer statement directly after the code gets it.", OnRequest},
	{RuleStuckFlag, ModuleLeaks, SeverityError,
		"Busy flag that stays set after a failure",
		"The function sets a flag so that the operation runs only one time at once, and clears the flag at the end. A return after a failure does not clear it. All later calls then find that the operation still runs, and do nothing until the program starts again.",
		"Clear the flag in a defer statement directly after the code sets it.", OnRequest},
	{RuleClosedResult, ModuleLeaks, SeverityError,
		"Return of an object that a deferred call closes",
		"A deferred call runs before the caller gets the result. If it closes the file, the connection, or the body that the function returns, or from which the returned reader reads, the caller gets a closed object, and each operation on it fails.",
		"Remove the deferred call, close the object only if the function returns an error, and let the caller close it.", ByDefault},
	{RuleFreshErrorCompare, ModuleLeaks, SeverityError,
		"Comparison with a new error",
		"Each call of errors.New or fmt.Errorf makes an error that is different from all other errors, also from an error with the same text. A comparison with such a new error thus gives the same result for each error, and the code never handles the case.",
		"Declare the error as a package variable, return this variable, and compare with it.", ByDefault},
	{RuleRangeVariableChange, ModuleLeaks, SeverityError,
		"Change of a range variable without an effect",
		"A range loop sets its variables again for each iteration. If the code changes such a variable, and does not read it again in the same iteration, the change has no effect. For example, i++ does not skip the next element, and a new value for the element does not change the slice.",
		"Use a for loop with a counter, or assign to the element of the slice.", OnRequest},
	{RuleSwappedArguments, ModuleLeaks, SeverityError,
		"Arguments in the wrong order",
		"Functions such as strings.Split and strings.TrimPrefix expect the text first, and regexp.MatchString and time.Parse expect the pattern first. bcrypt.CompareHashAndPassword expects the hash first, and strconv.ParseInt expects the base before the number of bits. The two arguments have the same type, so the compiler does not find a wrong order. The call then gives the constant back, never matches, or always fails.",
		"Exchange the two arguments.", ByDefault},
	{RuleChainedContext, ModuleLeaks, SeverityError,
		"Context that comes from the context of the last iteration",
		"Each iteration of the loop makes a context with a time limit or a cancel function, and assigns it to the variable that has the parent context. The next iteration thus gets a child of this context. When the first context ends, because of its time limit or its cancel function, all later contexts end too, and each later call fails at once.",
		"Use a different variable for the context of the iteration, for example with := in the loop.", OnRequest},
	{RuleUnhashedData, ModuleLeaks, SeverityError,
		"Data that the hash does not contain",
		"The method Sum of a hash does not hash its argument. It appends the hash of the data that Write got to the argument. Here no code calls Write, so the result is the argument itself, and then the hash of no data. The hash part is thus the same for all inputs, and the data is readable in the result. A check that compares only this part accepts each input.",
		"Call Write with the data and then Sum(nil), or use a function such as sha256.Sum256.", ByDefault},
	{RuleUselessRecover, ModuleLeaks, SeverityError,
		"A recover that never stops a panic",
		"The function recover stops a panic only if a deferred function calls it directly. It gives nil if the defer statement runs recover itself, as in defer recover() in a function that is not deferred, if a deferred function calls a helper that calls recover, or if the code does not defer the function at all. The panic then continues and ends the program.",
		"Defer the function that calls recover, as in defer handlePanic().", ByDefault},
	{RuleUnparsedFlag, ModuleLeaks, SeverityError,
		"A flag that always has its default value",
		"The functions of the package flag give a pointer, and flag.Parse stores the values from the command line behind it. Here the code reads the value before flag.Parse, for example because it dereferences the result directly, as in *flag.Int(...). It always gets the default value, and the option on the command line has no effect.",
		"Keep the pointer, and read the value after flag.Parse.", ByDefault},
	{RuleEndlessMarshal, ModuleLeaks, SeverityError,
		"A method that calls itself without end",
		"An encoder calls the method of a type, such as MarshalJSON, if the type has one. Here this method gives its own receiver, or a structure that embeds the receiver, back to the encoder. The encoder then calls the same method again, and the program ends with a stack overflow, which recover cannot stop.",
		"Convert the receiver to a type without methods, as in type plain T; json.Marshal(plain(t)).", ByDefault},
	{RuleLostBuffer, ModuleLeaks, SeverityError,
		"A buffered reader that loses data",
		"A bufio.Reader or bufio.Scanner reads as much data as it can get, and keeps the part that the code does not use yet. Here a loop makes a new one for each read of the same stream. The data in the buffer of the old one is then lost, so the program misses lines if they arrive together.",
		"Make the reader one time, before the loop.", OnRequest},
	{RuleImpossibleNotFound, ModuleLeaks, SeverityError,
		"A check for a missing entry that never finds one",
		"Some functions report a missing entry with a special error, such as sql.ErrNoRows, and others give an empty result instead. Here the code compares the error of a function of the second kind, such as Query, with the special error. The comparison always has the same result, so the code for a missing entry never runs, and the program continues as if the entry exists.",
		"Examine the result instead, for example whether rows.Next gives false, or use a function such as QueryRow.", ByDefault},
	{RuleSQLCount, ModuleLeaks, SeverityError,
		"An SQL statement with a wrong number of values",
		"An SQL statement needs one argument for each placeholder, one value for each column that an INSERT statement names, and Scan needs one variable for each column of the result. Here the numbers are different, so the call gives an error or a wrong result. The compiler cannot find this, because the statement is only a text.",
		"Give one value for each placeholder and column, and one variable to Scan for each column of the result.", ByDefault},
	{RuleShellSyntax, ModuleLeaks, SeverityError,
		"A text for a shell, in a call without a shell",
		"A shell replaces ~ and $HOME with the home directory, and connects programs with operators such as | and >. The packages os and os/exec do not use a shell. They use the text without a change, so the code looks for a directory with the name ~, or gives the operator to the program as an argument.",
		"Use os.UserHomeDir for the home directory. For a pipe, connect the commands with StdoutPipe, or run the text with sh -c if no part of it comes from a user.", ByDefault},
	{RuleJoinedURL, ModuleLeaks, SeverityError,
		"A URL that loses a slash",
		"The functions path.Join and filepath.Join make a path simple: they replace two slashes with one. The text https://example.com then becomes https:/example.com, which is a URL without a host, so a request with it fails.",
		"Use url.JoinPath, or join only the path of the URL.", ByDefault},
	{RuleUselessCount, ModuleLeaks, SeverityError,
		"A limit that makes a call useless",
		"The last argument of strings.SplitN is the largest number of elements in the result, and the last argument of strings.Replace is the largest number of replacements. With the limit of this call, SplitN never divides the text, Replace changes nothing, or FindAll of a regular expression finds nothing.",
		"Use SplitN with 2 for one separator, and -1 to replace all.", ByDefault},
	{RuleLocalTimeAsUTC, ModuleLeaks, SeverityError,
		"A local time used as a time in UTC",
		"The letter Z at the end of a time says that the time is in UTC. In a layout, a Z without 07:00 is only a letter, and Format does not change the time. The functions time.Now and time.Unix give a local time, so the text is wrong by the offset of the time zone of the computer. The function time.Parse also reads a text without a time zone as UTC; use time.ParseInLocation for a local time.",
		"Call UTC before Format, or use a layout with Z07:00, such as time.RFC3339. To read a local time, use time.ParseInLocation.", ByDefault},
	{RuleRefusedCommand, ModuleLeaks, SeverityError,
		"A command that os/exec always refuses",
		`An exec.Cmd can run only once: a second call of Run, Start, Output, or CombinedOutput gives the error "exec: already started", also after a failure. Output sets Stdout itself, and CombinedOutput also sets Stderr, so they give an error if the code already set it.`,
		"Make a new command for each run. If the code sets Stdout or Stderr, use Run in place of Output or CombinedOutput.", OnRequest},
	{RuleWriteToReadOnlyFile, ModuleLeaks, SeverityError,
		"A write to a file that is open only for reading",
		`The function os.Open opens a file only for reading. The function os.OpenFile does the same if its flags do not have os.O_WRONLY or os.O_RDWR: os.O_APPEND and os.O_CREATE do not permit a write. Each write then fails, for example with the error "bad file descriptor".`,
		"Add os.O_WRONLY to the flags.", ByDefault},
	{RuleWrongLetterCase, ModuleLeaks, SeverityError,
		"A text that never matches because of its letter case",
		"The result of strings.ToLower has no upper-case letters, so it is never equal to a text such as Admin, and never contains it. In the same way, the keys of http.Header have the canonical form X-Request-Id, and the keys of the metadata of gRPC have lower-case letters. A lookup with a different letter case finds nothing.",
		"Change the letter case of the constant, or use the method Get.", ByDefault},
	{RuleUntrimmedLine, ModuleLeaks, SeverityError,
		"A line that the code uses with its newline",
		`The text from ReadString has the delimiter at its end. Thus a line from ReadString('\n') is not equal to a text without a newline, strconv.Atoi always refuses it, and os.Open does not find the file.`,
		"Remove the newline with strings.TrimSpace first, or use a bufio.Scanner, whose lines have no newline.", OnRequest},
	{RuleRecursiveGlob, ModuleLeaks, SeverityError,
		"A pattern with ** that does not search all folders",
		"The patterns of filepath.Glob, filepath.Match, path.Match, and fs.Glob have no element for all levels of folders. Two stars have the same meaning as one star, so the pattern matches only one level: src/**/*.go finds src/a/b.go, but not src/b.go or src/a/b/c.go.",
		"Use filepath.WalkDir, or a package that supports two stars.", OnRequest},
	{RuleErrorAsJSON, ModuleLeaks, SeverityError,
		"An error value in JSON loses its message",
		"The encoding/json package writes only the exported fields of a value. The errors of errors.New and fmt.Errorf have no exported fields, so their JSON is {}. The client then sees that a failure occurred, but not which one.",
		"Write err.Error() instead.", ByDefault},
	{RuleIgnoredTagOption, ModuleLeaks, SeverityError,
		"A struct tag with an option that has no effect",
		"The encoder compares each option of a struct tag exactly. A space before the option, or a letter that is wrong, makes a different option, which the encoder ignores. Without the comma, the option becomes a part of the name.",
		`Write the tag without spaces, as in json:"name,omitempty".`, ByDefault},
	{RuleNoContentBody, ModuleLeaks, SeverityError,
		"A body with a status that permits no body",
		"A response with the status 204 (No Content) or 304 (Not Modified) has no body. The package net/http refuses to write it, and frameworks such as gin remove it without an error.",
		"Use the status 200, or remove the body.", ByDefault},
	{RuleMixedTimeUnits, ModuleLeaks, SeverityError,
		"Two times with different units",
		"The methods Unix, UnixMilli, UnixMicro, and UnixNano give numbers with different units, and a time.Duration is a number of nanoseconds. A sum or a comparison of two numbers with different units is wrong. The age of a cookie, MaxAge, is a number of seconds.",
		"Convert both numbers to one unit, or use the type time.Time and its methods.", ByDefault},
	{RuleWrongAddress, ModuleLeaks, SeverityError,
		"An address in a form that the call always refuses",
		"Each function needs one form of address. The function http.Get needs a URL with a scheme, such as http://localhost:8080. The functions net.Dial, net.Listen, and http.ListenAndServe need a host and a port without a scheme, such as localhost:8080 or :8080. The call always fails for a different form.",
		"Give http.Get a URL with a scheme, and give net.Dial, net.Listen, and http.ListenAndServe a host and a port without a scheme.", ByDefault},
	{RuleFatalInHandler, ModuleLeaks, SeverityError,
		"A request that can stop the complete server",
		"A function such as log.Fatal ends the process. In a request handler, a failure of one request then stops the server for all clients, and the deferred calls do not run.",
		"Send an error to the client and return instead.", ByDefault},
	{RuleEmptyJSON, ModuleLeaks, SeverityError,
		"JSON of a struct without exported fields",
		"The encoding/json package uses only the exported fields of a struct. If all fields start with a small letter, the result is always {}, and a decoder sets no field.",
		"Write the names of the fields with a capital letter, and give the JSON names in struct tags.", OnRequest},
	{RuleTargetWithoutPointer, ModuleLeaks, SeverityError,
		"A result variable without its address",
		"A function such as rows.Scan writes its results through pointers. If it gets a value, it cannot change the variable, and it always returns an error.",
		"Give the address of the variable, as in rows.Scan(&name).", OnRequest},
	{RuleReplyAfterBind, ModuleLeaks, SeverityError,
		"A reply with a different status after c.BindJSON of gin, which already sent the status 400",
		"If BindJSON, or a different Bind method of gin that does not start with Should, fails, it sends the status 400 and the headers. A later c.JSON(422, ...) can only add its body. The client gets the status 400, and the content type of the body is text/plain.",
		"Use the method that starts with ShouldBind, which sends nothing.", ByDefault},
	{RuleMiddlewareWithoutAbort, ModuleLeaks, SeverityError,
		"A middleware of gin that answers a request, but does not stop the next handlers",
		"A return statement does not stop the handlers after a middleware of gin. The middleware sends an error, such as the status 401, but gin then calls the next handlers. They do their work for a request without permission, and add their data to the response.",
		"Call c.AbortWithStatusJSON, or call c.Abort before the return statement.", ByDefault},
	{RuleWildcardCredentials, ModuleLeaks, SeverityWarning,
		"A CORS answer that allows each origin and also credentials",
		"The answer has the headers Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true. A browser refuses such an answer if the request has credentials, for example cookies. For other requests, the second header has no effect.",
		"Send the origin of the request if it is in a list of permitted origins, or remove the header for the credentials.", OnRequest},
	{RuleEarlyEnv, ModuleLeaks, SeverityError,
		"a package variable reads the environment before the program loads its file",
		"Go initializes the package variables before it runs main, but main or init loads the file with the values, such as .env. The variable keeps the empty value or the default value, so a key for tokens can be empty.",
		"Read the value after the load, for example in a function that main calls. For a .env file, the package that reads the value can import github.com/joho/godotenv/autoload instead.", ByDefault},
	{RuleTokenKey, ModuleLeaks, SeverityError,
		"The signing method of a token refuses this type of key",
		"Each signing method of the package jwt signs with a key of only one type, but the parameter has the type any, so the compiler reports nothing. For example, ES256 needs a *ecdsa.PrivateKey, and HS256 needs a []byte and not a string. The call always gives an error.",
		"Use a key of the type that the method needs, or select a different signing method. For a secret text, use an HS method and convert the text to []byte.", ByDefault},
	{RuleZeroField, ModuleLeaks, SeverityError,
		"gorm ignores this field, because it has a zero value",
		"gorm uses only the fields of a struct that are not false, 0, empty, or nil, so the update does not change the field, or the condition does not limit the result.",
		"Use a map or the name of the column, as in `Update(\"active\", false)` or `Where(\"active = ?\", false)`, or select the field with `Select`.", ByDefault},
	{RuleRequestInSQL, ModuleSecurity, SeverityError,
		"a client can change this SQL statement, because it contains a text of the request",
		"The database reads the text as a part of the statement. gorm also uses the first condition of First, Find, Take, and Delete as SQL, if it is a text and not a number. A client can then read, change, or delete each row.",
		"Give the text to the database as a parameter, as in `db.First(&user, \"id = ?\", id)`, or convert it to a number first.", ByDefault},
	{RuleRequestInPath, ModuleSecurity, SeverityError,
		"a client can leave this folder, because the path contains a text of the request",
		"The code adds a text of the request to the path of a folder. With a text such as ../../etc/passwd, a client can read, write, or remove a file in a different folder. filepath.Join does not prevent this.",
		"Open the file through `os.Root`, or examine the text with `filepath.IsLocal` first. If the text is only the name of a file, use `filepath.Base`.", ByDefault},
	{RuleCountAfterOffset, ModuleLeaks, SeverityError,
		"the count is wrong on each page after the first page",
		"The count runs with the OFFSET of the page. The database gives one row for a count, and the offset skips this row. The total is then 0 in gorm v2, and stays unchanged with an error in version 1.",
		"Call `Count` before `Offset` and `Limit`, or remove them first with `Offset(-1).Limit(-1)`.", ByDefault},
	{RuleRequestInCommand, ModuleSecurity, SeverityError,
		"a client can add a command to this shell command",
		"The command for the shell contains a text of a request. A client can send a text such as `; rm -rf ~` or `$(id)`, and the shell then runs a different command. Quotes around the text do not prevent this, because the text can contain a quote.",
		"Start the program without a shell, and give the text as an argument, as in `exec.Command(\"ping\", \"-c\", \"1\", \"--\", host)`.", ByDefault},
	{RuleRequestInRedirect, ModuleSecurity, SeverityError,
		"a client can select each website as the target of this redirect",
		"The code sends the browser to an address from the request. A person who sees a link to this server trusts it, but the link can go to a different website, for example a copy of the login page. An address that starts with // also goes to a different website.",
		"Parse the address with `url.Parse`, and refuse it if it has a scheme or a host. As an alternative, permit only known addresses.", OnRequest},
	{RuleConstantTokenKey, ModuleSecurity, SeverityError,
		"each person who can read the source code can make a valid token",
		"The code signs or examines a token or a session cookie with a key that is a constant. Each person who sees the source code or the program file knows this key, and can make a token for each user, also for an administrator.",
		"Read the key from the environment or from a store for secrets, and stop the program if the key is empty. Change the key, because the history of the repository still contains it.", ByDefault},
	{RuleTimingCompare, ModuleSecurity, SeverityError,
		"the time of this comparison tells an attacker a part of the correct signature",
		"The operator == and bytes.Equal stop at the first different byte. The time of the comparison thus depends on the number of correct bytes. An attacker who can send many requests can use this time to find a valid signature.",
		"Decode the signature from the request, and compare the bytes with `hmac.Equal`. Its time does not depend on the bytes of two signatures with the same length.", OnRequest},
	{RuleArchivePath, ModuleSecurity, SeverityError,
		"an archive can write a file outside of the target folder",
		"The name of a file in a zip or tar archive can contain ../ elements. filepath.Join does not refuse them, so an archive from a different person can replace each file that the program can write, for example a program or a key.",
		"Extract the files through `os.Root`, or refuse a name for which `filepath.IsLocal` gives false.", ByDefault},
	{RuleRequestInHTML, ModuleSecurity, SeverityError,
		"a client can add a script to this page",
		"The server writes a text of the request into an HTML page without a change. A link can thus contain a script, and the browser of the person who opens the link runs it with the cookies of this server.",
		"Write the page with the package `html/template`, or use `html.EscapeString` for the text.", OnRequest},
	{RulePlainPassword, ModuleSecurity, SeverityError,
		"the database contains the passwords without a hash",
		"The code accepts a password only if the stored password is equal to the text from the request. The database thus contains the password itself. Each person who can read the database, or a copy of it, then knows the passwords of all users.",
		"Store a hash from `bcrypt.GenerateFromPassword`. Find the user by name, and then use `bcrypt.CompareHashAndPassword`.", ByDefault},
	{RuleWeakPasswordHash, ModuleSecurity, SeverityError,
		"a fast hash does not protect the passwords in the database",
		"The code stores a password with a hash such as MD5 or SHA-256, or compares it with such a hash. These functions are fast on purpose. If an attacker gets a copy of the database, a normal computer can try billions of passwords in a second, and finds most of them.",
		"Use `bcrypt.GenerateFromPassword` and `bcrypt.CompareHashAndPassword`, or argon2. Change the hash of each user at the next login.", ByDefault},
	{RulePredictableSecret, ModuleSecurity, SeverityError,
		"an attacker can guess this secret",
		"The function makes a secret from the numbers of math/rand, and the package selects the seed, normally from the time. Each number follows from the seed. An attacker who knows approximately when the server started, or who sees some results, can calculate the other results.",
		"Use crypto/rand, for example `rand.Text` of Go 1.24, or `rand.Read` and `hex.EncodeToString`.", OnRequest},
	{RuleReflectedOrigin, ModuleSecurity, SeverityError,
		"each website can use the session of a user of this server",
		"The answer allows the origin that the request contains, and permits credentials. A browser then lets each website send requests with the cookies of the user, and read the answers. The website can thus do all that the user can do.",
		"Compare the origin with a list of the permitted origins, or do not permit credentials.", OnRequest},
	{RuleNoneCookie, ModuleSecurity, SeverityError,
		"a browser discards the cookie",
		"A cookie has SameSite=None, but it does not have the attribute Secure. A browser discards such a cookie, so the server never gets it back.",
		"Set the attribute Secure, or use SameSite=Lax if other sites do not need the cookie.", ByDefault},
	{RuleWrongTokenTime, ModuleSecurity, SeverityError,
		"the end of a token has a wrong unit or type",
		"The end of a JSON web token is a number of seconds since 1970. A number of milliseconds or nanoseconds is a time after thousands of years, so the token is valid practically forever. The packages for tokens ignore or refuse a time.Time.",
		"Use time.Now().Add(d).Unix().", ByDefault},
	{RuleConstantIV, ModuleSecurity, SeverityError,
		"each message has the same initialization vector",
		"The initialization vector or the nonce of an encryption is a constant. Equal messages then give equal encrypted data. With the modes GCM, CTR, CFB, and OFB, an attacker who has two messages can find parts of their text, and with GCM the attacker can also make valid messages.",
		"Make a new value with crypto/rand for each message, and store it before the encrypted data.", OnRequest},
	{RuleOutsideTransaction, ModuleLeaks, SeverityError,
		"Write that is not a part of the open transaction",
		"The code starts a transaction, and then writes through the database itself. The write uses a different connection. It stays if the transaction rolls back, and other code sees it before the commit. It can also wait forever: for a lock that the transaction has, or for a connection if the transaction has the last one of the pool.",
		"Do the write with the transaction.", ByDefault},
	{RuleDeferInLoop, ModuleLeaks, SeverityWarning,
		"defer statement inside an unbounded loop leaks resources until function returns",
		"Deferred calls run when the enclosing function returns, not at the end of each loop iteration. In an unbounded loop, each iteration accumulates another deferred call on the stack.",
		"Move the loop body into a helper function or release the resource explicitly.", ByDefault},
}

// LookupRule returns the description of a rule.
func LookupRule(id string) (RuleInfo, bool) {
	for _, r := range Rules {
		if r.ID == id {
			return r, true
		}
	}
	return RuleInfo{}, false
}

// OptInRules returns the identifiers of the rules that run only on request.
func OptInRules() []string {
	var out []string
	for _, r := range Rules {
		if r.Selection == OnRequest {
			out = append(out, r.ID)
		}
	}
	return out
}

// Kinds of an evidence step. A step without a kind gives context, such
// as the start of a goroutine.
const (
	// StepConflict is an operation that is part of the defect, such as
	// one of the two accesses of a data race.
	StepConflict = "conflict"
	// StepCall is a call on the way to the next step.
	StepCall = "call"
)

// EvidenceStep is one source location that explains a finding.
type EvidenceStep struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
	Label  string `json:"label"`          // e.g. "converted to uintptr", "GC safepoint: call to fmt.Sprintf"
	Kind   string `json:"kind,omitempty"` // one of the Step* constants, or empty
}

// TextEdit replaces the byte range [Start, End) in File with NewText.
type TextEdit struct {
	File    string `json:"file"`
	Start   int    `json:"start"`
	End     int    `json:"end"`
	NewText string `json:"new_text"`
}

// SuggestedFix is a mechanical source edit that resolves a finding.
type SuggestedFix struct {
	Message string     `json:"message"`
	Edits   []TextEdit `json:"edits"`
}

// Finding is the structured form of one diagnostic.
type Finding struct {
	ID       string `json:"id"`       // stable fingerprint for baselines
	Rule     string `json:"rule"`     // e.g. "unlocked-field-access", "uintptr-safepoint"
	Severity string `json:"severity"` // "error" | "warning"
	Message  string `json:"message"`
	// Title is a short form of Message for output that also shows the
	// evidence, such as "data race on total". It does not repeat the
	// positions that the evidence gives. It can be empty.
	Title   string `json:"title,omitempty"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Package string `json:"package"`
	Symbol  string `json:"symbol"` // enclosing function or struct.field
	// Struct is the struct type that a finding of the lock module is
	// about. Together with Package it names a LockMatrixReport.
	Struct   string         `json:"struct,omitempty"`
	Evidence []EvidenceStep `json:"evidence,omitempty"`
	Fixes    []SuggestedFix `json:"fixes,omitempty"`
	Impact
	// Pos is the position in the file set of the analysis pass that
	// made the finding. Only code in the same run can use it.
	Pos token.Pos `json:"-"`

	// Func is the full name of the declared function that has the defect.
	// The output does not show it.
	Func string `json:"func,omitempty"`
	// Claim is what the code of other packages can prove. It is nil after
	// the analysis of the whole program, and the output does not show it.
	Claim *Claim `json:"claim,omitempty"`
	// Repeats is the full name of a function that the program must run many times for
	// the defect. The finding is dropped if the whole program does not show this. The
	// output does not show it.
	Repeats string `json:"repeats,omitempty"`
}

// Claim states that code uses an object while other code changes it.
type Claim struct {
	Use     Access   `json:"use"`
	Changes []Access `json:"changes"` // one of them is sufficient
	// Writers names all the functions that change the data after its object is
	// complete. Changes holds only the changes that agree on a lock.
	Writers []string `json:"writers,omitempty"`
	// Ordered is true if the function of Use shows that a change possibly cannot
	// come at the same time: the function can wait before the use, for example.
	Ordered bool `json:"ordered,omitempty"`
	// Atomic is true if the changes are atomic operations. The author of such a
	// change expects that other goroutines use the data.
	Atomic bool `json:"atomic,omitempty"`
	// Needs tells to drop the finding if the whole program does not give this
	// evidence for the claim.
	Needs Need `json:"needs,omitempty"`
	// Private names a parameter of a function, as Func and Object.Param. The
	// use happens before the object that the function gets there can reach
	// another goroutine. If every call of the function in the program passes a
	// new object there, the use cannot race, and the finding is dropped.
	Private *Access `json:"private,omitempty"`
}

// NeedSupport marks a claim that its finding depends on, as for a rule with the
// selection IfSupported. It returns false if there is no claim: nothing can then
// support the finding.
func (c *Claim) NeedSupport() bool {
	if c == nil {
		return false
	}
	c.Needs = max(c.Needs, NeedsSupport)
	return true
}

// Need is the evidence that a claim needs from the whole program.
type Need int

const (
	NeedsNothing Need = iota
	// NeedsSupport: two separate runs of the program, such as a request and a
	// goroutine, make the use and one of the changes.
	NeedsSupport
	// NeedsProof: two such runs do this for the same object.
	NeedsProof
)

// Access is a use of an object by a function. The function has its full name,
// with the path of the package.
type Access struct {
	Func   string `json:"func"`
	Object Object `json:"object"`
}

// Object names an object in the frame of a function: a parameter or a package
// variable, and the fields that lead from there to the object.
type Object struct {
	Param  int    `json:"p,omitempty"`
	Global string `json:"g,omitempty"` // the package variable, or "" for a parameter
	Path   string `json:"f,omitempty"`
}

// Evidence is one step of an evidence chain before position resolution.
type Evidence struct {
	Pos   token.Pos
	Label string
	Kind  string // one of the Step* constants, or empty
}

// Emit reports a finding through the analysis pass and returns its
// structured form. The diagnostic carries the rule as its category and
// the evidence chain as related information, so every analysis driver
// can show them. The returned Finding has no ID and no Title.
func Emit(pass *analysis.Pass, rule string, pos token.Pos, symbol, message string, evidence []Evidence) Finding {
	return EmitWithFixes(pass, rule, pos, symbol, message, evidence, nil)
}

// EmitWithFixes reports a finding with optional suggested fixes.
func EmitWithFixes(pass *analysis.Pass, rule string, pos token.Pos, symbol, message string, evidence []Evidence, fixes []analysis.SuggestedFix) Finding {
	diag := analysis.Diagnostic{Pos: pos, Category: rule, Message: message, SuggestedFixes: fixes}
	p := pass.Fset.Position(pos)
	f := Finding{
		Rule:     rule,
		Severity: SeverityWarning,
		Message:  message,
		File:     p.Filename,
		Line:     p.Line,
		Column:   p.Column,
		Package:  pass.Pkg.Path(),
		Symbol:   symbol,
		Pos:      pos,
		Func:     declaredAt(pass, pos),
	}
	positions := []token.Pos{pos}
	for _, e := range evidence {
		if e.Pos.IsValid() {
			positions = append(positions, e.Pos)
		}
	}
	f.Impact = impactOf(pass, rule, positions)
	if info, ok := LookupRule(rule); ok {
		f.Severity = info.Severity
	}
	for _, e := range evidence {
		if !e.Pos.IsValid() {
			continue
		}
		diag.Related = append(diag.Related, analysis.RelatedInformation{Pos: e.Pos, Message: e.Label})
		ep := pass.Fset.Position(e.Pos)
		f.Evidence = append(f.Evidence, EvidenceStep{File: ep.Filename, Line: ep.Line, Column: ep.Column, Label: e.Label, Kind: e.Kind})
	}
	for _, fix := range fixes {
		sf := SuggestedFix{Message: fix.Message}
		valid := len(fix.TextEdits) > 0
		for _, te := range fix.TextEdits {
			if !te.Pos.IsValid() || !te.End.IsValid() {
				valid = false
				break
			}
			tf := pass.Fset.File(te.Pos)
			if tf == nil || pass.Fset.File(te.End) != tf {
				valid = false
				break
			}
			// Skip edits on cgo-generated cache files or //line-remapped files.
			if pass.Fset.Position(te.Pos).Filename != tf.Name() {
				valid = false
				break
			}
			start, end := tf.Offset(te.Pos), tf.Offset(te.End)
			if start < 0 || end < start {
				valid = false
				break
			}
			sf.Edits = append(sf.Edits, TextEdit{
				File:    tf.Name(),
				Start:   start,
				End:     end,
				NewText: string(te.NewText),
			})
		}
		if valid {
			f.Fixes = append(f.Fixes, sf)
		}
	}
	pass.Report(diag)
	return f
}

// declaredAt returns the full name of the declared function around pos, or "".
func declaredAt(pass *analysis.Pass, pos token.Pos) string {
	for _, file := range pass.Files {
		if pos < file.FileStart || file.FileEnd < pos {
			continue
		}
		for _, d := range file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Pos() <= pos && pos < fd.End() {
				if fn, ok := pass.TypesInfo.Defs[fd.Name].(*types.Func); ok {
					return fn.FullName()
				}
			}
		}
	}
	return ""
}

// Cell status values of a LockMatrixReport.
const (
	CellLock       = "lock"        // guard held exclusively
	CellRLock      = "rlock"       // guard held shared, for a read
	CellRLockWrite = "rlock-write" // write-under-rlock finding
	CellUnlocked   = "unlocked"    // access without the guard
	CellExempt     = "exempt"      // not counted: constructor, atomic, immutable, ...
	CellNone       = "none"        // the field has no inferred guard
)

// LockMatrixReport describes the locking of one struct type: for every
// field, each access and whether the inferred guard was held.
type LockMatrixReport struct {
	Package  string        `json:"package"`
	Struct   string        `json:"struct"`
	File     string        `json:"file"`
	Line     int           `json:"line"`
	Skipped  string        `json:"skipped,omitempty"` // reason why the struct has no inference
	Outliers int           `json:"outliers"`          // number of findings on this struct
	Methods  []string      `json:"methods"`           // every accessing function, sorted
	Fields   []MatrixField `json:"fields"`
}

// MatrixField is one row of the matrix.
type MatrixField struct {
	Name      string       `json:"name"`
	Type      string       `json:"type"`
	Guard     string       `json:"guard,omitempty"` // inferred guard, e.g. "Store.mu"
	Protected int          `json:"protected"`       // accesses that hold the guard
	Total     int          `json:"total"`           // accesses counted for the inference
	Cells     []MatrixCell `json:"cells"`
}

// MatrixCell is one access to a field.
type MatrixCell struct {
	Method string `json:"method"`
	Kind   string `json:"kind"`   // "read" | "write"
	Status string `json:"status"` // one of the Cell* constants
	Reason string `json:"reason,omitempty"`
	Held   string `json:"held,omitempty"` // locks held at the access
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}
