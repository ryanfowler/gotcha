package report

import (
	"slices"
	"strings"
)

// This file is the catalog of the rules. The flags, the output formats, the text
// of "gotcha explain", the UI, and the table in README.md all come from it. To add
// a rule, add its identifier and its entry here, and its check to the analyzer of
// its module. Then write the table again:
//
//	go test ./internal/report -run TestReadme -update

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
	RuleOpenWebSocket          = "websocket-from-any-site"
	RuleUnlimitedMessage       = "unlimited-message-length"
	RuleReusedRequestText      = "reused-request-text"
	RuleRequestStopsServer     = "request-stops-server"
	RuleLostQueryError         = "lost-query-error"
	RuleUnverifiedPayment      = "unverified-payment-event"
	RuleIgnoredRequest         = "ignored-request-error"
	RuleEmptyCode              = "empty-login-code"
	RulePlainCookie            = "unsigned-login-cookie"
	RuleHostInLink             = "host-in-secret-link"
	RuleNegativeAmount         = "negative-amount"
	RuleLostUpdate             = "lost-update"
	RuleLooseOr                = "loose-or"
	RuleKeptCondition          = "kept-condition"
	RuleRequestTokenInLog      = "request-token-in-log"
	RuleReadableCookie         = "readable-login-cookie"
	RuleConstantPassword       = "constant-login-password"
	RuleDefaultTokenKey        = "default-token-key"
	RuleIgnoredHashError       = "ignored-hash-error"
	RulePublicProfiler         = "public-profiler"
	RuleCodeInReply            = "one-time-code-in-reply"
	RuleTokenInLog             = "token-in-log"
	RulePasswordInLog          = "password-in-log"
	RuleTokenWithoutEnd        = "token-without-end"
	RuleServedEnvFile          = "served-env-file"
	RuleUncheckedToken         = "unchecked-token"
	RulePasswordInReply        = "password-in-reply"
	RuleRequestInURL           = "request-in-url"
	RuleRequestSetsRole        = "request-sets-role"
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

// Modules lists the modules in the order in which the documentation shows them.
var Modules = []string{ModuleLocks, ModuleRaces, ModuleUnsafe, ModuleLeaks, ModuleSecurity}

// Selection tells when a run reports the findings of a rule.
//
// A finding of a default run that is not a defect is a bug in gotcha.
type Selection int

const (
	// ByDefault: a default run, or a run of the module, reports all findings.
	ByDefault Selection = iota
	// IfSupported: such a run reports only the findings that the whole program
	// supports; see package claim. The name of the rule selects the other ones also.
	IfSupported
	// OnRequest: the rule runs only if the configuration names it. It finds
	// suspicious code and cannot tell if the code is correct.
	OnRequest
)

// RuleInfo describes one rule: how to select it, what it finds, and what a finding
// means. All texts are in the catalog Rules, and only there.
type RuleInfo struct {
	ID        string
	Module    string
	Severity  string
	Selection Selection
	// Summary is the title of the defect. It starts with a capital letter or a digit, and has
	// no period at the end.
	Summary string
	// Finds describes for the documentation which code the rule reports. It is
	// Markdown in one line, and can have an example.
	Finds string
	// Cause explains the defect. It is empty if Summary is sufficient.
	Cause string
	// Fix tells in a few words how to correct the code. The pretty output
	// shows it below each finding, without Cause.
	Fix string

	// Consequence, Trigger, and Assumes are the impact that the findings of the rule
	// have, unless the analyzer knows more about one of them; see Impact.
	Consequence string
	Trigger     string
	// Assumes tells what must be true for the defect. It is empty if the evidence of
	// a finding is sufficient.
	Assumes string
}

// Help returns the complete help text of the rule: the cause and the fix.
func (r RuleInfo) Help() string {
	return strings.TrimSpace(r.Cause + " " + r.Fix)
}

// Impact returns the impact that the findings of the rule have by default. It has
// no exposure: that depends on the code.
func (r RuleInfo) Impact() Impact {
	i := Impact{Confidence: ConfidenceProven, Consequence: r.Consequence, Trigger: r.Trigger}
	if r.Assumes != "" {
		i.Assume(r.Assumes)
	}
	return i
}

// LookupRule returns the description of a rule.
func LookupRule(id string) (RuleInfo, bool) {
	if i := ruleIndex(id); i >= 0 {
		return Rules[i], true
	}
	return RuleInfo{}, false
}

// ruleIndexes maps the identifier of each rule to its index in Rules.
var ruleIndexes = func() map[string]int {
	indexes := make(map[string]int, len(Rules))
	for i, r := range Rules {
		indexes[r.ID] = i
	}
	return indexes
}()

// ruleIndex returns the index of a rule in Rules, or -1.
func ruleIndex(id string) int {
	if i, ok := ruleIndexes[id]; ok {
		return i
	}
	return -1
}

// RulesOf returns the rules of a module.
func RulesOf(module string) []RuleInfo {
	return slices.DeleteFunc(slices.Clone(Rules), func(r RuleInfo) bool { return r.Module != module })
}

// RulesWith returns the identifiers of the rules that have the given selection.
func RulesWith(selection Selection) []string {
	var out []string
	for _, r := range Rules {
		if r.Selection == selection {
			out = append(out, r.ID)
		}
	}
	return out
}

// Texts that several rules share.
const (
	triggerTwoGoroutines = "Two goroutines run the marked code at the same time."
	triggerPath          = "The function takes the path that the evidence shows."
	assumesConcurrent    = "Another goroutine uses the same object at the same time."
	assumesReaders       = "More than one goroutine uses the read lock at the same time."
)

// Rules lists every rule that gotcha can report.
var Rules = []RuleInfo{
	{
		ID:          RuleUnlockedFieldAccess,
		Module:      ModuleLocks,
		Severity:    SeverityWarning,
		Summary:     "Struct field used without its mutex in a function that locks it",
		Finds:       `A field used without its mutex in a function that locks it (before acquiring or after releasing)`,
		Cause:       "The function uses this field without the mutex that it acquires or releases for the same field elsewhere in the function. Another goroutine can change the field concurrently.",
		Fix:         "Acquire the mutex before accessing the field, or copy the value while the mutex is held.",
		Consequence: ConsequenceWrong,
		Trigger:     "The marked access runs while another goroutine changes the field under the lock.",
		Assumes:     assumesConcurrent,
	},
	{
		ID:          RuleUnlockedOutlier,
		Module:      ModuleLocks,
		Severity:    SeverityWarning,
		Selection:   IfSupported,
		Summary:     "Struct field accessed without the mutex that most accesses hold",
		Finds:       `A field that is accessed without the mutex that most accesses hold, or after the function released the mutex that all writes hold`,
		Cause:       "Most accesses to this field, or all its writes, hold one mutex. This access does not. The code can be correct, for example if no other goroutine runs yet.",
		Fix:         "Hold the mutex here, or make the field safe to use without it.",
		Consequence: ConsequenceWrong,
		Trigger:     "The marked access runs while another goroutine changes the field under the lock.",
		Assumes:     assumesConcurrent,
	},
	{
		ID:          RuleProtectedData,
		Module:      ModuleLocks,
		Severity:    SeverityWarning,
		Selection:   IfSupported,
		Summary:     "Data used without the lock that protects it",
		Finds:       `Data that is used after the release of its lock, with a different lock held, or with no lock; a shared object that is changed in place while other code reads it`,
		Cause:       "Every write to this data holds one lock, and this access does not hold that lock. Or, this code changes an object that other code can read without the lock, because a function or an atomic variable gave it away. Or, a function replaces data that its goroutine of the last run can still read. Pass a value to a goroutine as a parameter. To give data away, make a copy under the lock. To change data that other code has, change a copy and store the copy.",
		Fix:         "Hold the lock for each use and each change of the data, pass a value to a goroutine as a parameter, or change a copy of the data and not the shared data.",
		Consequence: ConsequenceWrong,
		Trigger:     "The marked access runs while another goroutine changes the data.",
		Assumes:     assumesConcurrent,
	},
	{
		ID:          RuleMapAfterUnlock,
		Module:      ModuleLocks,
		Severity:    SeverityError,
		Summary:     "Map read under a lock, and then used after the release of the lock",
		Finds:       `A map that is read under a lock, and then used after the release of the lock while other code changes it`,
		Cause:       "An assignment of a map does not copy it. Other code changes the same map with the lock held, and the program stops with a fatal error if the two accesses run at the same time.",
		Fix:         "Use the map while the lock is held, or make a copy with maps.Clone under the lock.",
		Consequence: ConsequenceCrash,
		Trigger:     "The marked use of the map runs while another goroutine changes the map under the lock.",
		Assumes:     assumesConcurrent,
	},
	{
		ID:          RuleWriteUnderRLock,
		Module:      ModuleLocks,
		Severity:    SeverityError,
		Summary:     "Struct field written while only a read lock is held",
		Finds:       `A field that is written while only a read lock is held`,
		Cause:       "A read lock lets other readers run at the same time.",
		Fix:         "Take the write lock before you change the field.",
		Consequence: ConsequenceWrong,
		Trigger:     "Two goroutines hold the read lock at the same time, and one of them does the marked write.",
		Assumes:     assumesReaders,
	},
	{
		ID:          RuleUintptrSafepoint,
		Module:      ModuleUnsafe,
		Severity:    SeverityError,
		Summary:     "A uintptr from a Go pointer that is live across a GC safepoint",
		Finds:       "A `uintptr` from a Go pointer that is live across a garbage collector safepoint",
		Cause:       "The garbage collector does not treat a uintptr as a reference.",
		Fix:         "Convert to uintptr and back to unsafe.Pointer in one expression, or use unsafe.Add.",
		Consequence: ConsequenceCorruption,
		Trigger:     "The garbage collector runs, or the stack moves, between the two conversions.",
	},
	{
		ID:          RuleUnsafeAlign,
		Module:      ModuleUnsafe,
		Severity:    SeverityWarning,
		Summary:     "Cast of an unsafe.Pointer that accesses memory after an object, or misaligns a pointer",
		Finds:       `A pointer cast that accesses memory after an object, or misaligns a pointer`,
		Cause:       "The object is too small, or not aligned, for the target type.",
		Fix:         "Make the object with the target type, or use encoding/binary to read and write its bytes.",
		Consequence: ConsequenceCorruption,
		Trigger:     "The program runs the marked conversion and uses the pointer.",
	},
	{
		ID:          RuleAtomicAlign32,
		Module:      ModuleUnsafe,
		Severity:    SeverityWarning,
		Summary:     "64-bit atomic operation on a field that is not 64-bit aligned on 32-bit platforms",
		Finds:       `A 64-bit atomic operation on a field that is misaligned on 32-bit platforms`,
		Fix:         "Move the field to the start of the struct, or use atomic.Int64 or atomic.Uint64.",
		Consequence: ConsequenceCrash,
		Trigger:     "The program does the marked operation on a 32-bit platform.",
		Assumes:     "The program runs on a 32-bit platform.",
	},
	{
		ID:          RuleReadonlyMutation,
		Module:      ModuleUnsafe,
		Severity:    SeverityError,
		Summary:     "Write to a byte slice that aliases a string",
		Finds:       `A write to a byte slice that aliases a string`,
		Cause:       "String memory is immutable.",
		Fix:         "Copy the string to a new byte slice before you change it.",
		Consequence: ConsequenceCrash,
		Trigger:     triggerPath,
	},
	{
		ID:          RuleLegacyHeader,
		Module:      ModuleUnsafe,
		Severity:    SeverityWarning,
		Summary:     "Slice or string made from a reflect.SliceHeader or reflect.StringHeader variable",
		Finds:       "A slice or string that is made from a `reflect.SliceHeader` or `reflect.StringHeader` variable",
		Cause:       "The header holds the address as a uintptr, which does not keep the data alive.",
		Fix:         "Use unsafe.Slice or unsafe.String.",
		Consequence: ConsequenceCorruption,
		Trigger:     "The garbage collector frees the data while only the header refers to it.",
	},
	{
		ID:          RuleCgoNestedPtr,
		Module:      ModuleUnsafe,
		Severity:    SeverityError,
		Summary:     "Go memory that contains Go pointers is passed to C",
		Finds:       `Go memory that contains Go pointers and is passed to C`,
		Cause:       "The cgo rules forbid this.",
		Fix:         "Copy the data to C memory, or pass a runtime/cgo.Handle.",
		Consequence: ConsequenceCrash,
		Trigger:     "The program does the marked call to C.",
	},
	{
		ID:          RuleGoroutineRace,
		Module:      ModuleRaces,
		Severity:    SeverityError,
		Summary:     "Variable shared between goroutines without synchronization",
		Finds:       "A variable that goroutines share without synchronization. Also two goroutines that write at the same time to a websocket connection (`gorilla/websocket` and `fasthttp/websocket`), to a gRPC stream, or to an `http.ResponseWriter`, which permit only one writer. For the first two, the same is true for readers",
		Cause:       "Two goroutines can use this variable at the same time, and one of them writes it.",
		Fix:         "Hold one mutex for both accesses, send the value on a channel, or wait for the goroutine before the next access.",
		Consequence: ConsequenceWrong,
		Trigger:     triggerTwoGoroutines,
	},
	{
		ID:          RuleRequestRace,
		Module:      ModuleRaces,
		Severity:    SeverityError,
		Summary:     "Data of a server that changes without a lock while requests use it",
		Finds:       `Data of a server that requests, or a goroutine in the background, change without a lock while other requests use it`,
		Cause:       "A server runs its handlers at the same time, and at the same time as the goroutines in the background. They use the same object.",
		Fix:         "Hold one mutex for each access to the data, or keep the data in the request.",
		Consequence: ConsequenceWrong,
		Trigger:     "Two requests run the marked code at the same time.",
	},
	{
		ID:          RuleLazyInitRace,
		Module:      ModuleRaces,
		Severity:    SeverityWarning,
		Selection:   OnRequest,
		Summary:     "Value that the first request sets without a lock",
		Finds:       `Data of a server that the first request sets without a lock. The code is correct if other code always sets the data before the first request`,
		Cause:       "Two requests can find that the value is not set, and both set it.",
		Fix:         "Set the value before the server starts, or use sync.Once.",
		Consequence: ConsequenceWrong,
		Trigger:     "Two requests run the marked code at the same time.",
		Assumes:     "No code sets the value before the first request.",
	},
	{
		ID:          RuleCloseRace,
		Module:      ModuleRaces,
		Severity:    SeverityError,
		Summary:     "Channel closed while another goroutine can send on it or close it",
		Finds:       `A channel that is closed while another goroutine can send on it or close it`,
		Cause:       "A send on a closed channel panics, and so does a second close.",
		Fix:         "Close the channel in the goroutine that sends, or wait for all the senders first.",
		Consequence: ConsequenceCrash,
		Trigger:     "One goroutine closes the channel before another goroutine sends on it or closes it.",
	},
	{
		ID:          RuleDoubleClose,
		Module:      ModuleRaces,
		Severity:    SeverityError,
		Summary:     "Channel closed more than once on the same execution path",
		Finds:       `A channel that is closed more than once on the same execution path`,
		Cause:       "Closing a channel that has already been closed panics.",
		Fix:         "Remove the duplicate close, or avoid combining an explicit close with a deferred close on the same path.",
		Consequence: ConsequenceCrash,
		Trigger:     triggerPath,
	},
	{
		ID:          RuleSendAfterClose,
		Module:      ModuleRaces,
		Severity:    SeverityError,
		Summary:     "Send on a channel after it was already closed on the same execution path",
		Finds:       `A send on a channel after it was already closed on the same execution path`,
		Cause:       "Sending on a closed channel panics.",
		Fix:         "Move the close after all sends, or stop sending once the channel is closed.",
		Consequence: ConsequenceCrash,
		Trigger:     triggerPath,
	},
	{
		ID:          RulePoolUseAfterPut,
		Module:      ModuleRaces,
		Severity:    SeverityError,
		Summary:     "Object used or returned after being put back into a sync.Pool",
		Finds:       "An object used or returned after being put back into a `sync.Pool`",
		Cause:       "Once an object is passed to sync.Pool.Put, another goroutine can obtain and modify it immediately.",
		Fix:         "Copy any needed data before calling Put, and do not return a pooled object or slice backed by it when Put is deferred.",
		Consequence: ConsequenceCorruption,
		Trigger:     "Another goroutine gets the object from the pool before the marked use.",
	},
	{
		ID:          RulePoolAfterFailure,
		Module:      ModuleRaces,
		Severity:    SeverityWarning,
		Selection:   OnRequest,
		Summary:     "Request body put back into a pool after the HTTP request failed",
		Finds:       `A buffer that goes back to a pool after an HTTP request that uses it as the body failed`,
		Cause:       "If a request fails, the HTTP transport can still read the request body in another goroutine after the call returns. Other code can then get the buffer from the pool and change it at the same time. The code can be correct if the transport does not read the body after an error.",
		Fix:         "Put the buffer back only if the request succeeded, or give the request a copy.",
		Consequence: ConsequenceWrong,
		Trigger:     "The request fails while the transport reads the body, and other code gets the buffer from the pool.",
		Assumes:     "The transport can read the body after the call returns, as the transport of net/http can.",
	},
	{
		ID:          RuleWriteAfterCopy,
		Module:      ModuleRaces,
		Severity:    SeverityWarning,
		Selection:   OnRequest,
		Summary:     "Write through a shallow copy that changes the original object",
		Finds:       `A write through a copy of a struct that changes an object of the original`,
		Cause:       "A copy of a struct shares the objects behind its pointers, maps, and slices with the original. If other goroutines use the original, this write is a data race. The code can be correct if no other goroutine uses the original at the same time.",
		Fix:         "Copy the object behind the reference before you change it.",
		Consequence: ConsequenceWrong,
		Trigger:     "Another goroutine reads the original object while this function changes it.",
		Assumes:     "Other goroutines can use the original object.",
	},
	{
		ID:          RulePackageAppend,
		Module:      ModuleRaces,
		Severity:    SeverityWarning,
		Selection:   OnRequest,
		Summary:     "Append to the slice of a package variable without an assignment to it",
		Finds:       `An append that can write to the array of a package variable`,
		Cause:       "If the slice in a package variable has spare capacity, append writes to its array. Two calls at the same time then write to the same elements. The code can be correct if the slice has no spare capacity, or if only one goroutine calls the function.",
		Fix:         "Clip the slice with slices.Clip, or copy it, before you append.",
		Consequence: ConsequenceCorruption,
		Trigger:     "Two goroutines call the function at the same time.",
		Assumes:     "The slice in the package variable has spare capacity, and the function can run in two goroutines at the same time.",
	},
	{
		ID:          RuleMixedAtomic,
		Module:      ModuleRaces,
		Severity:    SeverityWarning,
		Selection:   IfSupported,
		Summary:     "Struct field accessed both with and without sync/atomic",
		Finds:       "A field that is accessed both with and without `sync/atomic`",
		Cause:       "An atomic access does not protect against a plain access at the same time. The code can be correct if the plain access cannot run at the same time as another goroutine.",
		Fix:         "Use sync/atomic for every access, or give the field a type of sync/atomic, such as atomic.Int64.",
		Consequence: ConsequenceWrong,
		Trigger:     "The plain access runs while another goroutine does an atomic access.",
		Assumes:     assumesConcurrent,
	},
	{
		ID:          RuleTestEnd,
		Module:      ModuleRaces,
		Severity:    SeverityWarning,
		Summary:     "Goroutine can use a test after the test ends",
		Finds:       `A goroutine that can use a test after the test ends`,
		Cause:       "A call such as t.Log panics after the test ends, and the panic can stop another test.",
		Fix:         "Wait for the goroutine before the test returns.",
		Consequence: ConsequenceCrash,
		Trigger:     "The test returns before the goroutine does the marked call.",
	},
	{
		ID:          RuleTestFatal,
		Module:      ModuleRaces,
		Severity:    SeverityError,
		Summary:     "Goroutine calls Fatal, FailNow, or Skip on a test",
		Finds:       "A goroutine that calls `Fatal`, `FailNow`, or `Skip` on a test",
		Cause:       "Fatal, Fatalf, FailNow, Skip, Skipf, and SkipNow call runtime.Goexit and must only be called from the goroutine running the test or benchmark.",
		Fix:         "Report the error with t.Error or send it back to the test goroutine on a channel.",
		Consequence: ConsequenceWrong,
		Trigger:     "The goroutine does the marked call: only the goroutine stops, and the test continues.",
	},
	{
		ID:          RuleSelfDeadlock,
		Module:      ModuleLocks,
		Severity:    SeverityError,
		Summary:     "Mutex acquired while already held by the same goroutine",
		Finds:       "A mutex acquired while already held by the same goroutine, also in the next iteration of a loop, or a recursive `sync.Once.Do` call",
		Cause:       "sync.Mutex and sync.RWMutex are not reentrant, and upgrading an RLock to Lock or calling RLock recursively can deadlock.",
		Fix:         "Release the lock first, or split the locked logic into an internal helper.",
		Consequence: ConsequenceDeadlock,
		Trigger:     triggerPath,
	},
	{
		ID:          RuleLockOrder,
		Module:      ModuleLocks,
		Severity:    SeverityWarning,
		Selection:   OnRequest,
		Summary:     "Two mutexes are acquired in opposite orders",
		Finds:       `Two mutexes acquired in opposite orders`,
		Cause:       "Acquiring two mutexes in opposite orders in different code paths can cause an AB/BA deadlock. The code can be correct if the two paths cannot run at the same time.",
		Fix:         "Establish a consistent lock acquisition order.",
		Consequence: ConsequenceDeadlock,
		Trigger:     "Each of two goroutines holds one of the locks and waits for the other.",
		Assumes:     "The two paths can run at the same time, for the same two locks.",
	},
	{
		ID:          RuleWaitWithLock,
		Module:      ModuleLocks,
		Severity:    SeverityError,
		Summary:     "Wait for a goroutine while holding a mutex that the goroutine needs",
		Finds:       `A wait for a goroutine while holding a mutex that the goroutine needs`,
		Cause:       "The function holds the mutex until the goroutine ends, and the goroutine cannot end before it gets the mutex.",
		Fix:         "Release the mutex before the wait.",
		Consequence: ConsequenceDeadlock,
		Trigger:     "The function waits while the goroutine tries to take the mutex.",
		Assumes:     "The goroutine is still running at the wait and can reach the marked place.",
	},
	{
		ID:          RuleLostMapEntry,
		Module:      ModuleLocks,
		Severity:    SeverityWarning,
		Selection:   OnRequest,
		Summary:     "New map entry can replace the entry that another goroutine made",
		Finds:       `A new map entry that can replace the entry of another goroutine, because the function released the lock after it found no entry. The changes to the first entry are then lost`,
		Cause:       "The function finds no entry for a key, releases the lock, and then stores a new entry. Two goroutines can do this at the same time. The second store replaces the first entry, and the changes to the first entry are lost. The code can be correct if two goroutines never use the same key.",
		Fix:         "Look for the key again after you take the lock for the store, or hold one lock for the lookup and the store. For a sync.Map, use LoadOrStore.",
		Consequence: ConsequenceWrong,
		Trigger:     "Two goroutines look for the same key at the same time, and the map has no entry for it.",
		Assumes:     "Two goroutines can use the same key at the same time.",
	},
	{
		ID:          RuleConnWrite,
		Module:      ModuleLocks,
		Severity:    SeverityWarning,
		Selection:   OnRequest,
		Summary:     "Write to a connection without the mutex that other writes hold",
		Finds:       "A write to a WebSocket connection, a gRPC stream, or an `http.ResponseWriter` without the mutex that other writes hold",
		Cause:       "Only one goroutine at a time can write to a connection of gorilla/websocket, to a gRPC stream, or to an http.ResponseWriter. Two writes at the same time cause a panic or damaged data. The code can be correct if the write occurs before other goroutines get the connection.",
		Fix:         "Hold the mutex for each write, or let one goroutine do all writes.",
		Consequence: ConsequenceWrong,
		Trigger:     "Two goroutines write to the connection at the same time.",
		Assumes:     "The write without the mutex can run while a different goroutine writes.",
	},
	{
		ID:          RuleMismatchedUnlock,
		Module:      ModuleLocks,
		Severity:    SeverityError,
		Summary:     "Mutex released with the wrong unlock method",
		Finds:       "A mutex released with `Unlock` while held with `RLock`, or `RUnlock` while held with `Lock`",
		Cause:       "Calling Unlock on a mutex acquired with RLock, or RUnlock on a mutex acquired with Lock, causes a fatal runtime error.",
		Fix:         "Match Lock with Unlock and RLock with RUnlock.",
		Consequence: ConsequenceCrash,
		Trigger:     triggerPath,
	},
	{
		ID:          RuleDoubleUnlock,
		Module:      ModuleLocks,
		Severity:    SeverityError,
		Summary:     "Mutex released after it was already unlocked",
		Finds:       `A mutex released after it was already unlocked`,
		Cause:       "Unlocking a mutex that has already been released can cause a fatal runtime error.",
		Fix:         "Remove the duplicate unlock or avoid combining an explicit unlock with a deferred unlock on the same path.",
		Consequence: ConsequenceCrash,
		Trigger:     triggerPath,
	},
	{
		ID:          RuleMissingUnlock,
		Module:      ModuleLocks,
		Severity:    SeverityError,
		Summary:     "Mutex acquired in a function is not released on a return path",
		Finds:       `A mutex acquired in a function and not released on a return path`,
		Cause:       "Returning while a locally acquired mutex is still held leaves it locked permanently and deadlocks subsequent callers.",
		Fix:         "Release the mutex before returning, or use defer.",
		Consequence: ConsequenceDeadlock,
		Trigger:     "The function takes the marked return, and then code locks the mutex again.",
	},
	{
		ID:          RuleCondWaitUnlocked,
		Module:      ModuleLocks,
		Severity:    SeverityError,
		Summary:     "Call of sync.Cond.Wait without its associated mutex in the required mode",
		Finds:       "`sync.Cond.Wait` called without holding its associated mutex",
		Cause:       "sync.Cond.Wait atomically unlocks c.L when called and causes a fatal runtime error if c.L is not held (or is held with RLock instead of Lock).",
		Fix:         "Acquire c.L before calling Wait.",
		Consequence: ConsequenceCrash,
		Trigger:     triggerPath,
	},
	{
		ID:          RuleWGAddInGoroutine,
		Module:      ModuleRaces,
		Severity:    SeverityError,
		Summary:     "Call of sync.WaitGroup.Add inside a goroutine that Wait may outrun",
		Finds:       "A `sync.WaitGroup.Add` called inside a goroutine that `Wait` can outrun",
		Fix:         "Call wg.Add before the go statement (or use wg.Go) so that wg.Wait cannot return before the goroutine calls wg.Add.",
		Consequence: ConsequenceWrong,
		Trigger:     "Wait runs before the goroutine calls Add, and thus does not wait for the goroutine.",
	},
	{
		ID:          RuleWGAddAfterGo,
		Module:      ModuleRaces,
		Severity:    SeverityError,
		Summary:     "Call of sync.WaitGroup.Add after a go statement whose goroutine calls Done",
		Finds:       "A `sync.WaitGroup.Add` called after a `go` statement whose goroutine calls `Done`",
		Fix:         "Call wg.Add before the go statement (or use wg.Go) so that wg.Done cannot run before wg.Add and panic with a negative WaitGroup counter.",
		Consequence: ConsequenceCrash,
		Trigger:     "The goroutine calls Done before the marked Add.",
	},
	{
		ID:          RuleGoroutineLeak,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Goroutine blocks forever on a local channel",
		Finds:       `A goroutine that blocks forever on a local channel after its caller returns. It sends and no code receives, or it receives and no code sends or closes the channel`,
		Cause:       "The goroutine sends to or receives from a channel that only its caller uses, but the caller can return first (for example on a timeout or an error).",
		Fix:         "For a send, buffer the channel with capacity 1. For a receive, defer the close of the channel. Or select on ctx.Done() in the goroutine.",
		Consequence: ConsequenceLeak,
		Trigger:     "The function takes the marked return. Each such call leaves a goroutine.",
	},
	{
		ID:          RuleMissingSignal,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Goroutine can return without the signal that other code waits for",
		Finds:       "A goroutine that can return without the send, the close, or the `WaitGroup.Done` that other code waits for",
		Cause:       "One path of the goroutine sends a value, closes a channel, or calls WaitGroup.Done. Another path returns without it, and the code that waits then blocks forever.",
		Fix:         "Give the signal in a defer statement at the start of the goroutine.",
		Consequence: ConsequenceDeadlock,
		Trigger:     "The goroutine takes the marked return, and other code waits for its signal.",
		Assumes:     "The goroutine can take the marked return while the other code waits.",
	},
	{
		ID:          RuleShutdownWait,
		Module:      ModuleLeaks,
		Severity:    SeverityWarning,
		Summary:     "Shutdown does not wait for the active requests or for other work",
		Finds:       "A call of `Shutdown` that does not wait for the active requests or for other work: its context is already done, or the main function returns while a goroutine shuts down the `http.Server`",
		Cause:       "The method Shutdown of a server waits for the active requests until its context is done. The Shutdown methods of other objects, such as a trace provider, use the context in the same way. The context whose end started the shutdown is already done, and so is each child of it. If a goroutine calls Shutdown of an http.Server, the Serve method returns immediately. The program can then end before Shutdown is complete.",
		Fix:         "Give Shutdown a context that is not done yet, and let the main function wait until Shutdown returns.",
		Consequence: ConsequenceWrong,
		Trigger:     "The program stops while a request or other work is active. The work then ends before it is complete.",
		Assumes:     "The method Shutdown stops its work when its context is done, or when the program ends.",
	},
	{
		ID:          RuleRequestUse,
		Module:      ModuleLeaks,
		Severity:    SeverityWarning,
		Summary:     "Goroutine that uses a request after its handler can return",
		Finds:       `A goroutine that uses the context, the body, or the response of a request after the handler of the request can return`,
		Cause:       "A server ends a request when its handler returns. It then cancels the context of the request, closes the body, and uses the response, or the context object of the web framework, for other requests.",
		Fix:         "Read all the data before the go statement. Give the goroutine a context that does not end with the request, such as context.WithoutCancel(r.Context()). Or let the handler wait for the goroutine.",
		Consequence: ConsequenceWrong,
		Trigger:     "The handler returns before the goroutine comes to the marked code.",
		Assumes:     "The goroutine runs longer than the handler, and nobody expects that its work stops with the request.",
	},
	{
		ID:          RuleHTTPBodyLeak,
		Module:      ModuleLeaks,
		Severity:    SeverityWarning,
		Summary:     "HTTP response body is not closed on a return path",
		Finds:       "An `*http.Response.Body` that is not closed on a successful return path. Also the `Body` of an object that the code gets from S3. A helper function, also one of a different package, can send the request",
		Cause:       "An unclosed *http.Response.Body leaks connections, memory, and transport goroutines.",
		Fix:         "Call defer resp.Body.Close() immediately after checking err == nil.",
		Consequence: ConsequenceLeak,
		Trigger:     "The request succeeds, and the function takes the marked return. Each such call keeps one connection.",
		Assumes:     "The response has a body.",
	},
	{
		ID:          RuleResourceLeak,
		Module:      ModuleLeaks,
		Severity:    SeverityWarning,
		Summary:     "File, root, zip reader, network connection/listener, or database resource that is not closed on a return path",
		Finds:       "A file, root directory, zip reader, network/packet connection or listener, database connection, result set, statement, or transaction, also one of gorm, that is not closed on a return path. Also a connection, client, or cursor of common packages, such as gRPC, WebSocket, SSH, MongoDB, and MinIO, and a reader that an interface method, or a function of a different package, opens and returns with an error: `(io.ReadCloser, error)`. The function can also get each of these from a helper function, also one of a different package",
		Cause:       "A database connection, result set, statement, or transaction that is open keeps a connection of the database pool, and an open file, root, zip reader, or network connection/listener keeps a descriptor.",
		Fix:         "Release it on each path, also on the paths that return an error, for example with a defer statement after the error check.",
		Consequence: ConsequenceLeak,
		Trigger:     "The function gets the resource, and takes the marked return. Each such call keeps one open. The garbage collector can close a file later, but it does not close a database resource.",
	},
	{
		ID:          RuleEarlyUse,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Response or resource that the code uses before the error check",
		Finds:       "A use of a response, a connection, a result set, or a similar value before the error check, such as `defer resp.Body.Close()`, or with an error that the code ignores. Also a use, before the error check, of the result of a function that gives nil with each error. If the call fails, the value is nil, and the code panics",
		Cause:       "If the call fails, it gives nil and an error. The code uses the value before it examines the error, or ignores the error, for example in defer resp.Body.Close(). A method or a field of nil then causes a panic.",
		Fix:         "Move the use after the error check.",
		Consequence: ConsequenceCrash,
		Trigger:     "The call fails, for example because of an error in the network.",
		Assumes:     "The call gives nil if it fails.",
	},
	{
		ID:          RuleUseAfterError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Nil result of a call that the code uses after an error",
		Finds:       "A use of the nil result of a call after its error: the code logs the error and continues, or it handles only one error, such as `os.IsNotExist`",
		Cause:       "The code examines the error of a call, but continues after it. For example, it writes the error to a log and does not return, or it handles only os.IsNotExist. The result of the call is then nil, and a method or a field of nil causes a panic.",
		Fix:         "Return, or stop, if the error is not nil.",
		Consequence: ConsequenceCrash,
		Trigger:     "The call fails, for example because of an error in the network or a missing permission.",
		Assumes:     "The call gives nil if it fails.",
	},
	{
		ID:          RuleAfterCancel,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Response, result set, or stream that the code uses after the end of its context",
		Finds:       "A response, a result set, a transaction, or a stream that the code uses, or returns to its caller, after it cancels the context of the call, as in `defer cancel()`. The body of the response is then not readable",
		Cause:       "The body of a response, a result set, a transaction, or a stream works only while the context of its call is alive. The function cancels the context, often in a defer statement, and then uses the value or returns it. A read then fails with the error of the context. The code can appear to work if the data is small. The same occurs if the function starts a goroutine with the context, and then returns: call the cancel function in the goroutine.",
		Fix:         "Read all the data before the context ends, give the cancel function to the caller, or call it in the goroutine that uses the context.",
		Consequence: ConsequenceWrong,
		Trigger:     "The rest of the data is not in memory yet when the function cancels the context.",
		Assumes:     "The data is not completely in memory.",
	},
	{
		ID:          RuleEndedContext,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Call that gets a context that already ended",
		Finds:       "A call that gets a context that already ended, such as `server.Shutdown(ctx)` after `<-ctx.Done()`, or a query with the context of an errgroup after `Wait`. The call fails at once",
		Cause:       `The function knows that the context ended: it received from ctx.Done(), it called the cancel function, or it called Wait of the errgroup that owns the context. It then gives the same context to a call that needs it. The call fails at once with the error "context canceled". For example, Shutdown of an HTTP server then does not wait for the active requests.`,
		Fix:         "Make a new context for the call, for example with context.WithoutCancel and a timeout.",
		Consequence: ConsequenceWrong,
		Trigger:     "The function goes on after the end of the context.",
		Assumes:     "The call needs its context to do its work.",
	},
	{
		ID:          RuleReplyAfterError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Handler that continues after it sends an error",
		Finds:       "A handler that sends an error or a redirect, as with `http.Error`, and then continues and uses the response again, because a `return` statement is missing. It knows `net/http`, gin, and echo",
		Cause:       "http.Error and http.Redirect, and the methods of a gin or echo context, do not stop the handler. The handler sends an error or a redirect, and then continues, because a return statement is missing. It then uses the response again: the client gets the text of two responses with the status code of the first one. The handler also does its work for a request that it refused, for example for a user without permission.",
		Fix:         "Add a return statement after the error.",
		Consequence: ConsequenceWrong,
		Trigger:     "A request goes to the code that sends the error.",
		Assumes:     "The second response is a mistake.",
	},
	{
		ID:          RuleHeaderAfterReply,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Header or status code that the handler sets after it sent the response",
		Finds:       "A handler that sets a header, a cookie, or the status code after it sent the response, as with `w.Header().Set` after `w.WriteHeader`. The client does not get the value. It knows `net/http`, gin, and echo",
		Cause:       "The first write to the body of a response, and the method WriteHeader, send the status code and the headers. A header, a cookie, or a status code that the handler sets later has no effect: the client does not get it, and there is no error.",
		Fix:         "Set the headers first, then call WriteHeader, and then write the body.",
		Consequence: ConsequenceWrong,
		Trigger:     "A request goes to this code.",
		Assumes:     "The writer of the response does not keep the header and the body in a buffer.",
	},
	{
		ID:          RuleIterationError,
		Module:      ModuleLeaks,
		Severity:    SeverityWarning,
		Summary:     "Loop over a result set without a check of its error",
		Finds:       "A loop such as `for rows.Next()` without a check of `rows.Err()` after it. `Next` also gives `false` if the connection fails or the context ends, and the code then uses only a part of the result. It knows each iterator with the methods `Next` and `Err`, such as those of `database/sql`, pgx, MongoDB, and Redis. Also a `bufio.Scanner` that reads the output of a command or the body of a response, and stops at a line of more than 64 KB",
		Cause:       "The method Next of a result set gives false after the last row, and also if the connection fails, if the context ends, or if the data is not correct. The code does not call Err after the loop. It then uses a part of the rows as if it had all of them, and there is no sign of the failure. Such a failure can come from a timeout or a canceled request, so it is more frequent under load. A bufio.Scanner also stops at a line that is longer than its limit, 64 KB by default.",
		Fix:         "Examine the result of Err after the loop.",
		Consequence: ConsequenceWrong,
		Trigger:     "The connection fails, the context ends, or a line is too long, while the loop reads the data.",
		Assumes:     "The iterator can fail during the loop.",
	},
	{
		ID:          RuleCommitError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Commit of a transaction without a check of its error",
		Finds:       "A `Commit` of a transaction whose error the code ignores. If the commit fails, the changes are lost, and the program continues as if the database has them. It knows each transaction type with the methods `Commit` and `Rollback` or `Discard`, such as those of `database/sql`, pgx, bbolt, and badger, and also those of gorm and MongoDB",
		Cause:       "The changes of a transaction become permanent only if Commit succeeds. Commit fails if the connection is lost, if the context of the transaction ended, or if the database finds a conflict with a different transaction. The code ignores the error. It then continues as if the database has the changes, but the changes are lost.",
		Fix:         "Examine the error of Commit, and give it to the caller.",
		Consequence: ConsequenceWrong,
		Trigger:     "The commit fails, for example because of a lost connection or a conflict.",
		Assumes:     "The changes of the transaction are important.",
	},
	{
		ID:          RuleStaleError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Check of an old error after a call whose error the code ignores",
		Finds:       "A check of an error that is always `nil`, because the code examined it before or never assigns it, directly after a call whose error the code ignores, as in `json.Unmarshal(data, &v); if err != nil`. The code does not see the failure of the call",
		Cause:       "The code examines the same error two times. A different call runs between the two checks, and the code does not store its error in the variable. The second check is thus always false. If the call fails, the function continues with a result that is empty or not complete. A frequent cause is a missing assignment, or a new name for the variable of the error.",
		Fix:         "Assign the error of the call, and examine it.",
		Consequence: ConsequenceWrong,
		Trigger:     "The call before the check fails.",
		Assumes:     "The call can fail.",
	},
	{
		ID:          RuleNilError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Return of an error that is nil after a failure",
		Finds:       "A function that finds a failure and returns an `err` that is always `nil` there, as in `if resp.StatusCode != 200 { return nil, err }` after the check of `err`. The caller sees a success. The same is true for `if err != nil \\|\\| resp.StatusCode != 200 { return nil, err }`. The signs of a failure are a wrong status, a different error, a failed type assertion, or a call that logs an error",
		Cause:       "The function finds a failure, such as a wrong status of a response or a different error, and returns the variable of an earlier error. That error is always nil here, because the code examined it before. The caller thus sees a success with an empty result. It can then lose data, or panic because a pointer is nil.",
		Fix:         "Return a new error that describes the failure, or the error of the check.",
		Consequence: ConsequenceWrong,
		Trigger:     "The function finds the failure that this branch examines.",
		Assumes:     "The caller must know about the failure.",
	},
	{
		ID:          RuleNilUse,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Use of a nil error in the description of a failure",
		Finds:       "A failure that the code describes with an error that is `nil`, as in `if err != nil \\|\\| resp.StatusCode != 200 { http.Error(w, err.Error(), 502) }`, which panics for a wrong status. The rule also reports the verb `%w` of `fmt.Errorf`, and a log that gets the `nil` error and not the real one",
		Cause:       "The code finds a failure, and describes it with the variable of an earlier error. That error is nil here, because the code examined it before, or because the failure comes from a different condition of the same if statement. A call of Error then panics. A message from fmt.Errorf with the verb %w contains %!w(<nil>), and a log contains <nil>, so the cause of the failure is lost.",
		Fix:         "Use the error of the last check, or describe the failure without an error.",
		Consequence: ConsequenceWrong,
		Trigger:     "The function finds the failure that this branch examines.",
		Assumes:     "The text of the error is important.",
	},
	{
		ID:          RuleShadowedError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Return of an outer error variable that an inner one hides",
		Finds:       "A return of an error variable that is always nil, after a failure whose error stays in an inner variable with the same name, as in `_, err := f()` inside a loop",
		Cause:       "The statement := in an inner block declares a new variable, also if an outer variable has the same name. The call in the inner block fails, and its error stays in the inner variable. The return statement after the block returns the outer variable, which is always nil at this point. The caller sees a success.",
		Fix:         "Declare the other results before the call and use = in place of :=, or return the error in the inner block.",
		Consequence: ConsequenceWrong,
		Trigger:     "The call in the inner block fails.",
		Assumes:     "The function does not ignore the error on purpose.",
	},
	{
		ID:          RuleOnceError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Error of a sync.Once that only the first caller gets",
		Finds:       "A function that keeps the error of a `sync.Once` in a local variable, as in `once.Do(func() { shared, err = connect() })` and then `return shared, err`. If the first call fails, each later caller gets no value and no error. The rule reports a function that also returns a value that the closure sets, or that continues its work after the call",
		Cause:       "A sync.Once runs its function one time, also if the function fails. The closure stores its error in a local variable, so only the first caller gets it. Each later caller gets a nil error and continues, but the object is not ready, for example because a pointer is nil.",
		Fix:         "Store the error in a variable next to the sync.Once, or use sync.OnceValue or sync.OnceValues, which give the same result to each caller.",
		Consequence: ConsequenceWrong,
		Trigger:     "The first call fails, and other code calls the function again.",
		Assumes:     "The program calls the function again after a failure.",
	},
	{
		ID:          RuleUnflushedWriter,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Buffer that the code reads before its writer is complete",
		Finds:       "A buffer that the code reads before the writer that fills it is complete, for example because `Close` is deferred: `defer zw.Close()` and then `return buf.Bytes()`. The end of the data is missing. It knows the writers of the standard library that compress data, make archives and forms, or collect small writes, and similar packages",
		Cause:       "A writer that compresses data, makes an archive or a form, or collects small writes keeps the last part of the data until Close or Flush. The code reads the buffer before this call, so the data is not complete. A frequent cause is a deferred Close: it runs after the return statement reads the buffer.",
		Fix:         "Call Close or Flush, examine its error, and then read the buffer.",
		Consequence: ConsequenceWrong,
		Trigger:     "The function takes the path to the marked statement.",
		Assumes:     "The writer keeps a part of the data until Close or Flush.",
	},
	{
		ID:          RuleMissingTruncate,
		Module:      ModuleLeaks,
		Severity:    SeverityWarning,
		Summary:     "File that the code writes again without a truncation",
		Finds:       "A file that `os.OpenFile` opens with `O_CREATE` but without `O_TRUNC`, and that the function writes from its start. If the file exists and is longer, the end of the old content stays",
		Cause:       "os.OpenFile with O_CREATE and without O_TRUNC keeps the content of a file that exists. If the new content is shorter, the end of the old content stays after it. The result is, for example, a configuration that is not valid JSON, or a wrong process ID. The defect does not show in a test that starts with no file.",
		Fix:         "Add os.O_TRUNC, or use os.Create or os.WriteFile. Use O_EXCL if the file must be new.",
		Consequence: ConsequenceWrong,
		Trigger:     "The file exists, and its content is longer than the new content.",
		Assumes:     "The file can exist before the call.",
	},
	{
		ID:          RuleTransportPerCall,
		Module:      ModuleLeaks,
		Severity:    SeverityWarning,
		Summary:     "New http.Transport for each call of a function",
		Finds:       "A function that makes an `http.Transport` for its own requests, without a limit for the idle connections. Each call can leave an open connection and two goroutines. Use one client for all requests",
		Cause:       "An http.Transport keeps the connection of a request open for the next request. The zero value of IdleConnTimeout gives no limit for this time. If a function makes a transport for its own requests, no later request can use the connection. The connection, its file descriptor, and two goroutines stay until the server closes the connection. Also, each call makes a new connection and a new TLS handshake.",
		Fix:         "Make one client and use it for all requests. If this is not possible, set IdleConnTimeout or DisableKeepAlives, or call CloseIdleConnections.",
		Consequence: ConsequenceLeak,
		Trigger:     "The program calls the function many times, and the server keeps its connections open.",
		Assumes:     "The program calls the function more than one time.",
	},
	{
		ID:          RuleShortRead,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Read whose number of bytes the code ignores",
		Finds:       "A `Read` from a stream, such as a network connection, whose number of bytes the code ignores before it uses the buffer, as in `conn.Read(header)`. One call can fill only a part of the buffer. Use `io.ReadFull`",
		Cause:       "A stream, such as a network connection or the body of a response, gives its data in parts. One call of Read can fill only the start of the buffer, and only its first result tells how many bytes are new. The code ignores this number and uses the buffer, so the rest contains zeros or old data. The code usually works in a test, and fails with a slow network or with large data.",
		Fix:         "Use io.ReadFull to fill the buffer, or use only the first n bytes.",
		Consequence: ConsequenceWrong,
		Trigger:     "The stream gives only a part of the data at one time.",
		Assumes:     "The stream can give its data in parts.",
	},
	{
		ID:          RuleWaitBeforeRead,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Wait for a command before a goroutine has read all its output",
		Finds:       "A call of `Wait` or `Run` of an `exec.Cmd` while a goroutine can still read the output from `StdoutPipe` or `StderrPipe`. `Wait` closes the pipe, and the last part of the output is lost",
		Cause:       "The method Wait of an exec.Cmd closes the pipes of StdoutPipe and StderrPipe when the command ends. A goroutine that still reads such a pipe then gets an error, and the last part of the output is lost. This occurs only sometimes, and more often on a busy computer.",
		Fix:         "Wait for the end of the goroutine before you call Wait, or assign a writer to the fields Stdout and Stderr of the command.",
		Consequence: ConsequenceWrong,
		Trigger:     "The command ends while the pipe still contains output.",
		Assumes:     "The program needs all the output of the command.",
	},
	{
		ID:          RuleSpinAfterDone,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Loop that continues after the end of its context, or after the close of its channel",
		Finds:       "A loop that receives from `ctx.Done()`, or from a channel with a name such as `stopCh`, in a `select` statement and does not stop, for example because `break` stops only the `select` statement. Also a loop that sees that a channel is closed, and continues to receive from it. The loop then runs without a pause",
		Cause:       "The channel of ctx.Done() stays ready after the context ended, and a closed channel is always ready. A loop that sees the end of the context, or that a channel is closed, and then does not stop, runs again and again without a pause. It uses a complete CPU, and its goroutine does not end. This also applies to a channel with a name such as stopCh. A frequent cause is a break statement, which stops only the select statement. If the loop also closes a channel each time, the second close panics.",
		Fix:         "Return from the function, or stop the loop with a label.",
		Consequence: ConsequenceLeak,
		Trigger:     "The context ends, or other code closes the channel, while the loop runs.",
		Assumes:     "No other case stops the loop at this time.",
	},
	{
		ID:          RuleBusyWait,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Loop that waits without a pause",
		Finds:       "A loop that waits for a different goroutine and does not pause, for example a `select` statement with an empty `default` case in a `for` loop. The loop uses a complete CPU",
		Cause:       "The loop looks if a channel is ready, or if a variable changed, and does nothing if not. It then looks again at once. Such a loop uses a complete CPU until a different goroutine changes the state. A frequent cause is an empty default case in a select statement.",
		Fix:         "Remove the default case, or wait with a channel, a sync.Cond, or a sync.WaitGroup.",
		Consequence: ConsequenceLeak,
		Trigger:     "No other goroutine changed the state yet.",
		Assumes:     "The code does not want to wait without a pause, as a spin lock does.",
	},
	{
		ID:          RuleUnclosedPipe,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Goroutine that can end without closing its pipe",
		Finds:       "A goroutine that writes to a pipe of `io.Pipe` and can return without closing it. The reader then waits forever",
		Cause:       "A read from a pipe of io.Pipe waits until the writer writes data or closes the pipe. If the goroutine that writes returns without a close, for example after an error, the reader waits forever.",
		Fix:         "Call CloseWithError with the error before each return, or defer Close.",
		Consequence: ConsequenceLeak,
		Trigger:     "The goroutine takes the marked return.",
		Assumes:     "The reader reads until the end of the data.",
	},
	{
		ID:          RuleDrainedReader,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Second read of a stream that has no more data",
		Finds:       "A second read of a stream that the code read before, such as a decode of `r.Body` after `io.ReadAll(r.Body)`, or a loop that sends the same `bytes.Reader` with each request. The second read gets no data. It knows `net/http` and gin",
		Cause:       "The body of a request or a response, and a reader such as bytes.Reader, give their data only one time. The code reads the stream, and then reads it again. The second read gets no data: a decoder gives io.EOF, io.ReadAll gives an empty slice, and a request goes out with an empty body. A frequent cause is a log of the body before the code decodes it, or a loop that sends the same reader again after a failure.",
		Fix:         "Keep the data of the first read and use it, make a new reader for each request, or store a new reader in the field Body.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code reads the stream a second time.",
		Assumes:     "No other code makes the stream new again between the two reads.",
	},
	{
		ID:          RuleWaitBeforeReceive,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Wait for goroutines that wait at a full channel",
		Finds:       "A call of `Wait` for goroutines that send to a channel, if the code receives only after `Wait` and the channel does not have room for all the values, as in `errs := make(chan error, 1)` with one goroutine for each job. The second error then stops its goroutine, and `Wait` never returns",
		Cause:       "A send to a channel waits if the channel is full. The code calls Wait for the goroutines that send, and it receives from the channel only after Wait. If the goroutines send more values than the channel has room for, one of them waits at its send forever, and Wait never returns. A frequent cause is a channel for errors with room for one value, and more than one goroutine that can fail.",
		Fix:         "Make room for one value from each goroutine, or call Wait and close the channel in a different goroutine while the code receives.",
		Consequence: ConsequenceDeadlock,
		Trigger:     "The goroutines send more values than the channel has room for.",
		Assumes:     "More goroutines can send than the channel has room for.",
	},
	{
		ID:          RuleDeferredError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Error that a deferred function assigns after the results are set",
		Finds:       "An error that a deferred function literal assigns to a local variable, as in `if r := recover(); r != nil { err = fmt.Errorf(...) }` in a function with the result `error` and not `(err error)`. The deferred call runs after the results have their values, so the caller gets a nil error",
		Cause:       "A return statement sets the results of the function before the deferred calls run, and after a panic a result without a name keeps its zero value. A deferred function can change only a named result. The code assigns an error to a local variable in a deferred function, for example after recover, or after a failed Close. No code reads this value: the caller gets a nil error and sees a success after a failure.",
		Fix:         "Give the result a name and assign that name.",
		Consequence: ConsequenceWrong,
		Trigger:     "The function panics, or the deferred call fails.",
		Assumes:     "The function has no other way to tell the caller about the failure.",
	},
	{
		ID:          RuleTypedNil,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Error that is not nil because it contains a nil pointer",
		Finds:       "A nil pointer of an error type that a function returns as an `error`, or that the code compares with nil as an `error`, as in `return validate(u)` where `validate` gives a `*ValidationError`. An interface that contains a nil pointer is not equal to nil, so the caller sees a failure when there is none",
		Cause:       "An interface is nil only if it contains no type and no value. If the code converts a nil pointer of an error type, such as a *ValidationError, to the type error, the result has a type and is thus not equal to nil. The caller then sees a failure when there is none, and a call of a method of the error can panic. This occurs if a function with the result error returns the result of a function that gives a pointer, or a variable with a pointer type.",
		Fix:         "Declare the result and the variable with the type error, or return nil itself if there is no failure.",
		Consequence: ConsequenceWrong,
		Trigger:     "The function that gives the pointer finds no failure.",
		Assumes:     "The caller compares the error with nil.",
	},
	{
		ID:          RuleRemovalInLoop,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Loop that removes elements from the slice that it reads",
		Finds:       "A removal of the current element from the slice that a loop reads, as in `for i, x := range list { if x.old() { list = append(list[:i], list[i+1:]...) } }`. The loop then does not examine the next element, and a later removal can panic. A loop that ends after the removal, or that looks for one element, is not a finding",
		Cause:       "A removal moves each later element one place to the front, but the loop continues with the next index. The loop thus never examines the element after the removed one. A range statement also computes the length only one time: after a removal, the last indexes are past the end, so the loop examines an element again, or the next removal panics.",
		Fix:         "Use slices.DeleteFunc, make a new slice with the elements to keep, or go through the slice from its end.",
		Consequence: ConsequenceWrong,
		Trigger:     "Two elements that are one after the other must go, or an element near the end.",
		Assumes:     "The loop can remove more than one element.",
	},
	{
		ID:          RuleOverwrittenElement,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Kept element that the next iteration overwrites",
		Finds:       "A pointer or a slice that a loop keeps for each iteration although all of them use the same memory, as in `var u User; for rows.Next() { rows.Scan(&u.Name); users = append(users, &u) }`, `chunks = append(chunks, buf[:n])` after `r.Read(buf)`, or `lines = append(lines, scanner.Bytes())`. The next iteration overwrites the earlier elements. The same applies to a slice of a read buffer that a channel, a map, or a goroutine gets",
		Cause:       "The loop adds a pointer or a slice to a collection, sends it on a channel, or gives it to a goroutine, but each iteration uses the same memory: a variable that the code declares before the loop, a buffer that the loop fills again, or the buffer of a bufio.Scanner. The next iteration overwrites this memory, so all the kept elements show the last value, or a mix of values.",
		Fix:         "Declare the variable inside the loop, or make a copy, for example with bytes.Clone.",
		Consequence: ConsequenceWrong,
		Trigger:     "The loop runs more than one time.",
		Assumes:     "The loop can add more than one element.",
	},
	{
		ID:          RuleAtomicCheck,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Check and change of an atomic flag in two steps",
		Finds:       "A check of an atomic flag, and then a separate store, around work that must run only one time, as in `if !s.closed.Load() { s.closed.Store(true); close(s.done) }`. Two goroutines can both pass the check, and the second close panics. Use `CompareAndSwap`",
		Cause:       "The code loads an atomic flag, and then sets it with a separate store. Each step is atomic, but the two steps together are not: two goroutines can both load the old value before one of them stores the new one. Both then do the work that must run only one time. A second close of a channel panics, and a second goroutine does the same work again.",
		Fix:         "Use CompareAndSwap, which does the check and the change in one step, or a sync.Once.",
		Consequence: ConsequenceCrash,
		Trigger:     "Two goroutines call the function at the same time.",
		Assumes:     "Two goroutines can call the function at the same time, and they do not hold a lock.",
	},
	{
		ID:          RuleLostFieldWrite,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Write to a field of a copy",
		Finds:       "A write to a field of a copy that no code reads after that, as in `for _, item := range items { item.done = true }`. The variable of a range loop, the result of a map lookup, and a receiver that is not a pointer are copies, so the change is lost. Write to the element itself, or use a pointer",
		Cause:       "The variable of a range loop, the result of a map lookup, and a receiver that is not a pointer are copies of a struct. The code writes a field of the copy, and no code reads the copy after that. The element, the map, or the object of the caller keeps the old value, so the change is lost.",
		Fix:         "Write to the element itself, as in items[i].done = true, store the copy again, or use a pointer.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code runs.",
		Assumes:     "The code must change the original, and not only the copy.",
	},
	{
		ID:          RuleLostResult,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Unused result of a function that only makes a new value",
		Finds:       "A call that only makes a new value, and whose result no code uses, such as `req.WithContext(ctx)`, `t.Add(time.Hour)`, `u.Query().Set(\"page\", \"2\")`, `log.Error().Err(err)` of zerolog without `Msg`, `logrus.WithError(err)` without a level, or `list = append(list, x)` if no code reads `list` after that and it is a parameter, a list of errors, or a copy of a field or map element. The call has no effect",
		Cause:       "The function does not change its input. It gives a new value, and this code drops the value, so the call has no effect. Examples are req.WithContext(ctx), t.Add(d), an append whose result no code reads, and a zerolog event without Msg or Send.",
		Fix:         "Use the result: assign it, return it, or call the function that completes the work.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code runs.",
		Assumes:     "The code needs the effect of the call.",
	},
	{
		ID:          RuleDeferredNilError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Deferred call that gets the error too early, so the error is always nil",
		Finds:       "A deferred call that gets an error variable as an argument before the function assigns the error, as in `defer span.End(err)` at the start of a function. The call always gets nil. Use `defer func() { span.End(err) }()`",
		Cause:       "A defer statement computes the arguments of the call immediately, and not when the function returns. This error is always nil at the defer statement, so the deferred call does not see an error that occurs later. It then, for example, commits a transaction or records a success after a failure.",
		Fix:         "Put the call in a function literal, as in defer func() { finish(err) }(), or give the call a pointer to the error.",
		Consequence: ConsequenceWrong,
		Trigger:     "The function fails after the defer statement.",
		Assumes:     "An error can occur after the defer statement.",
	},
	{
		ID:          RuleUnitlessDuration,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Duration without a unit, so it is a number of nanoseconds",
		Finds:       "A timeout or a pause without a unit, such as `http.Client{Timeout: 30}`, `context.WithTimeout(ctx, 5)`, or `time.Sleep(time.Duration(cfg.IntervalSeconds))`. The number is a number of nanoseconds, so the timeout occurs immediately. Use `30 * time.Second`",
		Cause:       "The type time.Duration counts nanoseconds. A number without a unit, such as 30, is thus 30 nanoseconds: a timeout then always occurs immediately, and a pause has no effect.",
		Fix:         "Multiply the number by a unit, as in 30 * time.Second.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code runs.",
		Assumes:     "The code needs a longer time than a few nanoseconds.",
	},
	{
		ID:          RuleTrimCutset,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Set of characters that looks like a prefix or a suffix",
		Finds:       "A set of characters that looks like a prefix or a suffix, as in `strings.TrimRight(name, \".json\")` or `strings.TrimLeft(url, \"https://\")`. The function removes each of these characters, so `person.json` becomes `per`. Use `strings.TrimSuffix` or `strings.TrimPrefix`",
		Cause:       `strings.TrimLeft, strings.TrimRight, and the same functions of the package bytes remove all the characters of a set, and not a text. For example, strings.TrimRight(name, ".json") changes person.json to per.`,
		Fix:         "Use strings.TrimPrefix or strings.TrimSuffix.",
		Consequence: ConsequenceWrong,
		Trigger:     "The text has more characters of the set next to the prefix or suffix.",
		Assumes:     "The other part of the text can start or end with one of the characters.",
	},
	{
		ID:          RuleTimeLayout,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Time layout with a wrong element",
		Finds:       "A layout with a wrong element in `Format` or `time.Parse`, such as `2006-01-02 03:04:05` (a 12-hour clock without `PM`, so 15:00 becomes 03:00), `15:01:05` (the month and not the minutes), or `yyyy-MM-dd`",
		Cause:       "The elements of a layout are the parts of one fixed time: Mon Jan 2 15:04:05 2006. This layout has an element that means something else, or that means nothing. For example, 03 is the hour of a 12-hour clock, so 15:00 becomes 03:00 if the layout has no PM.",
		Fix:         "Use the elements of the package time, or a constant such as time.DateTime.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code formats or parses a time.",
		Assumes:     "Some times give a different result.",
	},
	{
		ID:          RuleDecimalFileMode,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Decimal number as a file mode",
		Finds:       "A decimal number as a file mode, as in `os.WriteFile(name, data, 644)` or `os.MkdirAll(dir, 755)`. The mode is 01204 or 01363. Use `0644` or `0755`",
		Cause:       "The digits of a file mode are octal. Without a 0 at the start, 644 is a decimal number, and it is equal to the octal mode 1204. The file then has wrong permissions: for example, the owner cannot read it.",
		Fix:         "Write 0644 or 0o644.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code creates or changes a file.",
		Assumes:     "The code needs the usual permissions.",
	},
	{
		ID:          RuleAppendAfterZeros,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Loop that appends to a slice of empty elements",
		Finds:       "A loop that appends to a slice which already has empty elements, as in `names := make([]string, len(users)); for _, u := range users { names = append(names, u.Name) }`. The result starts with empty elements. Use `make([]string, 0, len(users))`",
		Cause:       "make([]T, n) gives a slice with n empty elements, and append adds the new elements after them. The result starts with n empty elements that no code sets.",
		Fix:         "Use make([]T, 0, n), or set the elements by their index.",
		Consequence: ConsequenceWrong,
		Trigger:     "The length is more than 0.",
		Assumes:     "The code does not need the empty elements at the start.",
	},
	{
		ID:          RuleCopyToEmpty,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Copy to a slice without elements",
		Finds:       "A call of `copy` to a slice without elements, as in `out := make([]T, 0, len(in)); copy(out, in)`. It copies nothing. Use `make([]T, len(in))` or `slices.Clone`",
		Cause:       "copy copies only as many elements as the shorter slice has. The target has the length 0, so the call copies nothing, although the slice can have a capacity.",
		Fix:         "Use make([]T, len(source)), slices.Clone, or append.",
		Consequence: ConsequenceWrong,
		Trigger:     "The source has elements.",
		Assumes:     "The code needs the elements in the target.",
	},
	{
		ID:          RuleOtherSliceSort,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Sort that compares the elements of a different slice",
		Finds:       "A call of `sort.Slice` whose function compares the elements of a different slice, as in `sort.Slice(sorted, func(i, j int) bool { return users[i].Age < users[j].Age })`. The elements of `users` do not move, so the order of `sorted` is wrong",
		Cause:       "The function argument of sort.Slice gets the present indexes of two elements of the slice that the call sorts. The elements of a different slice do not move, so the function compares wrong elements, and the result has a wrong order.",
		Fix:         "Compare the elements of the slice that the call sorts, or use slices.SortFunc.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code sorts the slice.",
		Assumes:     "The elements are not already in the correct order.",
	},
	{
		ID:          RuleLostFraction,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Integer division that removes a necessary fraction",
		Finds:       "An integer division whose fraction the code needs, as in `math.Ceil(float64(total / size))` or `done / total * 100`. The division removes the fraction, so `Ceil` has no effect, and the percentage is 0 until `done` is equal to `total`. Also `int(rand.Float64()) * n`, which is always 0",
		Cause:       "The division of two integers has an integer result. A conversion to float64 after the division does not bring back the fraction. Thus math.Ceil and math.Round have no effect, and a percentage is 0 or a multiple of 100.",
		Fix:         "Convert the numbers before the division, or multiply before you divide.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code calculates the number.",
		Assumes:     "The division has a remainder.",
	},
	{
		ID:          RuleRandomMissesLast,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Random index that never selects the last element",
		Finds:       "A random index that is never the last one, as in `names[rand.Intn(len(names)-1)]`. The call also panics if the list has one element. Use `rand.Intn(len(names))`",
		Cause:       "Functions such as rand.Intn(n) give a number from 0 to n-1. With the argument len(list)-1, the number is never the index of the last element. If the list has one element, the argument is 0, and the function panics.",
		Fix:         "Use rand.Intn(len(list)).",
		Consequence: ConsequenceWrong,
		Trigger:     "The code selects a random element.",
		Assumes:     "The last element is as good as the others.",
	},
	{
		ID:          RuleSwappedErrorTarget,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Arguments of errors.Is in the wrong order",
		Finds:       "A call of `errors.Is` with its arguments in the wrong order, as in `errors.Is(sql.ErrNoRows, err)`. The result is false if `err` wraps `sql.ErrNoRows`",
		Cause:       "errors.Is(err, target) examines err and each error that err wraps. In the wrong order, it examines the fixed error, which wraps nothing. The call is then false for each error that wraps the fixed error.",
		Fix:         "Give the error of the call as the first argument.",
		Consequence: ConsequenceWrong,
		Trigger:     "A call fails, and its error wraps the fixed error.",
		Assumes:     "Other code adds a text to the error with %w.",
	},
	{
		ID:          RuleCommandWithArguments,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Name of a program that contains the arguments",
		Finds:       "A command whose name contains the arguments, as in `exec.Command(\"git status\")`. There is no program with this name, so the command always fails. Use `exec.Command(\"git\", \"status\")`",
		Cause:       `exec.Command does not use a shell. Its first argument is the name of one program, and spaces are a part of the name. A text such as "git status" thus names a program that does not exist, and the command always fails.`,
		Fix:         "Give each argument separately.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code runs the command.",
		Assumes:     "No program has a name with these spaces.",
	},
	{
		ID:          RuleAlwaysTrueCheck,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Condition that is always true or always false",
		Finds:       "A condition that is always true or false, as in `err != io.EOF \\|\\| err != io.ErrUnexpectedEOF`. The operator is probably wrong",
		Cause:       "A variable cannot be equal to two different values at the same time. Thus err != a || err != b is always true, and err == a && err == b is always false. The operator is probably wrong.",
		Fix:         "Use && between comparisons with !=, and || between comparisons with ==.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code evaluates the condition.",
		Assumes:     "The two values are different.",
	},
	{
		ID:          RuleInvertedGuard,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Condition that uses a value only if it is nil or empty",
		Finds:       "A condition that uses a value only if it is nil or empty, and then panics, as in `user == nil && user.Name == \"\"` or `len(args) > 0 \\|\\| args[0] == \"-h\"`",
		Cause:       `Go evaluates the second part of a && b only if a is true, and the second part of a || b only if a is false. Thus user == nil && user.Name == "" reads the name only if the user is nil, and then panics. The operator is probably wrong, or the comparison.`,
		Fix:         "Exchange && and ||, or correct the comparison with nil or the empty value.",
		Consequence: ConsequenceCrash,
		Trigger:     "The value is nil or empty.",
		Assumes:     "The value can be nil or empty.",
	},
	{
		ID:          RuleIndexPastCheck,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Index that is not less than the examined length",
		Finds:       "A constant index that is too large for the length that the code examined, as in `if len(args) < 2 { return }` and then `args[2]`. The code panics for the shortest list that passes the check",
		Cause:       "The index of the last element is one less than the length. After a check that a list has at least 2 elements, the largest correct index is 1. A larger index panics for the shortest list that passes the check.",
		Fix:         "Correct the limit in the check of the length, or use a smaller index.",
		Consequence: ConsequenceCrash,
		Trigger:     "The list has the smallest length that passes the check.",
		Assumes:     "Other code does not examine the length.",
	},
	{
		ID:          RuleUncheckedSearch,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Slice expression with the result of a search that can fail",
		Finds:       "A slice expression with the unexamined result of `strings.Index` or a similar function in a text from outside of the program, such as a header, as in `s[:strings.Index(s, \":\")]`. The search gives -1 if it finds nothing, and the code then panics",
		Cause:       "Functions such as strings.Index give -1 if they find nothing. A slice expression with a limit of -1 panics. Thus an input without the separator stops the program.",
		Fix:         "Examine if the result is negative before the slice expression, or use a function such as strings.Cut.",
		Consequence: ConsequenceCrash,
		Trigger:     "The text does not contain the separator.",
		Assumes:     "Other code does not examine the text.",
	},
	{
		ID:          RuleDurationProduct,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Duration that the code multiplies by a unit two times",
		Finds:       "A duration that already has a unit, and that the code multiplies by a unit, as in `time.Since(start) * time.Second`. The result is much too large",
		Cause:       "A time.Duration already has a unit. The product of 10 seconds and time.Second is not 10 seconds, but more than 300 years. Most of these products do not fit in 64 bits, and their value is then wrong or negative.",
		Fix:         "Remove the second unit, or multiply a plain number by the unit.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code uses the product.",
		Assumes:     "The duration is not a plain number.",
	},
	{
		ID:          RuleWrappedErrorTest,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Test that does not find a wrapped error",
		Finds:       "A test with `os.IsNotExist`, `==`, or a type assertion for an error from a function that always puts its errors inside a new one with `fmt.Errorf` or `errors.Wrap`. The test never succeeds; use `errors.Is` or `errors.As`",
		Cause:       "os.IsNotExist, the operator ==, and a type assertion examine only the outer error. If the called function always puts the error inside a new one, for example with fmt.Errorf, the test never succeeds. The code for this error then never runs.",
		Fix:         "Use errors.Is or errors.As, which also examine the wrapped errors.",
		Consequence: ConsequenceWrong,
		Trigger:     "The called function returns the error that the test looks for.",
		Assumes:     "The called function never returns this error without the outer error.",
	},
	{
		ID:          RuleNilResultUse,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Result that the code uses although it can be nil without an error",
		Finds:       `A use of a result that can be nil although there is no error`,
		Cause:       "The function gives nil and no error if it finds nothing. The code examines only the error, and then uses the nil result, so it panics.",
		Fix:         "Examine if the result is nil. If each caller needs the value, let the function give an error instead.",
		Consequence: ConsequenceCrash,
		Trigger:     "The function finds nothing.",
		Assumes:     "The caller does not know in a different way that the value exists.",
	},
	{
		ID:          RuleFailedRetry,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Retry that always fails",
		Finds:       `A retry that uses a command or a request again, although it works only one time`,
		Cause:       `An exec.Cmd can start only one time, and an HTTP request can send its body only one time. A loop that uses the same object again after a failure thus never succeeds: the command gives "exec: already started", and the request goes out without its body.`,
		Fix:         "Make a new command or a new request for each try.",
		Consequence: ConsequenceWrong,
		Trigger:     "The first try fails.",
		Assumes:     "No other code makes a new command or a new body.",
	},
	{
		ID:          RuleUncheckedWalkError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Use of the file information of filepath.Walk before a check of the error",
		Finds:       "A function for `filepath.Walk` that uses the file information before it examines the error",
		Cause:       "If filepath.Walk cannot examine a file, it calls the function with an error and with nil for the file information. This occurs if the top directory does not exist, and also if a different program removes a file during the walk. A function that ignores the error then panics.",
		Fix:         "Return the error before you use the file information.",
		Consequence: ConsequenceCrash,
		Trigger:     "The directory does not exist, or a file disappears during the walk.",
		Assumes:     "No other code makes sure that the directory exists.",
	},
	{
		ID:          RuleNilMapWrite,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Write to a map that no code makes",
		Finds:       `A write to a map that no code makes`,
		Cause:       "A write to a nil map panics. No code in the package assigns this field or variable, so the map is always nil.",
		Fix:         "Make the map in the constructor, or before the first write.",
		Consequence: ConsequenceCrash,
		Trigger:     "The code writes to the map.",
		Assumes:     "No code of a different build sets the map.",
	},
	{
		ID:          RuleUnreleasedSlot,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Slot of a semaphore that a return path does not release",
		Finds:       `A return path that keeps the slot of a semaphore`,
		Cause:       "A channel with a buffer, or a semaphore.Weighted, limits the number of operations at the same time. A return path that keeps the slot decreases this limit each time it runs. After some failures there are no more slots, and each caller waits forever.",
		Fix:         "Release the slot in a defer statement directly after the code gets it.",
		Consequence: ConsequenceDeadlock,
		Trigger:     "The function takes the marked return path one time for each slot.",
		Assumes:     "No other code releases the slot.",
	},
	{
		ID:          RuleStuckFlag,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Busy flag that stays set after a failure",
		Finds:       `A return after a failure that does not clear the flag of an operation`,
		Cause:       "The function sets a flag so that the operation runs only one time at once, and clears the flag at the end. A return after a failure does not clear it. All later calls then find that the operation still runs, and do nothing until the program starts again.",
		Fix:         "Clear the flag in a defer statement directly after the code sets it.",
		Consequence: ConsequenceWrong,
		Trigger:     "The operation fails one time.",
		Assumes:     "No other code clears the flag.",
	},
	{
		ID:          RuleClosedResult,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Return of an object that a deferred call closes",
		Finds:       `A function that returns a file, a connection, or a reader of it, and closes it with a deferred call`,
		Cause:       "A deferred call runs before the caller gets the result. If it closes the file, the connection, or the body that the function returns, or from which the returned reader reads, the caller gets a closed object, and each operation on it fails.",
		Fix:         "Remove the deferred call, close the object only if the function returns an error, and let the caller close it.",
		Consequence: ConsequenceWrong,
		Trigger:     "The caller uses the result.",
		Assumes:     "Close does not only count the users of the object.",
	},
	{
		ID:          RuleFreshErrorCompare,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Comparison with a new error",
		Finds:       "A comparison such as `err == errors.New(\"not found\")`, which gives the same result for each error",
		Cause:       "Each call of errors.New or fmt.Errorf makes an error that is different from all other errors, also from an error with the same text. A comparison with such a new error thus gives the same result for each error, and the code never handles the case.",
		Fix:         "Declare the error as a package variable, return this variable, and compare with it.",
		Consequence: ConsequenceWrong,
		Trigger:     "The function returns the error that the code expects.",
		Assumes:     "The error has no Is method that compares the text.",
	},
	{
		ID:          RuleRangeVariableChange,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Change of a range variable without an effect",
		Finds:       "A change of the variable of a `range` loop that has no effect, such as `i++` to skip an element",
		Cause:       "A range loop sets its variables again for each iteration. If the code changes such a variable, and does not read it again in the same iteration, the change has no effect. For example, i++ does not skip the next element, and a new value for the element does not change the slice.",
		Fix:         "Use a for loop with a counter, or assign to the element of the slice.",
		Consequence: ConsequenceWrong,
		Trigger:     "The loop gets to the change.",
		Assumes:     "The code needs the change.",
	},
	{
		ID:          RuleSwappedArguments,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Arguments in the wrong order",
		Finds:       "A call such as `strings.Split(\",\", text)`, `time.Parse(value, layout)`, or `bcrypt.CompareHashAndPassword(password, hash)` with its arguments in the wrong order",
		Cause:       "Functions such as strings.Split and strings.TrimPrefix expect the text first, and regexp.MatchString and time.Parse expect the pattern first. bcrypt.CompareHashAndPassword expects the hash first, and strconv.ParseInt expects the base before the number of bits. The two arguments have the same type, so the compiler does not find a wrong order. The call then gives the constant back, never matches, or always fails.",
		Fix:         "Exchange the two arguments.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code calls the function.",
		Assumes:     "The first argument is not the separator or the pattern on purpose.",
	},
	{
		ID:          RuleChainedContext,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Context that comes from the context of the last iteration",
		Finds:       "A loop that assigns the context of an iteration to the variable of its parent, as in `ctx, cancel = context.WithTimeout(ctx, time.Second)`. After the first context ends, each later call fails at once",
		Cause:       "Each iteration of the loop makes a context with a time limit or a cancel function, and assigns it to the variable that has the parent context. The next iteration thus gets a child of this context. When the first context ends, because of its time limit or its cancel function, all later contexts end too, and each later call fails at once.",
		Fix:         "Use a different variable for the context of the iteration, for example with := in the loop.",
		Consequence: ConsequenceWrong,
		Trigger:     "The first context ends, and the loop continues.",
		Assumes:     "The loop runs after the end of the first context.",
	},
	{
		ID:          RuleUnhashedData,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Data that the hash does not contain",
		Finds:       "A call such as `sha256.New().Sum(data)`, although no code writes the data to the hash. `Sum` appends the hash of nothing to `data`, so the hash is the same for each input, and the result contains the data as plain text",
		Cause:       "The method Sum of a hash does not hash its argument. It appends the hash of the data that Write got to the argument. Here no code calls Write, so the result is the argument itself, and then the hash of no data. The hash part is thus the same for all inputs, and the data is readable in the result. A check that compares only this part accepts each input.",
		Fix:         "Call Write with the data and then Sum(nil), or use a function such as sha256.Sum256.",
		Consequence: ConsequenceWrong,
		Trigger:     "Different data has the same hash, and the result shows the data.",
		Assumes:     "The program hashes a password or a message.",
	},
	{
		ID:          RuleUselessRecover,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A recover that never stops a panic",
		Finds:       "A call of `recover` that no deferred function makes directly, as in `defer recover()` or `defer func() { handlePanic() }()` where `handlePanic` calls `recover`. It always gives nil, and the panic ends the program. Use `defer handlePanic()`",
		Cause:       "The function recover stops a panic only if a deferred function calls it directly. It gives nil if the defer statement runs recover itself, as in defer recover() in a function that is not deferred, if a deferred function calls a helper that calls recover, or if the code does not defer the function at all. The panic then continues and ends the program.",
		Fix:         "Defer the function that calls recover, as in defer handlePanic().",
		Consequence: ConsequenceCrash,
		Trigger:     "A panic ends the program, although the code tries to stop it.",
		Assumes:     "The protected code panics.",
	},
	{
		ID:          RuleUnparsedFlag,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A flag that always has its default value",
		Finds:       "A read of a command-line flag before `flag.Parse`, as in `port := *flag.Int(\"port\", 8080, \"\")`. The code always gets the default value. Keep the pointer, and read it after `flag.Parse`",
		Cause:       "The functions of the package flag give a pointer, and flag.Parse stores the values from the command line behind it. Here the code reads the value before flag.Parse, for example because it dereferences the result directly, as in *flag.Int(...). It always gets the default value, and the option on the command line has no effect.",
		Fix:         "Keep the pointer, and read the value after flag.Parse.",
		Consequence: ConsequenceWrong,
		Trigger:     "The program ignores an option.",
		Assumes:     "A user sets the flag on the command line.",
	},
	{
		ID:          RuleEndlessMarshal,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A method that calls itself without end",
		Finds:       "A method such as `MarshalJSON` or `UnmarshalYAML` that gives its own receiver to the encoder or the decoder, as in `return json.Marshal(t)`. The package calls the method again without end, until the stack overflows. Convert the receiver to a type without methods first",
		Cause:       "An encoder calls the method of a type, such as MarshalJSON, if the type has one. Here this method gives its own receiver, or a structure that embeds the receiver, back to the encoder. The encoder then calls the same method again, and the program ends with a stack overflow, which recover cannot stop.",
		Fix:         "Convert the receiver to a type without methods, as in type plain T; json.Marshal(plain(t)).",
		Consequence: ConsequenceCrash,
		Trigger:     "The stack overflows and ends the program.",
		Assumes:     "Code encodes or decodes a value of this type.",
	},
	{
		ID:          RuleLostBuffer,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "A buffered reader that loses data",
		Finds:       "A loop that makes a new `bufio.Reader` or `bufio.Scanner` for each read of one stream, as in `for { line, err := bufio.NewReader(conn).ReadString('\\n') }`. The data in the old buffer is lost if two lines arrive together. Make the reader before the loop",
		Cause:       "A bufio.Reader or bufio.Scanner reads as much data as it can get, and keeps the part that the code does not use yet. Here a loop makes a new one for each read of the same stream. The data in the buffer of the old one is then lost, so the program misses lines if they arrive together.",
		Fix:         "Make the reader one time, before the loop.",
		Consequence: ConsequenceWrong,
		Trigger:     "The program loses lines or messages.",
		Assumes:     "Two lines arrive together, for example from a pipe or a fast client.",
	},
	{
		ID:          RuleImpossibleNotFound,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A check for a missing entry that never finds one",
		Finds:       "A failure for a missing entry that never occurs, because the call does not give `sql.ErrNoRows`, `gorm.ErrRecordNotFound`, `mongo.ErrNoDocuments`, or `redis.Nil`, as in `rows, err := db.Query(q); if err == sql.ErrNoRows { return errUnknownUser }`. `Query` gives no error if there is no row, so the code for a missing entry never runs. The rule also finds a status 404 for an error of a call that changes or removes an entry in gorm, in SQL, or in MongoDB, as in `if err := db.Delete(&Book{}, id).Error; err != nil { c.JSON(404, ...) }`, if the function does not look for the entry in a different way. Examine the result, or use `QueryRow`",
		Cause:       "Some functions report a missing entry with a special error, such as sql.ErrNoRows, and others give an empty result instead. Here the code compares the error of a function of the second kind, such as Query, with the special error. The comparison always has the same result, so the code for a missing entry never runs, and the program continues as if the entry exists. Code that sends the status 404 for each error of such a function has the same problem: a missing entry is no error, so the client gets a different status.",
		Fix:         "Examine the result instead, for example whether rows.Next gives false or RowsAffected is 0, or use a function such as QueryRow.",
		Consequence: ConsequenceWrong,
		Trigger:     "The program does not notice that the entry is missing.",
		Assumes:     "The database has no matching entry.",
	},
	{
		ID:          RuleSQLCount,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "An SQL statement with a wrong number of values",
		Finds:       "A constant SQL statement whose number of values is wrong: a call with more or fewer arguments than placeholders, an `INSERT` with more or fewer values than columns, or a `Scan` with more or fewer variables than the `SELECT` has columns. The call fails, or gives a wrong result",
		Cause:       "An SQL statement needs one argument for each placeholder, one value for each column that an INSERT statement names, and Scan needs one variable for each column of the result. Here the numbers are different, so the call gives an error or a wrong result. The compiler cannot find this, because the statement is only a text.",
		Fix:         "Give one value for each placeholder and column, and one variable to Scan for each column of the result.",
		Consequence: ConsequenceWrong,
		Trigger:     "The call gives an error or a wrong result.",
		Assumes:     "The code runs this statement.",
	},
	{
		ID:          RuleShellSyntax,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A text for a shell, in a call without a shell",
		Finds:       "A path such as `~/.config` or `$HOME/data` in a call such as `os.Open`, or an argument such as `\\|` or `2>&1` for `exec.Command`. Only a shell understands these texts, and no shell reads them here",
		Cause:       "A shell replaces ~ and $HOME with the home directory, and connects programs with operators such as | and >. The packages os and os/exec do not use a shell. They use the text without a change, so the code looks for a directory with the name ~, or gives the operator to the program as an argument.",
		Fix:         "Use os.UserHomeDir for the home directory. For a pipe, connect the commands with StdoutPipe, or run the text with sh -c if no part of it comes from a user.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code uses the wrong path, or the command fails.",
		Assumes:     "No shell reads the text.",
	},
	{
		ID:          RuleJoinedURL,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A URL that loses a slash",
		Finds:       "A URL as the first argument of `path.Join` or `filepath.Join`, as in `path.Join(\"https://example.com\", name)`. The result is `https:/example.com/name`, which has no host. Use `url.JoinPath`",
		Cause:       "The functions path.Join and filepath.Join make a path simple: they replace two slashes with one. The text https://example.com then becomes https:/example.com, which is a URL without a host, so a request with it fails.",
		Fix:         "Use url.JoinPath, or join only the path of the URL.",
		Consequence: ConsequenceWrong,
		Trigger:     "The URL has no host.",
		Assumes:     "The code uses the URL.",
	},
	{
		ID:          RuleUselessCount,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A limit that makes a call useless",
		Finds:       "A limit for which the call does nothing, as in `strings.SplitN(line, \"=\", 1)`, which always gives one element, or `strings.Replace(text, \"a\", \"b\", 0)`, which replaces nothing. Also `FindAll` of a regular expression with 0",
		Cause:       "The last argument of strings.SplitN is the largest number of elements in the result, and the last argument of strings.Replace is the largest number of replacements. With the limit of this call, SplitN never divides the text, Replace changes nothing, or FindAll of a regular expression finds nothing.",
		Fix:         "Use SplitN with 2 for one separator, and -1 to replace all.",
		Consequence: ConsequenceWrong,
		Trigger:     "The call does not divide or change the text.",
		Assumes:     "The text has the separator or the old text.",
	},
	{
		ID:          RuleLocalTimeAsUTC,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A local time used as a time in UTC",
		Finds:       "A local time that a text marks as UTC, as in `time.Now().Format(\"2006-01-02T15:04:05Z\")`. This `Z` is only a letter, so the text is wrong by the offset of the local time zone. Use `time.Now().UTC()`, or the layout `time.RFC3339`. The rule also finds `time.Parse` of a text that `time.Now().Format` makes without a time zone, if the code compares the result with the clock. `Parse` gives a time in UTC, so use `time.ParseInLocation`",
		Cause:       "The letter Z at the end of a time says that the time is in UTC. In a layout, a Z without 07:00 is only a letter, and Format does not change the time. The functions time.Now and time.Unix give a local time, so the text is wrong by the offset of the time zone of the computer. The function time.Parse also reads a text without a time zone as UTC; use time.ParseInLocation for a local time.",
		Fix:         "Call UTC before Format, or use a layout with Z07:00, such as time.RFC3339. To read a local time, use time.ParseInLocation.",
		Consequence: ConsequenceWrong,
		Trigger:     "The time zone of the computer is not UTC.",
		Assumes:     "The code or a different program uses the time as a time in UTC.",
	},
	{
		ID:          RuleRefusedCommand,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "A command that os/exec always refuses",
		Finds:       "A command that `os/exec` always refuses. An `exec.Cmd` runs only once, so a loop that calls `cmd.Run()` again gets the error `exec: already started`. `Output` also fails if the code already set `cmd.Stdout` or called `StdoutPipe`",
		Cause:       `An exec.Cmd can run only once: a second call of Run, Start, Output, or CombinedOutput gives the error "exec: already started", also after a failure. Output sets Stdout itself, and CombinedOutput also sets Stderr, so they give an error if the code already set it.`,
		Fix:         "Make a new command for each run. If the code sets Stdout or Stderr, use Run in place of Output or CombinedOutput.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code runs this call.",
		Assumes:     "The command must run.",
	},
	{
		ID:          RuleWriteToReadOnlyFile,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A write to a file that is open only for reading",
		Finds:       "A write to a file that the code opened only for reading, as in `f, err := os.OpenFile(name, os.O_CREATE\\|os.O_APPEND, 0o644)`. Without `os.O_WRONLY` or `os.O_RDWR`, each write fails with `bad file descriptor`",
		Cause:       `The function os.Open opens a file only for reading. The function os.OpenFile does the same if its flags do not have os.O_WRONLY or os.O_RDWR: os.O_APPEND and os.O_CREATE do not permit a write. Each write then fails, for example with the error "bad file descriptor".`,
		Fix:         "Add os.O_WRONLY to the flags.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code writes to the file.",
		Assumes:     "The file must get the data.",
	},
	{
		ID:          RuleWrongLetterCase,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A text that never matches because of its letter case",
		Finds:       "A comparison that never matches because of its letter case, as in `strings.ToLower(role) == \"Admin\"`, or a direct lookup of a header with a key that is not canonical, as in `r.Header[\"x-request-id\"]`. Use `\"admin\"`, or `r.Header.Get`",
		Cause:       "The result of strings.ToLower has no upper-case letters, so it is never equal to a text such as Admin, and never contains it. In the same way, the keys of http.Header have the canonical form X-Request-Id, and the keys of the metadata of gRPC have lower-case letters. A lookup with a different letter case finds nothing.",
		Fix:         "Change the letter case of the constant, or use the method Get.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code compares the text, or looks for the key.",
		Assumes:     "The text or the key can occur.",
	},
	{
		ID:          RuleUntrimmedLine,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "A line that the code uses with its newline",
		Finds:       "A line from `ReadString('\\n')` that the code compares or converts with its newline, as in `line, _ := r.ReadString('\\n'); if line == \"exit\"`. The comparison is never true, and `strconv.Atoi(line)` always fails. Use `strings.TrimSpace` first",
		Cause:       `The text from ReadString has the delimiter at its end. Thus a line from ReadString('\n') is not equal to a text without a newline, strconv.Atoi always refuses it, and os.Open does not find the file.`,
		Fix:         "Remove the newline with strings.TrimSpace first, or use a bufio.Scanner, whose lines have no newline.",
		Consequence: ConsequenceWrong,
		Trigger:     "The line ends with a newline.",
		Assumes:     "The line can have the text, or is a number or a path.",
	},
	{
		ID:          RuleRecursiveGlob,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "A pattern with ** that does not search all folders",
		Finds:       "A pattern with `**` in `filepath.Glob`, `filepath.Match`, `path.Match`, or `fs.Glob`, as in `filepath.Glob(\"src/**/*.go\")`. Go gives `**` the same meaning as `*`, so the pattern finds only the files that are exactly one folder deeper. Use `filepath.WalkDir`",
		Cause:       "The patterns of filepath.Glob, filepath.Match, path.Match, and fs.Glob have no element for all levels of folders. Two stars have the same meaning as one star, so the pattern matches only one level: src/**/*.go finds src/a/b.go, but not src/b.go or src/a/b/c.go.",
		Fix:         "Use filepath.WalkDir, or a package that supports two stars.",
		Consequence: ConsequenceWrong,
		Trigger:     "The files are in a different number of folders.",
		Assumes:     "The pattern must find files in all folders.",
	},
	{
		ID:          RuleErrorAsJSON,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "An error value in JSON loses its message",
		Finds:       "An error value that the code writes as JSON, as in `c.JSON(500, gin.H{\"error\": err})` or `json.Marshal(map[string]any{\"error\": err})`. An error has no exported fields, so the JSON is `{\"error\":{}}`, and the message is lost. Use `err.Error()`",
		Cause:       "The encoding/json package writes only the exported fields of a value. The errors of errors.New and fmt.Errorf have no exported fields, so their JSON is {}. The client then sees that a failure occurred, but not which one.",
		Fix:         "Write err.Error() instead.",
		Consequence: ConsequenceWrong,
		Trigger:     "The function fails, and the code writes the error as JSON.",
		Assumes:     "The error has no exported fields and no MarshalJSON method that give the message.",
	},
	{
		ID:          RuleIgnoredTagOption,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A struct tag with an option that has no effect",
		Finds:       "A struct tag whose option has no effect, as in `json:\"name, omitempty\"` with a space, `json:\"name,omitemtpy\"`, or `json:\"omitempty\"` without the comma. The encoder ignores the option, or uses it as the name of the field. Write `json:\"name,omitempty\"`",
		Cause:       "The encoder compares each option of a struct tag exactly. A space before the option, or a letter that is wrong, makes a different option, which the encoder ignores. Without the comma, the option becomes a part of the name.",
		Fix:         `Write the tag without spaces, as in json:"name,omitempty".`,
		Consequence: ConsequenceWrong,
		Trigger:     "The code encodes or decodes a value of this type.",
		Assumes:     "Code encodes or decodes the field.",
	},
	{
		ID:          RuleNoContentBody,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A body with a status that permits no body",
		Finds:       "A body that the client never gets, because the status permits no body, as in `c.JSON(http.StatusNoContent, gin.H{\"message\": \"deleted\"})`, or a write after `w.WriteHeader(http.StatusNoContent)`. Use the status 200, or remove the body",
		Cause:       "A response with the status 204 (No Content) or 304 (Not Modified) has no body. The package net/http refuses to write it, and frameworks such as gin remove it without an error.",
		Fix:         "Use the status 200, or remove the body.",
		Consequence: ConsequenceWrong,
		Trigger:     "The handler sends this response.",
		Assumes:     "A client needs the body.",
	},
	{
		ID:          RuleMixedTimeUnits,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Two times with different units",
		Finds:       "Two numbers with different units of time in one calculation, as in `time.Now().Unix() + int64(24*time.Hour)`, `now.UnixNano() - start.Unix()`, `time.Unix(t.UnixMilli(), 0)`, or `http.Cookie{MaxAge: int(24*time.Hour)}`. Use `time.Time` and its methods `Add`, `Sub`, and `Before`, and `Seconds` for the age of a cookie",
		Cause:       "The methods Unix, UnixMilli, UnixMicro, and UnixNano give numbers with different units, and a time.Duration is a number of nanoseconds. A sum or a comparison of two numbers with different units is wrong. The age of a cookie, MaxAge, is a number of seconds.",
		Fix:         "Convert both numbers to one unit, or use the type time.Time and its methods.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code uses the result of the calculation.",
		Assumes:     "The code does not use a duration as a plain number with the other unit.",
	},
	{
		ID:          RuleWrongAddress,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "An address in a form that the call always refuses",
		Finds:       "An address that the call always refuses: `http.Get(\"localhost:8080/status\")` without a scheme, `net.Dial(\"tcp\", \"http://localhost:8080\")` with a scheme, or `http.ListenAndServe(\"8080\", nil)` without a colon before the port",
		Cause:       "Each function needs one form of address. The function http.Get needs a URL with a scheme, such as http://localhost:8080. The functions net.Dial, net.Listen, and http.ListenAndServe need a host and a port without a scheme, such as localhost:8080 or :8080. The call always fails for a different form.",
		Fix:         "Give http.Get a URL with a scheme, and give net.Dial, net.Listen, and http.ListenAndServe a host and a port without a scheme.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code calls the function.",
		Assumes:     "The configuration gives no different address.",
	},
	{
		ID:          RuleFatalInHandler,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A request that can stop the complete server",
		Finds:       "A request handler that calls a function such as `log.Fatal`, as in `if err != nil { log.Fatal(err) }` after a query. One failed request then stops the server for all clients. Send an error to the client and return",
		Cause:       "A function such as log.Fatal ends the process. In a request handler, a failure of one request then stops the server for all clients, and the deferred calls do not run.",
		Fix:         "Send an error to the client and return instead.",
		Consequence: ConsequenceCrash,
		Trigger:     "The call before log.Fatal fails during a request.",
		Assumes:     "The program serves more than one request.",
	},
	{
		ID:          RuleEmptyJSON,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "JSON of a struct without exported fields",
		Finds:       "JSON of a struct whose fields all start with a small letter, as in `json.Marshal(struct{ name string }{\"a\"})`. The result is always `{}`, and a decoder sets no field. Export the fields",
		Cause:       "The encoding/json package uses only the exported fields of a struct. If all fields start with a small letter, the result is always {}, and a decoder sets no field.",
		Fix:         "Write the names of the fields with a capital letter, and give the JSON names in struct tags.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code encodes or decodes a value of this type.",
		Assumes:     "The code needs the values of the fields.",
	},
	{
		ID:          RuleTargetWithoutPointer,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A result variable without its address",
		Finds:       "A variable without `&` in a call that writes to it, as in `rows.Scan(id, &name)`, `c.ShouldBindJSON(user)`, `db.First(user, id)`, or `result.Decode(user)`. The call always fails. Use `&user`",
		Cause:       "A function such as rows.Scan writes its results through pointers. If it gets a value, it cannot change the variable, so it returns an error or panics.",
		Fix:         "Give the address of the variable, as in rows.Scan(&name).",
		Consequence: ConsequenceWrong,
		Trigger:     "The code calls the function.",
		Assumes:     "The type of the value has no method that sets the result.",
	},
	{
		ID:          RuleReplyAfterBind,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A reply with a different status after c.BindJSON of gin, which already sent the status 400",
		Finds:       "A handler of gin that calls `c.JSON(422, ...)` after `c.BindJSON` failed. BindJSON already sent the status 400, so the client does not get 422",
		Cause:       "If BindJSON, or a different Bind method of gin that does not start with Should, fails, it sends the status 400 and the headers. A later c.JSON(422, ...) can only add its body. The client gets the status 400, and the content type of the body is text/plain.",
		Fix:         "Use the method that starts with ShouldBind, which sends nothing.",
		Consequence: ConsequenceWrong,
		Trigger:     "A client sends a request that the handler cannot read.",
		Assumes:     "The clients examine the status of the reply.",
	},
	{
		ID:          RuleMiddlewareWithoutAbort,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A middleware of gin that answers a request, but does not stop the next handlers",
		Finds:       "A middleware of gin that refuses a request with `c.JSON(401, ...)` and returns without `c.Abort()`. The next handlers still run, so the request gets past the check",
		Cause:       "A return statement does not stop the handlers after a middleware of gin. The middleware sends an error, such as the status 401, but gin then calls the next handlers. They do their work for a request without permission, and add their data to the response.",
		Fix:         "Call c.AbortWithStatusJSON, or call c.Abort before the return statement.",
		Consequence: ConsequenceWrong,
		Trigger:     "The middleware refuses a request, for example a request without a token.",
		Assumes:     "The next handlers do not examine the permission.",
	},
	{
		ID:          RuleWildcardCredentials,
		Module:      ModuleSecurity,
		Severity:    SeverityWarning,
		Selection:   OnRequest,
		Summary:     "A CORS answer that allows each origin and also credentials",
		Finds:       "A CORS configuration that allows each origin and also credentials, such as `AllowAllOrigins: true` with `AllowCredentials: true`. A browser refuses the answer to a request with cookies",
		Cause:       "The answer has the headers Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true. A browser refuses such an answer if the request has credentials, for example cookies. For other requests, the second header has no effect.",
		Fix:         "Send the origin of the request if it is in a list of permitted origins, or remove the header for the credentials.",
		Consequence: ConsequenceWrong,
		Trigger:     "A web page sends a request with cookies to this server.",
		Assumes:     "A web page of a different origin sends cookies to this server.",
	},
	{
		ID:          RuleEarlyEnv,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A package variable reads the environment before the program loads its file",
		Finds:       "A package variable that reads the environment, such as `var key = os.Getenv(\"JWT_SECRET\")`, although `main` calls `godotenv.Load` or `viper.ReadInConfig` later. The variable is then empty, or has its default value",
		Cause:       "Go initializes the package variables before it runs main, but main or init loads the file with the values, such as .env. The variable keeps the empty value or the default value, so a key for tokens can be empty.",
		Fix:         "Read the value after the load, for example in a function that main calls. For a .env file, the package that reads the value can import github.com/joho/godotenv/autoload instead.",
		Consequence: ConsequenceWrong,
		Trigger:     "The value is only in the file, and not in the environment of the process.",
		Assumes:     "The value is not in the environment of the process, as it can be in a container.",
	},
	{
		ID:          RuleTokenKey,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "The signing method of a token refuses this type of key",
		Finds:       "A key for a JWT with a type that the signing method refuses, such as `jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString([]byte(secret))`. The call always fails",
		Cause:       "Each signing method of the package jwt signs with a key of only one type, but the parameter has the type any, so the compiler reports nothing. For example, ES256 needs a *ecdsa.PrivateKey, and HS256 needs a []byte and not a string. The call always gives an error.",
		Fix:         "Use a key of the type that the method needs, or select a different signing method. For a secret text, use an HS method and convert the text to []byte.",
		Consequence: ConsequenceWrong,
		Trigger:     "The code signs or examines a token. The call always fails.",
		Assumes:     "The program runs this code.",
	},
	{
		ID:          RuleZeroField,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Field that gorm ignores, because it has a zero value",
		Finds:       "An update or a condition of gorm with a struct that has a zero value, as in `db.Model(&u).Updates(User{Active: false})` or `db.Where(&Job{Done: false}).Find(&jobs)`. gorm ignores the fields that are `false`, `0`, empty, or `nil`, so the update does not change the field, and the query also finds the jobs that are done",
		Cause:       "gorm uses only the fields of a struct that are not false, 0, empty, or nil, so the update does not change the field, or the condition does not limit the result.",
		Fix:         "Use a map or the name of the column, as in `Update(\"active\", false)` or `Where(\"active = ?\", false)`, or select the field with `Select`.",
		Consequence: ConsequenceWrong,
		Trigger:     "The row has a different value in this field.",
		Assumes:     "The code needs this field, and does not only show the default value.",
	},
	{
		ID:          RuleRequestInSQL,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A client can change this SQL statement, because it contains a text of the request",
		Finds:       "A text of a request that becomes a part of an SQL statement, as in `db.First(&user, c.Param(\"id\"))` or `db.Query(\"SELECT * FROM users WHERE name = '\" + r.FormValue(\"name\") + \"'\")`. gorm uses a condition that is not a number as SQL, so the path `/users/1 OR 1=1` finds each user. The rule also knows the fields of a struct that a request fills, as in `c.ShouldBindJSON(&body)`, and the functions that put a parameter into a statement, as in `store.Find(c.Param(\"id\"))`. Use `db.First(&user, \"id = ?\", id)`",
		Cause:       "The database reads the text as a part of the statement. gorm also uses the first condition of First, Find, Take, and Delete as SQL, if it is a text and not a number. A client can then read, change, or delete each row.",
		Fix:         "Give the text to the database as a parameter, as in `db.First(&user, \"id = ?\", id)`, or convert it to a number first.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client sends a text that contains SQL.",
		Assumes:     "No other code examines the text of the request first.",
	},
	{
		ID:          RuleRequestInPath,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A client can leave this folder, because the path contains a text of the request",
		Finds:       "A text of a request that becomes a part of the path of a file, as in `os.Open(filepath.Join(dir, r.FormValue(\"name\")))`. With the text `../../etc/passwd`, a client leaves the folder. The rule also knows the fields of a struct that a request fills, and the functions that put a parameter into a path. Use `os.Root`, or examine the text with `filepath.IsLocal`",
		Cause:       "The code adds a text of the request to the path of a folder. With a text such as ../../etc/passwd, a client can read, write, or remove a file in a different folder. filepath.Join does not prevent this.",
		Fix:         "Open the file through `os.Root`, or examine the text with `filepath.IsLocal` first. If the text is only the name of a file, use `filepath.Base`.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client sends a text that contains `../`.",
		Assumes:     "No other code examines the text of the request first.",
	},
	{
		ID:          RuleCountAfterOffset,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "The count is wrong on each page after the first page",
		Finds:       "A count of gorm that keeps the offset of the page, as in `db.Offset(offset).Limit(10).Find(&users).Count(&total)`, or `q.Offset(offset).Find(&users)` and then `q.Count(&total)`. The total is correct on the first page. On each other page, it is 0 in gorm v2, and the count gives an error in gorm v1. Call `Count` first",
		Cause:       "The count runs with the OFFSET of the page. The database gives one row for a count, and the offset skips this row. The total is then 0 in gorm v2, and stays unchanged with an error in version 1.",
		Fix:         "Call `Count` before `Offset` and `Limit`, or remove them first with `Offset(-1).Limit(-1)`.",
		Consequence: ConsequenceWrong,
		Trigger:     "The offset is not 0, as on the second page.",
		Assumes:     "The offset can be more than 0.",
	},
	{
		ID:          RuleRequestInCommand,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A client can add a command to this shell command",
		Finds:       "A text of a request inside a command for a shell, as in `exec.Command(\"sh\", \"-c\", \"ping -c 1 \"+r.FormValue(\"host\"))`. With the text `; rm -rf ~`, a client can run a different command. The rule is silent if the code possibly examines the text, and if the client selects the program on purpose, as in a web shell. It also knows the functions that give a parameter to a shell. Start the program without a shell, and give the text as an argument",
		Cause:       "The command for the shell contains a text of a request. A client can send a text such as `; rm -rf ~` or `$(id)`, and the shell then runs a different command. Quotes around the text do not prevent this, because the text can contain a quote.",
		Fix:         "Start the program without a shell, and give the text as an argument, as in `exec.Command(\"ping\", \"-c\", \"1\", \"--\", host)`.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client sends a text with a character such as `;` or `$`.",
		Assumes:     "No other code examines the text of the request first.",
	},
	{
		ID:          RuleRequestInRedirect,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "A client can select each website as the target of this redirect",
		Finds:       "A redirect to an address that a text of the request selects, as in `http.Redirect(w, r, r.FormValue(\"next\"), http.StatusFound)`. A link to this server can then go to each website, for example a copy of the login page. The rule is silent if the code possibly examines the text. Refuse an address that has a scheme or a host",
		Cause:       "The code sends the browser to an address from the request. A person who sees a link to this server trusts it, but the link can go to a different website, for example a copy of the login page. An address that starts with // also goes to a different website.",
		Fix:         "Parse the address with `url.Parse`, and refuse it if it has a scheme or a host. As an alternative, permit only known addresses.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person opens a link that a different person made.",
		Assumes:     "No other code examines the text of the request first.",
	},
	{
		ID:          RuleConstantTokenKey,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "Each person who can read the source code can make a valid token",
		Finds:       "A key for tokens or session cookies that is a constant in the source code, as in `token.SignedString([]byte(\"my-secret\"))`, `return []byte(\"my-secret\"), nil` in the key function of `jwt.Parse`, or `sessions.NewCookieStore([]byte(\"secret\"))`. Each person who sees the code can make a valid token for each user. Read the key from the environment",
		Cause:       "The code signs or examines a token or a session cookie with a key that is a constant. Each person who sees the source code or the program file knows this key, and can make a token for each user, also for an administrator.",
		Fix:         "Read the key from the environment or from a store for secrets, and stop the program if the key is empty. Change the key, because the history of the repository still contains it.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person who knows the source code makes a token.",
		Assumes:     "The program uses this key in production.",
	},
	{
		ID:          RuleTimingCompare,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "The time of this comparison tells an attacker a part of the correct signature",
		Finds:       "A comparison of a message authentication code with `==` or `bytes.Equal`, as in `hex.EncodeToString(mac.Sum(nil)) == signature`. The time of the comparison tells an attacker how many bytes are correct. The rule is silent if neither the function nor the other value belongs to the check of a client. Use `hmac.Equal`",
		Cause:       "The operator == and bytes.Equal stop at the first different byte. The time of the comparison thus depends on the number of correct bytes. An attacker who can send many requests can use this time to find a valid signature.",
		Fix:         "Decode the signature from the request, and compare the bytes with `hmac.Equal`. Its time does not depend on the bytes of two signatures with the same length.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "An attacker sends many requests and measures the time.",
		Assumes:     "The other value comes from a client.",
	},
	{
		ID:          RuleArchivePath,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "An archive can write a file outside of the target folder",
		Finds:       "A file of an archive that the code extracts without an examination of its name, as in `os.Create(filepath.Join(dir, file.Name))` for a `zip.File` or a `tar.Header`. With the name `../../.ssh/authorized_keys`, the archive writes outside of the folder. Use `os.Root`, or refuse a name for which `filepath.IsLocal` gives false",
		Cause:       "The name of a file in a zip or tar archive can contain ../ elements. filepath.Join does not refuse them, so an archive from a different person can replace each file that the program can write, for example a program or a key.",
		Fix:         "Extract the files through `os.Root`, or refuse a name for which `filepath.IsLocal` gives false.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "The program extracts an archive with a name such as `../../file`.",
		Assumes:     "The archive can come from a different person.",
	},
	{
		ID:          RuleRequestInHTML,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "A client can add a script to this page",
		Finds:       "A text of a request inside an HTML page, as in `fmt.Fprintf(w, \"<h1>Hello %s</h1>\", r.FormValue(\"name\"))` or `template.HTML(c.Query(\"text\"))`. A link can then contain a script that runs in the browser of a different person. Use `html/template`, or `html.EscapeString`",
		Cause:       "The server writes a text of the request into an HTML page without a change. A link can thus contain a script, and the browser of the person who opens the link runs it with the cookies of this server.",
		Fix:         "Write the page with the package `html/template`, or use `html.EscapeString` for the text.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person opens a link that contains a script.",
		Assumes:     "No other code examines the text of the request first.",
	},
	{
		ID:          RulePlainPassword,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "The database contains the passwords without a hash",
		Finds:       "A comparison of the stored password with the password of a request, as in `db.Where(\"name = ? AND password = ?\", name, r.FormValue(\"password\"))` or `user.Password != body.Password`. The database then contains the passwords without a hash. Store a hash from `bcrypt`, and compare it with `bcrypt.CompareHashAndPassword`",
		Cause:       "The code accepts a password only if the stored password is equal to the text from the request. The database thus contains the password itself. Each person who can read the database, or a copy of it, then knows the passwords of all users.",
		Fix:         "Store a hash from `bcrypt.GenerateFromPassword`. Find the user by name, and then use `bcrypt.CompareHashAndPassword`.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person reads the database or a backup.",
		Assumes:     "The client does not send a hash of the password.",
	},
	{
		ID:          RuleWeakPasswordHash,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A fast hash does not protect the passwords in the database",
		Finds:       "A password in a database that has a fast hash, as in `user.Password = fmt.Sprintf(\"%x\", md5.Sum([]byte(body.Password)))`, or in a query or a condition. An attacker with a copy of the database can try billions of passwords in a second. Use `bcrypt.GenerateFromPassword` and `bcrypt.CompareHashAndPassword`",
		Cause:       "The code stores a password with a hash such as MD5 or SHA-256, or compares it with such a hash. These functions are fast on purpose. If an attacker gets a copy of the database, a normal computer can try billions of passwords in a second, and finds most of them.",
		Fix:         "Use `bcrypt.GenerateFromPassword` and `bcrypt.CompareHashAndPassword`, or argon2. Change the hash of each user at the next login.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person gets a copy of the database or of a backup.",
		Assumes:     "The passwords are those of persons, and not long random texts.",
	},
	{
		ID:          RulePredictableSecret,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "An attacker can guess this secret",
		Finds:       "A function that makes a token or a password from random numbers with a seed of the package, as in `rand.Seed(time.Now().UnixNano())` and `letters[rand.Intn(len(letters))]` in a function `newToken`. An attacker who guesses the seed knows each result. The rule is silent if the package does not select a seed. Use `crypto/rand`",
		Cause:       "The function makes a secret from the numbers of math/rand, and the package selects the seed, normally from the time. Each number follows from the seed. An attacker who knows approximately when the server started, or who sees some results, can calculate the other results.",
		Fix:         "Use crypto/rand, for example `rand.Text` of Go 1.24, or `rand.Read` and `hex.EncodeToString`.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "An attacker calculates the results for each possible seed.",
		Assumes:     "The result protects something, such as a session or an account.",
	},
	{
		ID:          RuleReflectedOrigin,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Each website can use the session of a user of this server",
		Finds:       "A CORS answer that repeats the origin of each request and permits credentials, as in `w.Header().Set(\"Access-Control-Allow-Origin\", r.Header.Get(\"Origin\"))` with `Access-Control-Allow-Credentials: true`, or a function `AllowOriginFunc` that always gives true. Each website can then send requests with the cookies of the user, and read the answers. The rule reports only a program that sets `SameSite=None` for a cookie, or that has the sessions of `gorilla/sessions` 1.4 with this default, because current browsers do not send other cookies. It is silent if the program also sets `SameSite` to `Lax` or `Strict` for a cookie, or if the code possibly examines the origin. Compare the origin with a list",
		Cause:       "The answer allows the origin that the request contains, and permits credentials. A browser then lets each website send requests with the cookies of the user, and read the answers. The website can thus do all that the user can do.",
		Fix:         "Compare the origin with a list of the permitted origins, or do not permit credentials.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A user with a session opens a page of an attacker.",
		Assumes:     "The cookie with `SameSite=None` tells the server who the user is.",
	},
	{
		ID:          RuleNoneCookie,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A browser discards the cookie",
		Finds:       "A cookie with `SameSite=None` that is not secure, as in `http.Cookie{SameSite: http.SameSiteNoneMode}` without `Secure: true`, or the calls `c.SetSameSite(http.SameSiteNoneMode)` and `c.SetCookie(..., false, true)` of gin. A browser discards the cookie. Set `Secure`, or use `SameSite=Lax`",
		Cause:       "A cookie has SameSite=None, but it does not have the attribute Secure. A browser discards such a cookie, so the server never gets it back.",
		Fix:         "Set the attribute Secure, or use SameSite=Lax if other sites do not need the cookie.",
		Consequence: ConsequenceWrong,
		Trigger:     "The server sends the cookie to a browser.",
		Assumes:     "The client is a browser, and no proxy adds the attribute Secure.",
	},
	{
		ID:          RuleWrongTokenTime,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "The end of a token has a wrong unit or type",
		Finds:       "A JSON web token whose end `exp` is not a number of seconds, as in `jwt.MapClaims{\"exp\": time.Now().Add(d).UnixMilli()}` or `\"exp\": time.Now().Add(d)`. A number of milliseconds or nanoseconds makes the token valid for thousands of years. Use `time.Now().Add(d).Unix()`",
		Cause:       "The end of a JSON web token is a number of seconds since 1970. A number of milliseconds or nanoseconds is a time after thousands of years, so the token is valid practically forever. The packages for tokens ignore or refuse a time.Time.",
		Fix:         "Use time.Now().Add(d).Unix().",
		Consequence: ConsequenceVulnerability,
		Trigger:     "An attacker gets an old token.",
		Assumes:     "The server does not examine the age of the token in a different way.",
	},
	{
		ID:          RuleConstantIV,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "Each message has the same initialization vector",
		Finds:       "An encryption with a constant initialization vector or nonce, as in `cipher.NewCBCEncrypter(block, []byte(\"1234567890123456\"))`. An attacker can then compare the messages, or read parts of them. Make a new value with `crypto/rand` for each message",
		Cause:       "The initialization vector or the nonce of an encryption is a constant. Equal messages then give equal encrypted data. With the modes GCM, CTR, CFB, and OFB, an attacker who has two messages can find parts of their text, and with GCM the attacker can also make valid messages.",
		Fix:         "Make a new value with crypto/rand for each message, and store it before the encrypted data.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "The code encrypts more than one message with the same key.",
		Assumes:     "No protocol of a different program gives the constant.",
	},
	{
		ID:          RuleRequestSetsRole,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A client can select the rights of an account",
		Finds:       "A function that makes an account with rights that the request selects, as in `c.BindJSON(&user)` and `db.Create(&user)`, if the struct has a field such as `Role` or `IsAdmin`. A client can thus become an administrator. The rule examines functions with names such as `Register` or `SignUp`, and functions with which a person changes the own account, such as `UpdateProfile`, as in `c.BindJSON(&changes)` and `db.Model(&user).Updates(changes)`. Set the field in the code, or copy only the permitted fields",
		Cause:       "The function reads the full record of a user, or a map with the changes, from the request, and then saves it. The record has a field for the rights of the user, such as Role or IsAdmin. A client can add this field to the request, and thus become an administrator.",
		Fix:         "Set the field in the code after it reads the request, or read the request into a struct without the field. For a change, copy only the permitted fields to the row.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client sends a request with a value for the field.",
		Assumes:     "Each person can use the function, and a higher role gives more rights.",
	},
	{
		ID:          RuleRequestInURL,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "A client can select the server that gets a request",
		Finds:       "A request to a server that a client selects, as in `http.Get(r.FormValue(\"url\"))` or `http.Get(\"http://\" + c.Query(\"host\"))`. The client can thus reach the internal network. The rule is silent if the code possibly examines the text. Permit only known hosts",
		Cause:       "The server sends a request to an address that a client selects. The client can thus reach servers that only this server can reach, such as a database, an administration page, or the service of a cloud that gives the credentials of the server.",
		Fix:         "Permit only known hosts, or refuse the private addresses in the function Control of a net.Dialer.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client sends an address in the network of the server.",
		Assumes:     "The network contains a server that a client must not reach, and no proxy refuses the address.",
	},
	{
		ID:          RulePasswordInReply,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "The reply contains the password or its hash",
		Finds:       "A handler that reads a user from the database and sends the full struct as JSON, with the password or its hash, as in `db.First(&user, id); c.JSON(200, user)`. The rule also knows the functions that give such a user to their caller, and those that send a parameter as JSON. It is silent if the code possibly removes the password, or does not read it. Give the field the tag `json:\"-\"`",
		Cause:       "The JSON of the reply contains the field with the password that the code reads from the database. Each client that gets the reply, each cache, and each log of the replies then has the password or its hash.",
		Fix:         "Give the field the tag json:\"-\", or send a struct that does not have the field.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client gets the reply.",
		Assumes:     "The database contains a password or its hash in this field, and no other code removes it from the reply.",
	},
	{
		ID:          RuleUncheckedToken,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A check of a token that ignores the result",
		Finds:       "A middleware, or a function such as `ValidateToken`, that ignores the error of `jwt.Parse`, as in `token, _ := jwt.ParseWithClaims(text, claims, key)`, and does not read `token.Valid`. The parser gives the claims also if the signature is wrong, so a client can make a token for any user. Reject the token if the error is not nil",
		Cause:       "The parser of a JSON Web Token gives the claims also if the signature is wrong. If the code ignores the error and token.Valid, it accepts a token that a client made without the key.",
		Fix:         "Reject the token if the error of the parser is not nil.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client sends a token with a wrong signature.",
		Assumes:     "No other code checks the token before the function.",
	},
	{
		ID:          RuleServedEnvFile,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A server that serves the file with its secrets",
		Finds:       "A server that serves its working folder, as in `http.FileServer(http.Dir(\".\"))`, in a program that reads secrets from the file `.env` there with `godotenv.Load()`. A client gets the secrets with `GET /.env`. The rule examines each package alone. It is silent if the route is only for one file or for a folder below. Serve a folder that has only public files",
		Cause:       "A file server gives each file of its folder to each client, also a file whose name starts with a dot. If the folder is the working folder of the program, the client can get the file .env with the passwords and the keys of the server.",
		Fix:         "Put the public files into a folder of their own, and serve only this folder.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client asks for the file .env.",
		Assumes:     "The file .env is in the working folder of the server, and no other code refuses the request.",
	},
	{
		ID:          RuleTokenWithoutEnd,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A token of a person that is valid forever",
		Finds:       "A JSON web token for the login of a person that has no end, as in `jwt.NewWithClaims(method, jwt.MapClaims{\"user_id\": id})`, or with a struct that embeds `jwt.RegisteredClaims` and does not set `ExpiresAt`. The rule also examines the claims that the code sets after `jwt.New`. A stolen token is then valid until the server gets a new key. The rule is silent if the code can add the end later, or if a claim such as `session_id` lets the server refuse the token. Set the claim `exp`, or the field `ExpiresAt`",
		Cause:       "The claims of the token identify a person, but have no \"exp\". By default, the packages for JSON web tokens accept a token without an end at each time. A person who steals such a token can use the account until the server gets a new key.",
		Fix:         "Set \"exp\" to a time such as time.Now().Add(time.Hour).Unix(). In a struct, set the field ExpiresAt.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person gets the token of a different person, for example from a log or from a browser.",
		Assumes:     "The server does not keep the token itself, and thus cannot refuse it.",
	},
	{
		ID:          RulePasswordInLog,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A server that writes the password of a person to its log",
		Finds:       "A handler that prints the password of a request, as in `log.Println(req.Email, req.Password)` or `fmt.Println(r.FormValue(\"password\"))`, or the full struct with the password, as in `log.Printf(\"%+v\", req)`. Each person who can read the log then knows the password. The rule is silent if the code changes the password before, for example to a hash. Omit the password from the message",
		Cause:       "The value comes from a request, and it is the password that a person entered. The log keeps it as plain text. Other persons and systems can often read a log, and many copies of it exist.",
		Fix:         "Remove the password from the log message. If you print a full struct, print its other fields, or give the type a method String that omits the password.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person logs in or registers, and a different person reads the log.",
		Assumes:     "The output of the server goes to a file or to a system that collects logs.",
	},
	{
		ID:          RuleTokenInLog,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A server that writes the login token of a person to its log",
		Finds:       "A function that signs a JSON web token, gives it to its caller or to the client, and also prints it, as in `text, err := token.SignedString(key); fmt.Println(text); return text, err`. Each person who can read the log can then use the account. The rule is silent for a function that only prints the token, such as a command that makes a token. Omit the token from the message",
		Cause:       "The value is a signed JSON web token that the function also gives to its caller or to the client. A person who has the token can use the account without the password. Other persons and systems can often read a log, and many copies of it exist.",
		Fix:         "Remove the token from the log message. If you must find a request in the log, print the identifier of the person or of the token.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person logs in, and a different person reads the log before the end of the token.",
		Assumes:     "The output of the server goes to a file or to a system that collects logs.",
	},
	{
		ID:          RuleCodeInReply,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A reply that contains the code or the reset token that the server sends to a person",
		Finds:       "A handler that makes a one-time code or a token for a new password and also sends it in its reply, as in `otp := generateOTP(); save(req.Email, otp); c.JSON(200, gin.H{\"otp\": otp})`. An attacker who knows only the address of a person can then use the account. The rule is silent for a handler that first examines a code, and for a reply that depends on a setting for development. Send the code only in the message to the person",
		Cause:       "The code proves that the client can read the mail or the phone of the person. The reply gives the code to the client, so the client proves nothing. An attacker needs only the address of a person to log in or to set a new password.",
		Fix:         "Remove the code from the reply, and send it only in the message to the person. If you need the code in the reply for development, add it only if a setting tells that the server is not in production.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "An attacker asks for a code with the address of a different person.",
		Assumes:     "A second handler accepts the code as the proof of who the client is.",
	},
	{
		ID:          RulePublicProfiler,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A server for clients that also has the profiler of `net/http/pprof`",
		Finds:       "A server that has handlers for clients on `http.DefaultServeMux` in a package that imports `net/http/pprof`, as in `http.HandleFunc(\"/orders\", orders); http.ListenAndServe(\":8080\", nil)`. The import adds the profiler to the same mux, so each client can use it. The rule is silent for a server that only has paths for monitoring, and for an address of this computer. Give the server its own `http.NewServeMux`",
		Cause:       "The import of `net/http/pprof` adds the profiler to `http.DefaultServeMux`. The server for the clients uses the same handlers, so each client can read the command line and the memory profile, and can start a CPU profile again and again.",
		Fix:         "Make a mux with `http.NewServeMux` for the clients. Start a second server on `localhost:6060` for the profiler.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client requests /debug/pprof/.",
		Assumes:     "No proxy in front of the server rejects this path.",
	},
	{
		ID:          RuleIgnoredHashError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Code that ignores the error of `bcrypt.GenerateFromPassword`",
		Finds:       "Code that ignores the error of `bcrypt.GenerateFromPassword`, as in `hash, _ := bcrypt.GenerateFromPassword([]byte(user.Password), 10)`. The function returns no hash for a password with more than 72 bytes, so the code stores an empty hash and the person cannot log in. The rule is silent for a constant password, and for a field with a limit for its length. Examine the error",
		Cause:       "The function returns no hash for a password with more than 72 bytes. The code ignores the error and stores an empty hash. Each later login of the person fails, and nothing tells why.",
		Fix:         "Examine the error, and tell the person that the password is too long.",
		Consequence: ConsequenceWrong,
		Trigger:     "A person selects a password with more than 72 bytes, for example a long sentence.",
		Assumes:     "No other code limits the length of the password.",
	},
	{
		ID:          RuleDefaultTokenKey,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A constant that becomes the key of the tokens if a setting is missing",
		Finds:       "A constant that replaces a missing setting for the key of tokens or session cookies, as in `getEnv(\"JWT_SECRET\", \"my-secret\")`, or `if secret == \"\" { secret = \"my-secret\" }` after `os.Getenv(\"JWT_SECRET\")`, or a struct tag such as `envDefault:\"my-secret\"`. A server without the setting then has a key that each reader of the source code knows. The rule is silent if the package possibly refuses the constant, for example in production. Stop the program if the setting is missing",
		Cause:       "The program reads the key from the environment, but uses a constant from the source code if the setting is missing. A server without the setting then starts, and uses the constant in production. Each person who sees the source code can then make a valid token for each user.",
		Fix:         "Stop the program if the setting is missing. If developers need a default value, use it only if a setting tells that the program is not in production.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "The server starts without the setting, for example because its name has an error.",
		Assumes:     "The key signs the tokens or the cookies of the users.",
	},
	{
		ID:          RuleConstantPassword,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A login that compares the password with a constant in the source code",
		Finds:       "A login that compares the user name and the password with constants, as in `if username == \"admin\" && password == \"my-password\"`. Each person who can read the source code can log in. The rule is silent if the code compares only the password, because the constant can then have a different meaning. It is also silent in packages for examples. Store a hash of the password in the settings or in the database",
		Cause:       "The source code contains the user name and the password. Many persons and systems have the source code, and also the program contains the constant as plain text. Nobody can change the password without a new version of the program.",
		Fix:         "Store a hash from `bcrypt.GenerateFromPassword` in the settings or in the database, and use `bcrypt.CompareHashAndPassword`.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person who can read the source code or the program logs in.",
		Assumes:     "The login gives access to something that other persons must not have.",
	},
	{
		ID:          RuleReadableCookie,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "A cookie for a login that a script in the page can read",
		Finds:       "A cookie with a name such as `token` or `session` without `HttpOnly` that the server itself reads, as in `c.SetCookie(\"token\", token, 3600, \"/\", \"\", true, false)` and `c.Cookie(\"token\")`. Each script in the page can then read the login of the person. The rule is silent for a cookie that no code of the package reads, and for a cookie against CSRF. Set `HttpOnly` to true",
		Cause:       "The cookie does not have `HttpOnly`. If an attacker can put a script into the page, for example in a comment, the script can read the cookie and send it to the attacker. The attacker then uses the account of the person. The server itself reads the cookie, so normally no script needs it.",
		Fix:         "Set `HttpOnly` to true. For gin, this is the last argument of `SetCookie`. If a script removes the cookie, let the server remove it.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A page of the server contains a script of an attacker.",
		Assumes:     "No script of the page reads the cookie.",
	},
	{
		ID:          RuleRequestTokenInLog,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A server that writes the login token of a request to its log",
		Finds:       "A server that writes the header `Authorization` of a request to its log, as in `token := strings.TrimPrefix(r.Header.Get(\"Authorization\"), \"Bearer \"); log.Println(token)`. Each person who can read the log can then use the account. The rule also finds a message with all the headers, as in `log.Println(r.Header)`, if the package reads a login from a request. The rule is silent if the message is about a header or a token that the server refused. Omit the header from the message",
		Cause:       "The message contains the header `Authorization` of a request. A person who has the token can use the account without the password until the end of the token. Other persons and systems can often read a log, and many copies of it exist.",
		Fix:         "Remove the header from the log message. If you must find a request in the log, print the identifier of the person or of the token.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person sends a request, and a different person reads the log before the end of the token.",
		Assumes:     "The output of the server goes to a file or to a system that collects logs.",
	},
	{
		ID:          RuleKeptCondition,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A query of gorm that also has the condition of a different query",
		Finds:       "Two queries of gorm v2 that add conditions to one shared query, as in `q := db.Model(&Order{}); q.Where(\"status = ?\", \"open\").Count(&open); q.Where(\"status = ?\", \"paid\").Count(&paid)`. The second query has the two conditions, so its result is always 0. The rule also knows a query in a loop. It is silent if the two conditions are equal. Start each query with `q.Session(&gorm.Session{})`",
		Cause:       "A method such as `Where` gives a new query only if its receiver is the plain database. If the receiver is already a query, for example the result of `db.Model(&Order{})`, gorm v2 changes this query and gives it back. Each later use of the query then also has the condition.",
		Fix:         "Start each query with a copy: `q.Session(&gorm.Session{}).Where(...)`. You can also give the variable a query that is safe to use again: `q := db.Model(&Order{}).Session(&gorm.Session{})`.",
		Consequence: ConsequenceWrong,
		Trigger:     "The function runs the second query.",
		Assumes:     "The two conditions are for different queries.",
	},
	{
		ID:          RuleLooseOr,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "An alternative in a query of gorm that a different condition does not limit",
		Finds:       "A query of gorm with a condition and then two alternatives, as in `db.Where(\"owner = ?\", id).Where(\"name LIKE ?\", text).Or(\"mail LIKE ?\", text)`. The database reads it as `(owner AND name) OR mail`, so a search also gives the rows of other owners. The alternatives are two searches with `LIKE`, or two values of one column. The rule also finds a condition after `Or`. Write the alternatives in one text, as in `Where(\"name LIKE ? OR mail LIKE ?\", text, text)`",
		Cause:       "gorm joins the conditions in their order and writes no parentheses around the alternatives: `owner = 1 AND name LIKE 'a' OR mail LIKE 'a'`. SQL reads AND before OR, so a row with only the second alternative is in the result, also if it has a different owner.",
		Fix:         "Write the alternatives in one text: `Where(\"name LIKE ? OR mail LIKE ?\", text, text)`. gorm then writes parentheses. You can also give a group to Where: `q.Where(db.Where(...).Or(...))`, where `db` has no conditions.",
		Consequence: ConsequenceWrong,
		Trigger:     "A row that the other condition must exclude agrees with the alternative.",
		Assumes:     "The other condition must limit all the alternatives.",
	},
	{
		ID:          RuleLostUpdate,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A change of an amount in the database that a different request can overwrite",
		Finds:       "A function that reads a row with gorm, changes a field such as `Balance` or `Stock` by an amount, and saves the row, as in `db.First(&user, id); user.Balance -= amount; db.Save(&user)`. Two requests at the same time read the same balance, and one change is lost. A person can then spend the same money two times. The rule is silent if the function uses a lock, or if the row has a field `Version`. It is also silent for a transaction of SQLite, because there the second write fails. Let the database calculate the new amount with `gorm.Expr(\"balance - ?\", amount)`",
		Cause:       "The function reads the row, calculates the new amount in the program, and writes the amount. A different request can read the same old amount before the write. The second write then replaces the first one. A transaction does not prevent this with the usual isolation level.",
		Fix:         "Let the database calculate: `Where(\"balance >= ?\", n).Update(\"balance\", gorm.Expr(\"balance - ?\", n))`. Or read the row in a transaction with `Clauses(clause.Locking{Strength: \"UPDATE\"})`.",
		Consequence: ConsequenceWrong,
		Trigger:     "Two requests change the same row at the same time.",
		Assumes:     "No other code keeps the two requests apart, such as a lock in the caller.",
	},
	{
		ID:          RuleNegativeAmount,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A client can increase an amount, such as its balance, with a negative number",
		Finds:       "A handler that subtracts a number of the request from a field or a column such as `balance` or `stock`, and does not refuse a negative number, as in `account.Balance -= input.Amount`. A client that sends -100 adds 100 to its balance, or orders a negative quantity and gets a negative price. The rule finds the subtraction in Go and in SQL, as in `balance = balance - $1`. It is silent if the code possibly refuses the number, as in `input.Amount < 1` or `isValid(input.Amount)`, or if the tag of the field has an option such as `gt=0`",
		Cause:       "The code subtracts a number of the request from an amount, and it does not refuse a negative number. The subtraction of a negative number increases the amount. A test such as `account.Balance < input.Amount` does not refuse a negative number.",
		Fix:         "Refuse the request if the number is not more than 0, as in `if input.Amount <= 0`, or give the field the tag `binding:\"gt=0\"`. An unsigned type is also sufficient.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client sends a negative number.",
		Assumes:     "No other code refuses a negative number, such as a trigger of the database.",
	},
	{
		ID:          RuleHostInLink,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "The host of a link with a secret comes from the request",
		Finds:       "A message with a link that resets a password, confirms an address, or logs a person in, and that uses the host of the request, as in `\"https://\" + r.Host + \"/reset-password?token=\" + token`. An attacker can ask for the link of a victim and send the name of an own server in the header `Host`. If the victim opens the link, the attacker gets the token and thus the account. The rule finds `r.Host`, `c.Hostname()`, and headers such as `X-Forwarded-Host` and `Origin`. It is silent if the code possibly refuses some hosts, as in `allowedHosts[r.Host]`, and for functions with `admin` or `invite` in the name",
		Cause:       "The code uses the header `Host` of the request as the host of a link with a secret. A client can send each host in this header. An attacker asks for the link of a victim with the host of an own server. The message to the victim then has a link to this server, and a click gives the secret to it.",
		Fix:         "Use the address of the server from the configuration, as in `cfg.BaseURL + \"/reset-password?token=\" + token`, or accept only hosts from a list.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "An attacker asks for the link of a victim, and the victim opens it.",
		Assumes:     "No proxy before the server refuses an unknown host.",
	},
	{
		ID:          RulePlainCookie,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "The server believes a cookie that a client can change",
		Finds:       "A server that identifies a person by a cookie such as `user_id` or `role` without a signature, as in `cookie, _ := r.Cookie(\"user_id\")` and `db.QueryRow(\"... WHERE id = ?\", cookie.Value)`. A client can change the cookie and then use each account. The rule finds a value that goes to a database, to a function such as `GetUserByID`, or to the context of the request, and a comparison such as `role.Value == \"admin\"`. It is silent if the package also uses a session, a token, or a signature, or if the function that reads the cookie also makes it",
		Cause:       "The server reads the ID or the role of a person from a cookie, and uses the value without a proof. A client can write each value in a cookie. A client that changes `user_id=5` to `user_id=1` uses the account of a different person.",
		Fix:         "Store a random session ID in the cookie, and keep the ID of the person on the server. Or sign the value, for example with `gorilla/securecookie`.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client changes the value of the cookie.",
		Assumes:     "No other code examines a signature or a session before.",
	},
	{
		ID:          RuleEmptyCode,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "An empty code or reset token gives access to an account",
		Finds:       "A login or a new password with a code that can be empty, as in `if user.OTP != req.OTP { return }` or `db.Where(\"reset_token = ?\", req.Token).First(&user)`. The rule reports the code if the same package sets the stored code to an empty text, as in `user.OTP = \"\"`. It is silent if the function compares the code with a constant, examines its length or the time at which it ends, or gives the request to a function that can refuse it, and if a tag such as `binding:\"required\"` refuses an empty text",
		Cause:       "The program sets the code to an empty text after its use. An account without a code then has the code `\"\"`. A client can also send an empty code, and the two texts are equal. A client can then log in, or set a new password, without a code.",
		Fix:         "Refuse an empty code first: `if req.OTP == \"\" { return }`. Also store the time at which the code ends, and refuse the code after this time.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client sends an empty code for an account that has no code.",
		Assumes:     "No other code refuses an empty text before.",
	},
	{
		ID:          RuleIgnoredRequest,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "A handler stores the data of a request that it could not read",
		Finds:       "A handler that ignores the error of `json.NewDecoder(r.Body).Decode(&user)`, `c.ShouldBindJSON(&user)`, or a similar call, and then stores the data, as in `db.Create(&user)`. The rule knows gorm, MongoDB, and SQL statements with `INSERT` or `UPDATE`. It is silent if the function examines a field, gives the struct to a function that can refuse it, or stores a value in the struct before it reads the request",
		Cause:       "The call that reads the request gives an error if the JSON is wrong, or if a value has a wrong type. The fields that it did not read are then empty. The handler ignores the error, stores the empty fields in the database, and sends a reply of success.",
		Fix:         "Examine the error and send the status 400: `if err := c.ShouldBindJSON(&user); err != nil { c.JSON(400, ...); return }`.",
		Consequence: ConsequenceWrong,
		Trigger:     "A client sends JSON with an error, or a number in place of a text.",
		Assumes:     "The database accepts the empty fields.",
	},
	{
		ID:          RuleUnverifiedPayment,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "The server believes each message that tells about a payment",
		Finds:       "A handler that reads a message about a payment, as in `c.BindJSON(&event)`, and believes a status such as `checkout.session.completed`, `charge.success`, or `settlement`, without an examination of the sender. An attacker then sends this message and gets an order without a payment. The rule is silent if the handler, or a function of the package that it uses, reads a header, uses a function such as `VerifySignature`, or asks the provider for the status",
		Cause:       "A payment provider such as Stripe or Midtrans sends a message to the server when a customer paid. The address of this handler is not secret, and each client can send the same message. If the handler does not examine the signature of the message, an attacker gets an order without a payment.",
		Fix:         "Examine the signature, for example with `webhook.ConstructEvent` of Stripe, or the token in the header. Or ask the provider for the status of the payment.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "An attacker sends a message about a payment that did not occur.",
		Assumes:     "No other code, such as a middleware or a firewall, examines the sender.",
	},
	{
		ID:          RuleLostQueryError,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "The code examines the error of the database, but the error is in the result of the query",
		Finds:       "A query of gorm whose result the code ignores, as in `db.Create(&user)`, with a later test of `db.Error` or `db.RowsAffected`. gorm does not change `db`, so this error is always nil, and the number of rows is always 0. The rule is silent if `db` is the result of a method such as `Where`, because gorm changes such a value",
		Cause:       "A query of gorm, such as `db.Create(&user)`, returns a new `*gorm.DB` with the error and the number of rows. It does not change `db`. The code ignores the result and examines `db.Error`, which is then always nil. The program continues as if the query was successful.",
		Fix:         "Examine the result of the query: `if err := db.Create(&user).Error; err != nil { return err }`.",
		Consequence: ConsequenceWrong,
		Trigger:     "The query fails, for example because the row exists.",
		Assumes:     "The variable has the connection or a new session, and not a query such as `db.Where(...)`.",
	},
	{
		ID:          RuleRequestStopsServer,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "One request can stop a complete server of fiber or gRPC",
		Finds:       "A server of fiber or gRPC that has no code to recover from a panic, with a handler in which a request can cause a panic. For fiber, examples are `strings.Split(c.Get(\"Authorization\"), \" \")[1]`, `body[\"name\"].(string)` for a map that the request fills, and `uuid.MustParse(c.Params(\"id\"))`. For gRPC, examples are `md[\"tenant\"][0]` for the metadata of the request, and `req.User.Name` without a comparison of `req.User` with nil. The rule reports the start of the server, and also finds handlers in other packages of the program",
		Cause:       "A panic in a handler of `net/http` or gin ends only this request. But fiber and gRPC do not recover from a panic, so the process stops, and all clients lose the connection. A handler uses a part of the request without a check, and a client can send a request without this part.",
		Fix:         "Add `app.Use(recover.New())` before the routes of fiber, or interceptors with `recover` for unary calls and streams to the server of gRPC. Also examine the data of the request before the handler uses it.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client sends a request without the expected header, parameter, or field.",
		Assumes:     "No other code recovers from the panic.",
	},
	{
		ID:          RuleReusedRequestText,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Text of a request of fiber is kept after the handler returns",
		Finds:       "A handler of the framework fiber that keeps a text of the request, as in `users[c.Params(\"id\")] = user` for a map that all requests use, or that uses it in a goroutine that can run after the handler returns. fiber uses the memory of the text again for the next request, so the text changes. The rule is silent for a copy, such as `strings.Clone(text)`, and if the program sets `Immutable` in the configuration of fiber",
		Cause:       "fiber returns texts such as `c.Params(\"id\")` without a copy, and uses their memory again for the next request. After the handler returns, the text thus changes to a part of a different request. A map then has wrong keys, and a goroutine works with the data of a different client.",
		Fix:         "Copy the text with `strings.Clone`, or the bytes with `bytes.Clone`, before you keep it or start the goroutine. Or set `Immutable: true` in `fiber.Config`.",
		Consequence: ConsequenceCorruption,
		Trigger:     "The server gets another request after the handler returns.",
		Assumes:     "The configuration of fiber does not set `Immutable`.",
	},
	{
		ID:          RuleUnlimitedMessage,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Summary:     "A server makes a buffer with a length from the client, without a limit",
		Finds:       "A server that accepts connections, reads a length of 32 or 64 bits from a client, and makes a buffer of this size without a limit, as in `io.ReadFull(conn, header)` and `make([]byte, binary.BigEndian.Uint32(header))`. A client that sends a few bytes can thus use the memory of the server. The rule also finds a server that gives the connection to such a function in a different package of the module. The rule is silent if the code compares the length with a limit, or if the server only listens on a Unix socket, on a vsock, or on the local computer",
		Cause:       "The server reads a length of 32 or 64 bits from a connection and makes a buffer of this size before the data arrives. A client that sends only this length can make the server use gigabytes of memory. A negative length, or a very large length of 64 bits, causes a panic, which stops the process.",
		Fix:         "Compare the length with the largest message that is correct before `make`, and close the connection if it is larger. Also refuse a negative length: `if length < 0 || length > maxMessage`.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A client sends a very large length.",
		Assumes:     "The clients of the server are not all trusted.",
	},
	{
		ID:          RuleOpenWebSocket,
		Module:      ModuleSecurity,
		Severity:    SeverityError,
		Selection:   OnRequest,
		Summary:     "A WebSocket that uses a login cookie accepts connections from the pages of all sites",
		Finds:       "A server that identifies a person with a cookie and then opens a WebSocket that accepts the pages of all sites, as in `websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}`. The page of an attacker can thus use the WebSocket with the login of the person. The rule knows the packages `gorilla/websocket`, `coder/websocket`, and `nhooyr.io/websocket`. It reports only a program that sets `SameSite=None` for a cookie, or that has the sessions of `gorilla/sessions` 1.4 with this default, because current browsers do not send other cookies. It is silent if the handler reads the header `Origin`",
		Cause:       "A page can open a WebSocket to each server. The attribute `SameSite=None` lets the browser send the cookie of the server with a request from the page of a different site, and the server accepts all sites. If a person opens the page of an attacker, this page can thus use the WebSocket with the login of the person: it can read the messages and send commands.",
		Fix:         "Remove `CheckOrigin` or `InsecureSkipVerify`, because the default accepts only pages of the same host. If other sites must connect, compare the header `Origin` with a list of these sites.",
		Consequence: ConsequenceVulnerability,
		Trigger:     "A person who is logged in opens the page of an attacker.",
		Assumes:     "The browser sends a cookie with `SameSite=None` to a page of a different site.",
	},
	{
		ID:          RuleOutsideTransaction,
		Module:      ModuleLeaks,
		Severity:    SeverityError,
		Summary:     "Write that is not a part of the open transaction",
		Finds:       "A write through the database while a transaction of the same database is open. The write stays after a rollback, and it can wait forever for a lock or a connection. The rule knows `database/sql`, sqlx, pgx, and gorm",
		Cause:       "The code starts a transaction, and then writes through the database itself. The write uses a different connection. It stays if the transaction rolls back, and other code sees it before the commit. It can also wait forever: for a lock that the transaction has, or for a connection if the transaction has the last one of the pool.",
		Fix:         "Do the write with the transaction.",
		Consequence: ConsequenceWrong,
		Trigger:     "The transaction rolls back after the write, or has a lock that the write needs.",
		Assumes:     "The write is a part of the work of the transaction.",
	},
	{
		ID:          RuleDeferInLoop,
		Module:      ModuleLeaks,
		Severity:    SeverityWarning,
		Summary:     "A defer statement inside an unbounded loop leaks resources until the function returns",
		Finds:       "A `defer` statement inside an unbounded loop (`for {}`, `for range ch`, `for rows.Next()`, `for sc.Scan()`, or `for ctx.Err() == nil`) that accumulates deferred calls",
		Cause:       "Deferred calls run when the enclosing function returns, not at the end of each loop iteration. In an unbounded loop, each iteration accumulates another deferred call on the stack.",
		Fix:         "Move the loop body into a helper function or release the resource explicitly.",
		Consequence: ConsequenceLeak,
		Trigger:     "The loop runs many times before the function returns.",
		Assumes:     "The loop runs many times.",
	},
}
