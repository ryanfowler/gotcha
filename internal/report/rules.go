package report

import (
	"slices"
	"strings"
)

// This file is the catalog of the rules. The flags, the output formats, the text
// of "gotcha explain", the UI, and the table in docs/rules.md all come from it. To add
// a rule, add its identifier and its entry here, and its check to the analyzer of
// its module. Then write the table again:
//
//	go test ./internal/report -run TestReadme -update

// Rule identifiers.
const (
	RuleUnlockedFieldAccess    = "unlocked-field-access"
	RuleUnlockedOutlier        = "unlocked-access-outlier"
	RuleWriteUnderRLock        = "write-under-rlock"
	RulePossibleRLockWrite     = "possible-write-under-rlock"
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
	RuleUnsafeAlign            = "unsafe-align"
	RuleAtomicAlign32          = "atomic-align-32"
	RuleReadonlyMutation       = "readonly-mutation"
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
	RuleContractRace           = "contract-race"
	RuleUnrelatedWait          = "unrelated-wait-race"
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
	RuleUncheckedUpdate        = "unchecked-update"
	RuleMissingSecret          = "missing-secret"
	RuleSkippedLogin           = "skipped-login"
	RuleReadableKey            = "readable-private-key"
	RuleUncheckedDownload      = "unchecked-download"
	RuleRequestPartPanic       = "request-part-panic"
	RuleUnescapedLDAP          = "unescaped-ldap-filter"
	RuleUnverifiedWebhook      = "unverified-webhook"
	RuleConstantOAuthState     = "constant-oauth-state"
	RuleUnlimitedImageSize     = "unlimited-image-size"
	RuleUnlimitedDecompression = "unlimited-decompression"
	RuleRequestSizedMemory     = "request-sized-memory"
	RuleRequestInMailHeader    = "request-in-mail-header"
	RuleRequestAsOption        = "request-as-option"
	RuleWeakPathCheck          = "weak-path-check"
	RuleTokenFollowsRedirect   = "token-follows-redirect"
	RuleTokenForWrongHost      = "token-for-wrong-host"
	RuleWeakHostCheck          = "weak-host-check"
	RuleWeakOriginCheck        = "weak-origin-check"
	RuleWeakRedirectCheck      = "weak-redirect-check"
	RuleClientStopsServer      = "client-stops-server"
	RuleOpenWebSocket          = "websocket-from-any-site"
	RuleUnlimitedMessage       = "unlimited-message-length"
	RuleReusedRequestText      = "reused-request-text"
	RuleRequestStopsServer     = "request-stops-server"
	RuleLostQueryError         = "lost-query-error"
	RuleIgnoredRequest         = "ignored-request-error"
	RulePlainCookie            = "unsigned-login-cookie"
	RuleHostInLink             = "host-in-secret-link"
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
	RuleFatalInHandler         = "fatal-in-handler"
	RuleWrongAddress           = "wrong-address"
	RuleMixedTimeUnits         = "mixed-time-units"
	RuleNoContentBody          = "no-content-body"
	RuleIgnoredTagOption       = "ignored-tag-option"
	RuleErrorAsJSON            = "error-as-json"
	RuleWrongLetterCase        = "wrong-letter-case"
	RuleWriteToReadOnlyFile    = "write-to-read-only-file"
	RuleLocalTimeAsUTC         = "local-time-as-utc"
	RuleUselessCount           = "useless-count"
	RuleJoinedURL              = "joined-url"
	RuleShellSyntax            = "shell-syntax"
	RuleSQLCount               = "sql-count"
	RuleImpossibleNotFound     = "impossible-not-found"
	RuleEndlessMarshal         = "endless-marshal"
	RuleUnparsedFlag           = "unparsed-flag"
	RuleUselessRecover         = "useless-recover"
	RuleUnhashedData           = "unhashed-data"
	RuleSwappedArguments       = "swapped-arguments"
	RuleFreshErrorCompare      = "fresh-error-compare"
	RuleClosedResult           = "closed-result"
	RuleUnreleasedSlot         = "unreleased-slot"
	RuleNilMapWrite            = "nil-map-write"
	RuleUncheckedWalkError     = "unchecked-walk-error"
	RuleFailedRetry            = "failed-retry"
	RuleNilResultUse           = "nil-result-use"
	RuleWrappedErrorTest       = "wrapped-error-test"
	RuleIndexPastCheck         = "index-past-check"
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

// Module names, as used by the --enable and --disable flags.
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
	// IfProven: such a run reports only the proven findings. Too many of the other ones are wrong, and no condition in the code
	// tells them apart. The name of the rule selects them also.
	IfProven
	// OnRequest: the rule runs only if the configuration names it. It finds
	// suspicious code and cannot tell if the code is correct.
	OnRequest
)

// RuleInfo describes one rule: how to select it, what it finds, and what a finding
// means. All texts are in the catalog Rules, and only there.
type RuleInfo struct {
	ID         string
	Module     string
	Severity   string
	Selection  Selection
	NeedsReach bool // requires whole-program reach.Analyzer summaries (e.g. Repeats or Settings)
	// HarmlessInTests is true if a finding in a _test.go file is usually correct, but has no practical effect there, such as a file
	// that stays open until the test program ends. A run shows such a finding only if the user names the rule. HISTORY.md has the
	// findings that were read for this decision.
	HarmlessInTests bool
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
	// A rule has either Assumes or Shows. Assumes tells what must be true for the defect.
	Assumes string
	// Provable is true if Assumes is about two runs of the program, which the whole
	// program can show; see Finding.ShowRuns.
	Provable bool
	// Shows tells why the evidence of a finding is sufficient. Only a rule with this text
	// makes findings that are proven from the start.
	Shows string
}

// Help returns the complete help text of the rule: the cause and the fix.
func (r RuleInfo) Help() string {
	return strings.TrimSpace(r.Cause + " " + r.Fix)
}

// Impact returns the impact that the findings of the rule have by default. It has
// no exposure: that depends on the code.
func (r RuleInfo) Impact() Impact {
	i := Impact{Confidence: ConfidenceLikely, Consequence: r.Consequence, Trigger: r.Trigger}
	if r.Assumes != "" {
		i.Assume(r.Assumes)
	} else if r.Shows != "" {
		i.Confidence = ConfidenceProven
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

// Assumes32Bit is the assumption of a defect that occurs only on a 32-bit platform.
const Assumes32Bit = "The program runs on a 32-bit platform."

// AssumesEffectInTest is the assumption of a finding that gotcha hides only because of RuleInfo.HarmlessInTests.
const AssumesEffectInTest = "The defect has a practical effect in this test. Usually, it has none in a test."

// Rules lists every rule that gotcha can report.
var Rules = slices.Concat(locksRules, racesRules, unsafeRules, leaksRules, securityRules)
