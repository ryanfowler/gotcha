// Package leaks is the leaks module of gotcha: goroutine and memory/resource
// leaks that can be proven statically without false positives.
//
//   - goroutine-leak: a goroutine performs an unconditional blocking send on a
//     local unbuffered channel while the caller can return without receiving, or
//     waits for a value or a close of a local channel that the caller can
//     leave open;
//   - missing-signal: a goroutine can return without the signal that other code
//     waits for;
//   - shutdown-without-wait: a call of Shutdown does not wait for the active
//     requests or for other work;
//   - request-use-after-return: a goroutine uses the context, the body, or the
//     response of a request after the handler can return;
//   - http-body-leak: an *http.Response.Body from net/http is not closed on a
//     successful return path;
//   - resource-leak: a file, root directory, zip reader, network connection or
//     listener, database connection, result set, statement, or transaction is
//     not closed on a return path;
//   - use-after-error: the code uses a nil result after the error of its call;
//   - use-before-error-check: the code uses a response or a resource before it
//     examines the error, and the value can be nil;
//   - use-after-cancel: the code cancels a context, and then uses or returns a
//     response, a result set, or a stream that needs the context;
//   - ended-context: a call gets a context that already ended;
//   - reply-after-error: a handler sends an error, and then continues;
//   - header-after-reply: a handler sets a header or the status after it sent the response;
//   - unchecked-iteration-error: a loop over a result set can end early without a sign;
//   - unchecked-commit-error: the code ignores the error of the commit of a transaction;
//   - stale-error-check: a check examines an old error, and not the error of the last call;
//   - nil-error-return: a function finds a failure, and returns an error that is nil;
//   - nil-error-use: the code describes a failure with an error that is nil;
//   - shadowed-error: a function returns the nil error of an outer variable after a failure;
//   - lost-once-error: only the first caller gets the error of a sync.Once;
//   - unflushed-writer: the code reads a buffer before its writer is complete;
//   - missing-truncate: the old end of a file stays after the new content;
//   - transport-per-call: each call of a function can leave an open connection;
//   - short-read: the code ignores how much of a buffer a read filled;
//   - wait-before-read: a function waits for a command before it has all the output;
//   - spin-after-done: a loop sees the end of a context, and does not stop;
//   - busy-wait: a loop waits for a different goroutine, and does not pause;
//   - unclosed-pipe: a goroutine can end without closing the pipe that it writes to;
//   - drained-reader: code reads a stream again after its end;
//   - wait-before-receive: code waits for goroutines that wait at a send, and receives only later;
//   - lost-deferred-error: a deferred function assigns an error that the caller does not get;
//   - typed-nil-error: an error contains a nil pointer, and is then not equal to nil;
//   - removal-in-loop: a loop removes elements from the slice that it reads, and continues;
//   - overwritten-element: each iteration of a loop keeps a reference to the same memory, and the next iteration overwrites it;
//   - atomic-check-then-set: two goroutines can both pass the check of an atomic flag before one of them sets it;
//   - lost-field-write: code changes a field of a copy, and no code reads the copy after that;
//   - lost-result: code drops the result of a function that does nothing except to make it;
//   - deferred-nil-error: a deferred call gets an error variable before the code assigns the error;
//   - unitless-duration: a number without a unit, or in a different unit, that the code uses as a number of nanoseconds;
//   - trim-cutset: a call of strings.TrimLeft or strings.TrimRight with a text that looks like a prefix or a suffix;
//   - time-layout: a time layout with a wrong element, such as 03 without PM;
//   - decimal-file-mode: a file mode with decimal digits, such as 644 and not 0644;
//   - append-after-zeros: a loop that appends to a slice which already has empty elements;
//   - copy-to-empty: a call of copy whose target has no elements;
//   - other-slice-sort: a sort whose function compares the elements of a different slice;
//   - lost-fraction: an integer division that removes a fraction which the code needs;
//   - random-misses-last: a random index that never selects the last element;
//   - swapped-error-target: a call of errors.Is with its arguments in the wrong order;
//   - command-with-arguments: a name of a program that contains the arguments;
//   - always-true-check: a condition that is always true or always false;
//   - inverted-guard: a condition that uses a value only if it is nil or empty;
//   - index-past-check: a constant index that is not less than the length which the code examined;
//   - unchecked-search: a slice expression with the result of a search that can find nothing;
//   - duration-product: a duration with a unit that the code multiplies by a unit;
//   - wrapped-error-test: a test of an error that does not find the error inside a different error;
//   - nil-result-use: use of a result that is nil although there is no error;
//   - failed-retry: second use of a command or a request that works only one time;
//   - unchecked-walk-error: function for filepath.Walk that uses the file information before it examines the error;
//   - nil-map-write: write to a map that no code makes;
//   - unreleased-slot: return without a release of the slot of a semaphore;
//   - stuck-flag: return after a failure that keeps a busy flag set;
//   - closed-result: function that returns an object, for example a file, that its own deferred call closes;
//   - fresh-error-compare: comparison of an error with a new error, which gives the same result for each error;
//   - range-variable-change: change of the variable of a range loop that no code reads;
//   - swapped-arguments: call of a function such as strings.Split with its two arguments in the wrong order;
//   - chained-context: loop that makes each context from the context of the iteration before;
//   - unhashed-data: call of Sum with the data, although no code writes the data to the hash;
//   - useless-recover: call of recover that no deferred function makes directly;
//   - unparsed-flag: read of a command-line flag before the program parses the flags;
//   - endless-marshal: method such as MarshalJSON that encodes its own receiver again;
//   - lost-buffer: new buffered reader for each read of one stream;
//   - impossible-not-found: check for a not-found error after a call that never gives this error;
//   - sql-count: SQL statement with a wrong number of values;
//   - shell-syntax: path or command argument that only a shell understands;
//   - joined-url: URL that path.Join or filepath.Join changes;
//   - useless-count: limit for which a call such as strings.SplitN does nothing;
//   - local-time-as-utc: the code writes or reads a local time as a time in UTC;
//   - refused-command: an exec.Cmd runs a second time, or Output runs with Stdout already set, and always fails;
//   - write-to-read-only-file: the code writes to a file that it opened only for reading;
//   - wrong-letter-case: a comparison or a lookup of a header never matches because of its letter case;
//   - untrimmed-line: the code uses a line from ReadString with its newline as if it had no newline;
//   - recursive-glob: a pattern of filepath.Glob has **, which does not search all folders;
//   - error-as-json: the code writes an error value as JSON, which gives {} without the message;
//   - ignored-tag-option: a struct tag has an option that the encoder does not know, such as json:"name, omitempty" with a space;
//   - no-content-body: a handler gives a body with the status 204 or 304, and the client never gets it;
//   - mixed-time-units: a calculation, a call, or a cookie has a time with a wrong unit, such as nanoseconds and not seconds;
//   - wrong-address: an address has a form that the call always refuses, such as a URL for net.Dial;
//   - fatal-in-handler: a request handler calls a function such as log.Fatal, which stops the server for all clients;
//   - empty-json: the code writes or reads JSON with a struct that has no exported field;
//   - target-without-pointer: a call such as rows.Scan gets a value and not a pointer, so it always fails;
//   - reply-after-bind: a reply with a different status after c.BindJSON of gin, which already sent the status 400;
//   - middleware-without-abort: a middleware of gin that answers a request without c.Abort, so the next handlers still run;
//   - wildcard-credentials: an answer that allows each origin and also credentials, which browsers refuse;
//   - early-env-read: a package variable reads the environment before the program loads its file;
//   - wrong-token-key: a key for a JWT with a type that the signing method always refuses;
//   - ignored-zero-field: an update or a condition of gorm with a struct that has a zero value in a field, which gorm ignores;
//   - request-in-sql: a text of a request inside an SQL statement, so that a client can change the statement;
//   - request-in-path: a text of a request inside the path of a file, so that a client can leave the folder;
//   - count-after-offset: a count of gorm that keeps the offset of the page, so that the total is wrong;
//   - request-in-command: a text of a request inside a command for a shell;
//   - request-in-redirect: a redirect to an address that a text of the request selects;
//   - constant-token-key: a key for tokens or session cookies that is a constant in the source code;
//   - timing-mac-compare: a comparison of a message authentication code that ends at the first different byte;
//   - archive-path-escape: a file of an archive that the code extracts to a different folder;
//   - request-in-html: a text of a request inside an HTML page;
//   - plain-password: a query that compares the stored password with the password of a request;
//   - weak-password-hash: a password in the database that has a fast hash, such as MD5;
//   - predictable-secret: a token or a password that math/rand makes with a seed that the package selects;
//   - reflected-origin: an answer that permits credentials for the origin of each request;
//   - insecure-none-cookie: a cookie with SameSite=None that is not secure;
//   - wrong-token-time: the end of a JSON web token is not a number of seconds;
//   - constant-iv: an encryption with a constant initialization vector or nonce;
//   - outside-transaction: code writes to a database, and does not use its open transaction;
//   - defer-in-loop: a defer statement inside an unbounded loop (for {},
//     for range chan, for rows.Next(), for sc.Scan(), or for ctx.Err() == nil)
//     can execute repeatedly without returning.
package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Config holds the parameters of the leaks module.
type Config struct {
	// IncludeTests makes code in _test.go files reportable.
	IncludeTests bool
	// Rules selects which rules to run. A nil map enables all rules.
	Rules map[string]bool
	// Trace optionally records explanation decisions at a targeted file:line.
	// Nil disables all explanation tracing with zero overhead.
	Trace func(token.Position, string)
	// MarkFile optionally records analyzed file paths for -explain diagnostics.
	MarkFile func(string)
}

func (c Config) enabled(rule string) bool {
	return c.Rules == nil || c.Rules[rule]
}

// Result is the output of the leaks module for one package.
type Result struct {
	Findings []report.Finding
}

// Analyzer is the leaks module with the default configuration.
var Analyzer = NewAnalyzer(Config{})

// NewAnalyzer returns a leaks analyzer with the given configuration.
func NewAnalyzer(cfg Config) *analysis.Analyzer {
	cfg.Rules = maps.Clone(cfg.Rules)
	return &analysis.Analyzer{
		Name: "gotchaleaks",
		Doc: "reports goroutine and memory/resource leaks\n\n" +
			"goroutine-leak: a goroutine blocks forever sending on a local unbuffered\n" +
			"channel after its caller returns without receiving, or waiting for a value\n" +
			"or a close that its caller does not supply.\n" +
			"missing-signal: a goroutine can return without the signal that other code\n" +
			"waits for.\n" +
			"shutdown-without-wait: a call of Shutdown does not wait for the active\n" +
			"requests or for other work.\n" +
			"request-use-after-return: a goroutine uses a request after its handler can\n" +
			"return.\n" +
			"http-body-leak: an *http.Response.Body is not closed on a return path.\n" +
			"resource-leak: a file, root, zip reader, network/packet connection or listener,\n" +
			"or database resource is not closed on a return path.\n" +
			"use-after-error: the code uses a nil result after the error of its call.\n" +
			"use-before-error-check: the code uses a response or a resource before it\n" +
			"examines the error, and the value can be nil.\n" +
			"use-after-cancel: the code uses or returns a response, a result set, or a\n" +
			"stream after it cancels the context.\n" +
			"ended-context: a call gets a context that already ended.\n" +
			"reply-after-error: a handler sends an error, and then continues.\n" +
			"header-after-reply: a handler sets a header or the status after it sent the response.\n" +
			"unchecked-iteration-error: a loop over a result set can end early without a sign.\n" +
			"unchecked-commit-error: the code ignores the error of the commit of a transaction.\n" +
			"stale-error-check: a check examines an old error, and not that of the last call.\n" +
			"nil-error-return: a function finds a failure, and returns an error that is nil.\n" +
			"nil-error-use: the code describes a failure with an error that is nil.\n" +
			"shadowed-error: a function returns the nil error of an outer variable after a failure.\n" +
			"lost-once-error: only the first caller gets the error of a sync.Once.\n" +
			"unflushed-writer: the code reads a buffer before its writer is complete.\n" +
			"missing-truncate: the old end of a file stays after the new content.\n" +
			"transport-per-call: each call of a function can leave an open connection.\n" +
			"short-read: the code ignores how much of a buffer a read filled.\n" +
			"wait-before-read: a function waits for a command before it has all the output.\n" +
			"spin-after-done: a loop sees the end of a context, and does not stop.\n" +
			"busy-wait: a loop waits for a different goroutine, and does not pause.\n" +
			"unclosed-pipe: a goroutine can end without closing the pipe that it writes to.\n" +
			"drained-reader: code reads a stream again after its end.\n" +
			"wait-before-receive: code waits for goroutines that wait at a send, and receives only later.\n" +
			"lost-deferred-error: a deferred function assigns an error that the caller does not get.\n" +
			"typed-nil-error: an error contains a nil pointer, and is then not equal to nil.\n" +
			"removal-in-loop: a loop removes elements from the slice that it reads, and continues.\n" +
			"overwritten-element: each iteration of a loop keeps a reference to the same memory, and the next iteration overwrites it.\n" +
			"atomic-check-then-set: two goroutines can both pass the check of an atomic flag before one of them sets it.\n" +
			"lost-field-write: code changes a field of a copy, and no code reads the copy after that.\n" +
			"lost-result: code drops the result of a function that does nothing except to make it.\n" +
			"deferred-nil-error: a deferred call gets an error variable before the code assigns the error.\n" +
			"unitless-duration: a number without a unit, or in a different unit, that the code uses as a number of nanoseconds.\n" +
			"trim-cutset: a call of strings.TrimLeft or strings.TrimRight with a text that looks like a prefix or a suffix.\n" +
			"time-layout: a time layout with a wrong element, such as 03 without PM.\n" +
			"decimal-file-mode: a file mode with decimal digits, such as 644 and not 0644.\n" +
			"append-after-zeros: a loop that appends to a slice which already has empty elements.\n" +
			"copy-to-empty: a call of copy whose target has no elements.\n" +
			"other-slice-sort: a sort whose function compares the elements of a different slice.\n" +
			"lost-fraction: an integer division that removes a fraction which the code needs.\n" +
			"random-misses-last: a random index that never selects the last element.\n" +
			"swapped-error-target: a call of errors.Is with its arguments in the wrong order.\n" +
			"command-with-arguments: a name of a program that contains the arguments.\n" +
			"always-true-check: a condition that is always true or always false.\n" +
			"inverted-guard: a condition that uses a value only if it is nil or empty.\n" +
			"index-past-check: a constant index that is not less than the length which the code examined.\n" +
			"unchecked-search: a slice expression with the result of a search that can find nothing.\n" +
			"duration-product: a duration with a unit that the code multiplies by a unit.\n" +
			"wrapped-error-test: a test of an error that does not find the error inside a different error.\n" +
			"nil-result-use: use of a result that is nil although there is no error.\n" +
			"failed-retry: second use of a command or a request that works only one time.\n" +
			"unchecked-walk-error: function for filepath.Walk that uses the file information before it examines the error.\n" +
			"nil-map-write: write to a map that no code makes.\n" +
			"unreleased-slot: return without a release of the slot of a semaphore.\n" +
			"stuck-flag: return after a failure that keeps a busy flag set.\n" +
			"closed-result: function that returns an object, for example a file, that its own deferred call closes.\n" +
			"fresh-error-compare: comparison of an error with a new error, which gives the same result for each error.\n" +
			"range-variable-change: change of the variable of a range loop that no code reads.\n" +
			"swapped-arguments: call of a function such as strings.Split with its two arguments in the wrong order.\n" +
			"chained-context: loop that makes each context from the context of the iteration before.\n" +
			"unhashed-data: call of Sum with the data, although no code writes the data to the hash.\n" +
			"useless-recover: call of recover that no deferred function makes directly.\n" +
			"unparsed-flag: read of a command-line flag before the program parses the flags.\n" +
			"endless-marshal: method such as MarshalJSON that encodes its own receiver again.\n" +
			"lost-buffer: new buffered reader for each read of one stream.\n" +
			"impossible-not-found: check for a not-found error after a call that never gives this error.\n" +
			"sql-count: SQL statement with a wrong number of values.\n" +
			"shell-syntax: path or command argument that only a shell understands.\n" +
			"joined-url: URL that path.Join or filepath.Join changes.\n" +
			"useless-count: limit for which a call such as strings.SplitN does nothing.\n" +
			"local-time-as-utc: the code writes or reads a local time as a time in UTC.\n" +
			"refused-command: an exec.Cmd runs a second time, or Output runs with Stdout already set, and always fails.\n" +
			"write-to-read-only-file: the code writes to a file that it opened only for reading.\n" +
			"wrong-letter-case: a comparison or a lookup of a header never matches because of its letter case.\n" +
			"untrimmed-line: the code uses a line from ReadString with its newline as if it had no newline.\n" +
			"recursive-glob: a pattern of filepath.Glob has **, which does not search all folders.\n" +
			"error-as-json: the code writes an error value as JSON, which gives {} without the message.\n" +
			"ignored-tag-option: a struct tag has an option that the encoder does not know, such as json:\"name, omitempty\" with a space.\n" +
			"no-content-body: a handler gives a body with the status 204 or 304, and the client never gets it.\n" +
			"mixed-time-units: a calculation, a call, or a cookie has a time with a wrong unit, such as nanoseconds and not seconds.\n" +
			"wrong-address: an address has a form that the call always refuses, such as a URL for net.Dial.\n" +
			"fatal-in-handler: a request handler calls a function such as log.Fatal, which stops the server for all clients.\n" +
			"empty-json: the code writes or reads JSON with a struct that has no exported field.\n" +
			"target-without-pointer: a call such as rows.Scan gets a value and not a pointer, so it always fails.\n" +
			"reply-after-bind: a reply with a different status after c.BindJSON of gin, which already sent the status 400.\n" +
			"middleware-without-abort: a middleware of gin that answers a request without c.Abort, so the next handlers still run.\n" +
			"wildcard-credentials: an answer that allows each origin and also credentials, which browsers refuse.\n" +
			"early-env-read: a package variable reads the environment before the program loads its file.\n" +
			"wrong-token-key: a key for a JWT with a type that the signing method always refuses.\n" +
			"ignored-zero-field: an update or a condition of gorm with a struct that has a zero value in a field, which gorm ignores.\n" +
			"request-in-sql: a text of a request inside an SQL statement, so that a client can change the statement.\n" +
			"request-in-path: a text of a request inside the path of a file, so that a client can leave the folder.\n" +
			"count-after-offset: a count of gorm that keeps the offset of the page, so that the total is wrong.\n" +
			"request-in-command: a text of a request inside a command for a shell.\n" +
			"request-in-redirect: a redirect to an address that a text of the request selects.\n" +
			"constant-token-key: a key for tokens or session cookies that is a constant in the source code.\n" +
			"timing-mac-compare: a comparison of a message authentication code that ends at the first different byte.\n" +
			"archive-path-escape: a file of an archive that the code extracts to a different folder.\n" +
			"request-in-html: a text of a request inside an HTML page.\n" +
			"plain-password: a query that compares the stored password with the password of a request.\n" +
			"weak-password-hash: a password in the database that has a fast hash, such as MD5.\n" +
			"predictable-secret: a token or a password that math/rand makes with a seed that the package selects.\n" +
			"reflected-origin: an answer that permits credentials for the origin of each request.\n" +
			"insecure-none-cookie: a cookie with SameSite=None that is not secure.\n" +
			"wrong-token-time: the end of a JSON web token is not a number of seconds.\n" +
			"constant-iv: an encryption with a constant initialization vector or nonce.\n" +
			"outside-transaction: code writes to a database, and does not use its open transaction.\n" +
			"defer-in-loop: a defer inside an unbounded loop accumulates deferred calls.",
		Requires:   []*analysis.Analyzer{engine.Analyzer, HelperAnalyzer, FailureAnalyzer, NilErrorAnalyzer, NilResultAnalyzer, ContextAnalyzer, EnvAnalyzer},
		ResultType: reflect.TypeFor[*Result](),
		Run: func(pass *analysis.Pass) (any, error) {
			c := newChecker(pass, cfg)
			c.helpers, c.helpersFound = pass.ResultOf[HelperAnalyzer].(helpers), true
			c.failures = pass.ResultOf[FailureAnalyzer].(failures)
			c.nilErrors = pass.ResultOf[NilErrorAnalyzer].(nilErrors)
			c.nilResults = pass.ResultOf[NilResultAnalyzer].(nilResults)
			c.needsContext = pass.ResultOf[ContextAnalyzer].(*contextNeeds)
			c.env = pass.ResultOf[EnvAnalyzer].(*envUses)
			if cfg.MarkFile != nil {
				for _, file := range pass.Files {
					cfg.MarkFile(pass.Fset.Position(file.Pos()).Filename)
				}
			}
			if cfg.enabled(report.RuleGoroutineLeak) {
				c.checkGoroutineLeaks()
				c.checkStuckReceivers()
				c.checkStoppedTickers()
			}
			if cfg.enabled(report.RuleMissingSignal) {
				c.checkMissingSignals()
			}
			if cfg.enabled(report.RuleShutdownWait) {
				c.checkShutdowns()
			}
			if cfg.enabled(report.RuleRequestUse) {
				c.checkRequestUses()
			}
			if cfg.enabled(report.RuleHTTPBodyLeak) {
				c.checkHTTPBodyLeaks()
			}
			if cfg.enabled(report.RuleResourceLeak) {
				c.checkResources()
			}
			if cfg.enabled(report.RuleUseAfterError) {
				c.checkUsesAfterError()
			}
			if cfg.enabled(report.RuleEarlyUse) {
				c.checkEarlyUses()
			}
			if cfg.enabled(report.RuleAfterCancel) {
				c.checkAfterCancel()
				c.checkCanceledGoroutines()
			}
			if cfg.enabled(report.RuleEndedContext) {
				c.checkEndedContexts()
			}
			if cfg.enabled(report.RuleReplyAfterError) {
				c.checkRepliesAfterError()
			}
			if cfg.enabled(report.RuleHeaderAfterReply) {
				c.checkLateHeaders()
			}
			if cfg.enabled(report.RuleIterationError) {
				c.checkIterations()
			}
			if cfg.enabled(report.RuleCommitError) {
				c.checkCommits()
			}
			if cfg.enabled(report.RuleStaleError) {
				c.checkStaleErrors()
			}
			if cfg.enabled(report.RuleNilError) {
				c.checkNilErrors()
			}
			if cfg.enabled(report.RuleNilUse) {
				c.checkNilUses()
			}
			if cfg.enabled(report.RuleShadowedError) {
				c.checkShadowedErrors()
			}
			if cfg.enabled(report.RuleOnceError) {
				c.checkOnceErrors()
			}
			if cfg.enabled(report.RuleUnflushedWriter) {
				c.checkFlushes()
			}
			if cfg.enabled(report.RuleMissingTruncate) {
				c.checkTruncates()
			}
			if cfg.enabled(report.RuleTransportPerCall) {
				c.checkTransports()
			}
			if cfg.enabled(report.RuleShortRead) {
				c.checkShortReads()
			}
			if cfg.enabled(report.RuleWaitBeforeRead) {
				c.checkPipeReads()
			}
			if cfg.enabled(report.RuleSpinAfterDone) {
				c.checkSpins()
			}
			if cfg.enabled(report.RuleBusyWait) {
				c.checkBusyWaits()
			}
			if cfg.enabled(report.RuleUnclosedPipe) {
				c.checkPipes()
			}
			if cfg.enabled(report.RuleDrainedReader) {
				c.checkDrained()
			}
			if cfg.enabled(report.RuleWaitBeforeReceive) {
				c.checkWaitsBeforeReceive()
			}
			if cfg.enabled(report.RuleDeferredError) {
				c.checkDeferredErrors()
			}
			if cfg.enabled(report.RuleTypedNil) {
				c.checkTypedNils()
			}
			if cfg.enabled(report.RuleRemovalInLoop) {
				c.checkRemovals()
			}
			if cfg.enabled(report.RuleOverwrittenElement) {
				c.checkReusedBuffers()
				c.checkOverwritten()
			}
			if cfg.enabled(report.RuleAtomicCheck) {
				c.checkAtomicFlags()
			}
			if cfg.enabled(report.RuleLostFieldWrite) {
				c.checkLostWrites()
			}
			if cfg.enabled(report.RuleLostResult) {
				c.checkLostResults()
			}
			if cfg.enabled(report.RuleDeferredNilError) {
				c.checkDeferredArguments()
			}
			if cfg.enabled(report.RuleUnitlessDuration) {
				c.checkDurations()
			}
			if cfg.enabled(report.RuleTrimCutset) {
				c.checkCutsets()
			}
			if cfg.enabled(report.RuleTimeLayout) {
				c.checkTimeLayouts()
			}
			if cfg.enabled(report.RuleDecimalFileMode) {
				c.checkFileModes()
			}
			if cfg.enabled(report.RuleAppendAfterZeros) {
				c.checkAppendAfterZeros()
			}
			if cfg.enabled(report.RuleCopyToEmpty) {
				c.checkEmptyCopies()
			}
			if cfg.enabled(report.RuleOtherSliceSort) {
				c.checkOtherSliceSorts()
			}
			if cfg.enabled(report.RuleLostFraction) {
				c.checkLostFractions()
			}
			if cfg.enabled(report.RuleRandomMissesLast) {
				c.checkRandomIndexes()
			}
			if cfg.enabled(report.RuleSwappedErrorTarget) {
				c.checkSwappedErrors()
			}
			if cfg.enabled(report.RuleCommandWithArguments) {
				c.checkCommandNames()
			}
			if cfg.enabled(report.RuleAlwaysTrueCheck) {
				c.checkContradictions()
			}
			if cfg.enabled(report.RuleInvertedGuard) {
				c.checkInvertedGuards()
			}
			if cfg.enabled(report.RuleIndexPastCheck) {
				c.checkIndexes()
			}
			if cfg.enabled(report.RuleUncheckedSearch) {
				c.checkSeparators()
			}
			if cfg.enabled(report.RuleDurationProduct) {
				c.checkDurationProducts()
			}
			if cfg.enabled(report.RuleWrappedErrorTest) {
				c.checkWrappedErrors()
			}
			if cfg.enabled(report.RuleNilResultUse) {
				c.checkNilResults()
			}
			if cfg.enabled(report.RuleFailedRetry) {
				c.checkFailedRetries()
			}
			if cfg.enabled(report.RuleUncheckedWalkError) {
				c.checkWalkErrors()
			}
			if cfg.enabled(report.RuleNilMapWrite) {
				c.checkNilMapWrites()
			}
			if cfg.enabled(report.RuleUnreleasedSlot) {
				c.checkSlots()
			}
			if cfg.enabled(report.RuleStuckFlag) {
				c.checkStuckFlags()
			}
			if cfg.enabled(report.RuleClosedResult) {
				c.checkClosedResults()
			}
			if cfg.enabled(report.RuleFreshErrorCompare) {
				c.checkFreshErrors()
			}
			if cfg.enabled(report.RuleRangeVariableChange) {
				c.checkRangeChanges()
			}
			if cfg.enabled(report.RuleSwappedArguments) {
				c.checkSwappedArguments()
			}
			if cfg.enabled(report.RuleChainedContext) {
				c.checkChainedContexts()
			}
			if cfg.enabled(report.RuleUnhashedData) {
				c.checkUnhashedData()
			}
			if cfg.enabled(report.RuleUselessRecover) {
				c.checkUselessRecovers()
			}
			if cfg.enabled(report.RuleUnparsedFlag) {
				c.checkUnparsedFlags()
			}
			if cfg.enabled(report.RuleEndlessMarshal) {
				c.checkEndlessMarshals()
			}
			if cfg.enabled(report.RuleLostBuffer) {
				c.checkLostBuffers()
			}
			if cfg.enabled(report.RuleImpossibleNotFound) {
				c.checkImpossibleNotFound()
			}
			if cfg.enabled(report.RuleSQLCount) {
				c.checkSQLCounts()
			}
			if cfg.enabled(report.RuleShellSyntax) {
				c.checkShellSyntax()
			}
			if cfg.enabled(report.RuleJoinedURL) {
				c.checkJoinedURLs()
			}
			if cfg.enabled(report.RuleUselessCount) {
				c.checkUselessCounts()
			}
			if cfg.enabled(report.RuleLocalTimeAsUTC) {
				c.checkLocalTimeAsUTC()
			}
			if cfg.enabled(report.RuleRefusedCommand) {
				c.checkRefusedCommands()
			}
			if cfg.enabled(report.RuleWriteToReadOnlyFile) {
				c.checkReadOnlyWrites()
			}
			if cfg.enabled(report.RuleWrongLetterCase) {
				c.checkLetterCases()
			}
			if cfg.enabled(report.RuleUntrimmedLine) {
				c.checkUntrimmedLines()
			}
			if cfg.enabled(report.RuleRecursiveGlob) {
				c.checkRecursiveGlobs()
			}
			if cfg.enabled(report.RuleErrorAsJSON) {
				c.checkErrorsAsJSON()
			}
			if cfg.enabled(report.RuleIgnoredTagOption) {
				c.checkTagOptions()
			}
			if cfg.enabled(report.RuleNoContentBody) {
				c.checkNoContentBodies()
			}
			if cfg.enabled(report.RuleMixedTimeUnits) {
				c.checkTimeUnits()
			}
			if cfg.enabled(report.RuleWrongAddress) {
				c.checkAddresses()
			}
			if cfg.enabled(report.RuleFatalInHandler) {
				c.checkFatalHandlers()
			}
			if cfg.enabled(report.RuleEmptyJSON) {
				c.checkEmptyJSON()
			}
			if cfg.enabled(report.RuleTargetWithoutPointer) {
				c.checkTargets()
			}
			if cfg.enabled(report.RuleReplyAfterBind) {
				c.checkRepliesAfterBind()
			}
			if cfg.enabled(report.RuleMiddlewareWithoutAbort) {
				c.checkMiddlewareAborts()
			}
			if cfg.enabled(report.RuleWildcardCredentials) {
				c.checkWildcardCredentials()
			}
			if cfg.enabled(report.RuleEarlyEnv) {
				c.checkEarlyEnv()
			}
			if cfg.enabled(report.RuleTokenKey) {
				c.checkTokenKeys()
			}
			if cfg.enabled(report.RuleZeroField) {
				c.checkZeroFields()
			}
			if cfg.enabled(report.RuleRequestInSQL) {
				c.checkRequestSQL()
			}
			if cfg.enabled(report.RuleRequestInPath) {
				c.checkRequestPaths()
			}
			if cfg.enabled(report.RuleCountAfterOffset) {
				c.checkCounts()
			}
			if cfg.enabled(report.RuleRequestInCommand) {
				c.checkRequestCommands()
			}
			if cfg.enabled(report.RuleRequestInRedirect) {
				c.checkRequestRedirects()
			}
			if cfg.enabled(report.RuleConstantTokenKey) {
				c.checkConstantKeys()
			}
			if cfg.enabled(report.RuleTimingCompare) {
				c.checkMACComparisons()
			}
			if cfg.enabled(report.RuleArchivePath) {
				c.checkArchivePaths()
			}
			if cfg.enabled(report.RuleRequestInHTML) {
				c.checkRequestHTML()
			}
			if cfg.enabled(report.RulePlainPassword) {
				c.checkPlainPasswords()
			}
			if cfg.enabled(report.RuleWeakPasswordHash) {
				c.checkWeakPasswordHashes()
			}
			if cfg.enabled(report.RulePredictableSecret) {
				c.checkPredictableSecrets()
			}
			if cfg.enabled(report.RuleReflectedOrigin) {
				c.checkReflectedOrigins()
			}
			if cfg.enabled(report.RuleNoneCookie) {
				c.checkNoneCookies()
			}
			if cfg.enabled(report.RuleWrongTokenTime) {
				c.checkTokenTimes()
			}
			if cfg.enabled(report.RuleConstantIV) {
				c.checkConstantIVs()
			}
			if cfg.enabled(report.RuleOutsideTransaction) {
				c.checkTransactions()
			}
			if cfg.enabled(report.RuleDeferInLoop) {
				c.checkDeferInLoops()
			}
			return &Result{Findings: c.findings}, nil
		},
	}
}

type checker struct {
	pass     *analysis.Pass
	cfg      Config
	prog     *engine.Program
	reported map[token.Pos]bool
	helpers  helpers
	stores   map[*types.Var][]ssa.Value // see fieldStores
	// helpersFound is true if helpers has each function that the package calls.
	helpersFound  bool
	closed        []types.Type        // the elements of the channels that the package can close; see closes
	callers       callers             // see findCallers
	newFolders    map[*types.Var]bool // see isNewFolder
	failures      failures
	nilErrors     nilErrors
	nilResults    nilResults
	needsContext  *contextNeeds
	env           *envUses
	replies       map[*ssa.Function]reply   // see helperReply
	initialValues map[*ssa.Global]ssa.Value // see initialValue
	changedFlags  map[*ssa.Call]bool        // see changesFlag
	fullNames     map[*types.Func]string    // see fullName
	namedCalls    []namedCall               // see eachNamedCall
	findings      []report.Finding
}

func newChecker(pass *analysis.Pass, cfg Config) *checker {
	return &checker{
		pass:      pass,
		cfg:       cfg,
		prog:      pass.ResultOf[engine.Analyzer].(*engine.Program),
		reported:  make(map[token.Pos]bool),
		helpers:   make(helpers),
		fullNames: make(map[*types.Func]string),
	}
}

func (c *checker) skip(pos token.Pos) bool {
	if !pos.IsValid() {
		return false
	}
	return !c.cfg.IncludeTests && strings.HasSuffix(c.pass.Fset.Position(pos).Filename, "_test.go")
}

func (c *checker) at(pos token.Pos) string {
	p := c.pass.Fset.Position(pos)
	return fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line)
}

func (c *checker) traceAt(pos token.Pos, format string, args ...any) {
	if c.cfg.Trace == nil || !pos.IsValid() {
		return
	}
	c.cfg.Trace(c.pass.Fset.Position(pos), fmt.Sprintf(format, args...))
}

func (c *checker) emit(fn *ssa.Function, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence) *report.Finding {
	return c.emitIn(engine.Frame(fn).RelString(c.pass.Pkg), rule, pos, symbol, title, msg, evidence)
}

// emitIn is like emit, for a finding that is in the declaration with the name owner.
func (c *checker) emitIn(owner, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence) *report.Finding {
	if !c.cfg.enabled(rule) || !pos.IsValid() || c.skip(pos) || c.reported[pos] {
		return nil
	}
	c.reported[pos] = true
	f := report.Emit(c.pass, rule, pos, symbol, msg, evidence)
	f.Title = title
	f.Struct = owner
	c.findings = append(c.findings, f)
	return &c.findings[len(c.findings)-1]
}

func unreachableBlock(b *ssa.BasicBlock) bool {
	if b == nil {
		return true
	}
	fn := b.Parent()
	return b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0)
}
