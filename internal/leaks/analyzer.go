// Package leaks is the analyzer for the modules leaks and security of gotcha. It
// finds goroutines and resources that nothing ends, mistakes in the use of common
// packages, and vulnerabilities.
//
// The table checks connects each rule to the code that looks for it. The catalog
// report.Rules describes the rules.
//
// The rules are in the subpackages, which do not depend on each other. Package inspect
// has the code that they share.
package leaks

import (
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/errcheck"
	"github.com/ryanfowler/gotcha/internal/leaks/httpserver"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/leaks/misuse"
	"github.com/ryanfowler/gotcha/internal/leaks/resource"
	"github.com/ryanfowler/gotcha/internal/leaks/security"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Config selects the rules, and tells how to run them.
type Config = inspect.Config

// factsOf has the fact analyzers whose results the checks of a rule read. A rule without an entry reads none. Such an
// analyzer also runs on each dependency of a package, so an entry that is not necessary costs time.
// TestRulesNameTheirFacts compares the table with the code.
var factsOf = map[string][]*analysis.Analyzer{
	report.RuleHTTPBodyLeak:           {inspect.HelperAnalyzer, outcome.Analyzer},
	report.RuleResourceLeak:           {inspect.HelperAnalyzer, inspect.CommandAnalyzer, outcome.Analyzer},
	report.RuleGoroutineLeak:          {outcome.Analyzer},
	report.RuleWaitBeforeRead:         {outcome.Analyzer},
	report.RuleDrainedReader:          {outcome.Analyzer},
	report.RuleAfterCancel:            {inspect.HelperAnalyzer, outcome.Analyzer},
	report.RuleUseAfterError:          {inspect.HelperAnalyzer, inspect.FailureAnalyzer, outcome.Analyzer},
	report.RuleEarlyUse:               {inspect.HelperAnalyzer, inspect.FailureAnalyzer, outcome.Analyzer},
	report.RuleUnclosedPipe:           {outcome.Analyzer},
	report.RuleUnflushedWriter:        {outcome.Analyzer},
	report.RuleHeaderAfterReply:       {outcome.Analyzer},
	report.RuleFatalInHandler:         {outcome.Analyzer},
	report.RuleStaleError:             {outcome.Analyzer},
	report.RuleNilError:               {outcome.Analyzer},
	report.RuleLostResult:             {outcome.Analyzer},
	report.RuleReplyAfterError:        {outcome.Analyzer},
	report.RuleTypedNil:               {errcheck.NilErrorAnalyzer},
	report.RuleIterationError:         {outcome.Analyzer},
	report.RuleDeferredNilError:       {outcome.Analyzer},
	report.RuleDeferredError:          {outcome.Analyzer},
	report.RuleNilUse:                 {outcome.Analyzer},
	report.RuleUncheckedWalkError:     {outcome.Analyzer},
	report.RuleNilResultUse:           {errcheck.NilResultAnalyzer, outcome.Analyzer},
	report.RuleEndedContext:           {resource.ContextAnalyzer},
	report.RuleFailedRetry:            {inspect.RetryAnalyzer},
	report.RuleEndlessMarshal:         {outcome.Analyzer},
	report.RuleEarlyEnv:               {misuse.EnvAnalyzer},
	report.RuleLostUpdate:             {misuse.SQLiteAnalyzer},
	report.RuleUncheckedUpdate:        {misuse.SQLiteAnalyzer},
	report.RuleRequestInSQL:           {security.TextAnalyzer},
	report.RuleRequestInURL:           {security.TextAnalyzer},
	report.RuleRequestInPath:          {security.TextAnalyzer},
	report.RuleRequestInCommand:       {security.TextAnalyzer},
	report.RuleRequestAsOption:        {security.TextAnalyzer},
	report.RuleRequestSizedMemory:     {security.MemoryAnalyzer},
	report.RuleUnlimitedDecompression: {security.MemoryAnalyzer},
	report.RuleUnlimitedImageSize:     {security.MemoryAnalyzer},
	report.RuleRequestInMailHeader:    {security.TextAnalyzer},
	report.RulePasswordInReply:        {security.PasswordAnalyzer},
	report.RuleCodeInReply:            {security.JSONAnalyzer},
	report.RuleIgnoredHashError:       {security.HashAnalyzer},
	report.RuleRequestStopsServer:     {security.PanicAnalyzer},
	report.RuleUnlimitedMessage:       {security.MessageAnalyzer},
	report.RulePredictableSecret:      {security.RandomAnalyzer},
	report.RuleWeakRedirectCheck:      {security.RedirectAnalyzer},
}

// FactAnalyzers returns the analyzers whose facts the rules of cfg need from the dependencies of a package. Most rules
// need only engine.NoReturnAnalyzer: without its facts, the code after a call such as log.Fatal is reachable.
func FactAnalyzers(cfg Config) []*analysis.Analyzer {
	needed := []*analysis.Analyzer{engine.NoReturnAnalyzer}
	for _, rule := range slices.Sorted(maps.Keys(factsOf)) {
		if !cfg.Enabled(rule) {
			continue
		}
		for _, a := range factsOf[rule] {
			if !slices.Contains(needed, a) {
				needed = append(needed, a)
			}
		}
	}
	return needed
}

// ModuleFactAnalyzers returns the fact analyzers needed by the enabled rules of module.
func ModuleFactAnalyzers(cfg Config, module string) []*analysis.Analyzer {
	return FactAnalyzers(filterModule(cfg, module))
}

// FactPreFilter returns an optional pre-filter for a fact analyzer returned by
// FactAnalyzers or ModuleFactAnalyzers. When non-nil, returning false means the
// analyzer cannot export any facts for pkg and may be skipped before building SSA.
func FactPreFilter(a *analysis.Analyzer) func(*types.Package, *types.Info, func() []analysis.PackageFact) bool {
	switch a {
	case security.RandomAnalyzer:
		return func(pkg *types.Package, _ *types.Info, pkgFacts func() []analysis.PackageFact) bool {
			return security.RandomMayExportFacts(pkg, pkgFacts)
		}
	case security.RedirectAnalyzer:
		return func(pkg *types.Package, info *types.Info, _ func() []analysis.PackageFact) bool {
			return security.RedirectMayExportFacts(pkg, info)
		}
	case security.PanicAnalyzer:
		return func(pkg *types.Package, _ *types.Info, _ func() []analysis.PackageFact) bool {
			return security.PanicMayExportFacts(pkg)
		}
	default:
		return nil
	}
}

func filterModule(cfg Config, module string) Config {
	filtered := make(map[string]bool)
	for _, rule := range report.Rules {
		if rule.Module == module && cfg.Enabled(rule.ID) {
			filtered[rule.ID] = true
		}
	}
	cfg.Rules = filtered
	return cfg
}

// Result is the output of the leaks or security module for one package.
type Result struct {
	Findings []claim.Finding
}

// AllFindings implements claim.Result.
func (r *Result) AllFindings() []claim.Finding {
	if r == nil {
		return nil
	}
	return r.Findings
}

// NewAnalyzer returns a combined leaks and security analyzer with the given configuration.
func NewAnalyzer(cfg Config) *analysis.Analyzer {
	cfg.Rules = maps.Clone(cfg.Rules)
	return newAnalyzer("gotchaleaks", "reports leaks of goroutines and resources, mistakes in the use of common packages, and vulnerabilities", cfg)
}

// NewLeaksAnalyzer returns the analyzer for the leaks module only.
func NewLeaksAnalyzer(cfg Config) *analysis.Analyzer {
	return newAnalyzer("gotchaleaks", "reports leaks of goroutines and resources, and mistakes in the use of common packages", filterModule(cfg, report.ModuleLeaks))
}

// NewSecurityAnalyzer returns the analyzer for the security module only.
func NewSecurityAnalyzer(cfg Config) *analysis.Analyzer {
	return newAnalyzer("gotchasecurity", "reports security vulnerabilities in Go code", filterModule(cfg, report.ModuleSecurity))
}

// parallelChecksThreshold is the minimum number of SSA functions in a package
// before running enabled checks concurrently across worker goroutines.
const parallelChecksThreshold = 256

func newAnalyzer(name, doc string, cfg Config) *analysis.Analyzer {
	requires := append([]*analysis.Analyzer{engine.Syntax, report.MetaAnalyzer, engine.Analyzer}, FactAnalyzers(cfg)...)
	if !slices.Contains(requires, outcome.Analyzer) {
		requires = append(requires, outcome.Analyzer)
	}
	return &analysis.Analyzer{
		Name:       name,
		Doc:        doc,
		Requires:   requires,
		ResultType: reflect.TypeFor[*Result](),
		Run: func(pass *analysis.Pass) (any, error) {
			c := inspect.NewChecker(pass, cfg)
			// The result is missing if no enabled rule needs it.
			c.Helpers, c.HelpersFound = pass.ResultOf[inspect.HelperAnalyzer].(inspect.Helpers)
			if cfg.MarkFile != nil {
				for _, file := range pass.Files {
					cfg.MarkFile(pass.Fset.Position(file.Pos()).Filename)
				}
			}
			findings := runChecks(c, enabledChecks(cfg), parallelChecksThreshold)
			outcomes := pass.ResultOf[outcome.Analyzer].(*outcome.Results)
			return &Result{Findings: outcome.WithRun(outcomes, findings)}, nil
		},
	}
}

type checkEntry struct {
	rule string
	run  func(*inspect.Checker)
}

func enabledChecks(cfg Config) []checkEntry {
	var out []checkEntry
	for _, check := range checks {
		if cfg.Enabled(check.rule) {
			out = append(out, check)
		}
	}
	return out
}

// runChecks runs enabled checks on c. For large packages (at least threshold SSA
// functions) with tracing disabled, it fans out independent checks across up to
// 4 workers using forked Checkers sharing a prebuilt read-only SSA index, then
// merges findings and diagnostics in exact checks-table order. Multi-consumer
// fact analyzers (FailureAnalyzer, TextAnalyzer, JSONAnalyzer) are read-only
// during check execution; single-consumer analyzers with lazy caches are each
// read by only one check.
func runChecks(c *inspect.Checker, enabled []checkEntry, threshold int) []claim.Finding {
	workers := min(runtime.GOMAXPROCS(0), 4, len(enabled))
	if c.Cfg.Trace != nil || len(enabled) < 8 || len(c.Prog.Funcs) < threshold || workers <= 1 {
		for _, check := range enabled {
			check.run(c)
		}
		return c.Findings
	}

	c.PrebuildIndex()
	type checkBatch struct {
		findings []claim.Finding
		diags    []analysis.Diagnostic
	}
	perCheck := make([]checkBatch, len(enabled))
	var next atomic.Int64
	var wg sync.WaitGroup
	var failure atomic.Pointer[string] // a panic of a check; the caller of the analyzer can handle it only in its own goroutine
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			defer func() {
				if v := recover(); v != nil {
					failure.Store(new(fmt.Sprintf("%v\n%s", v, debug.Stack())))
				}
			}()
			w := c.Fork()
			for {
				i := int(next.Add(1) - 1)
				if i >= len(enabled) {
					return
				}
				enabled[i].run(w)
				f, d := w.TakeFindings()
				perCheck[i] = checkBatch{findings: f, diags: d}
			}
		}()
	}
	wg.Wait()
	if text := failure.Load(); text != nil {
		panic(*text)
	}

	// Merge in exact checks-table order so that the findings and the
	// diagnostics match sequential execution. The first check of a rule that
	// reports a position wins.
	type place struct {
		rule string
		pos  token.Pos
	}
	reported := make(map[place]bool)
	var findings []claim.Finding
	for _, batch := range perCheck {
		for i, f := range batch.findings {
			if f.Pos.IsValid() {
				at := place{f.Rule, f.Pos}
				if reported[at] {
					continue
				}
				reported[at] = true
			}
			findings = append(findings, f)
			if i < len(batch.diags) && c.Pass != nil && c.Pass.Report != nil {
				c.Pass.Report(batch.diags[i])
			}
		}
	}
	return findings
}

// checks has the code that looks for the findings of each rule. A rule can have
// several checks. Their order is important: the rule has at most one finding at a
// position, and the first check that reports it wins.
var checks = []checkEntry{
	{report.RuleGoroutineLeak, resource.CheckGoroutineLeaks},
	{report.RuleGoroutineLeak, resource.CheckStuckReceivers},
	{report.RuleGoroutineLeak, resource.CheckStoppedTickers},
	{report.RuleMissingSignal, resource.CheckMissingSignals},
	{report.RuleShutdownWait, resource.CheckShutdowns},
	{report.RuleRequestUse, httpserver.CheckRequestUses},
	{report.RuleHTTPBodyLeak, resource.CheckHTTPBodyLeaks},
	{report.RuleResourceLeak, resource.CheckResources},
	{report.RuleUseAfterError, errcheck.CheckUsesAfterError},
	{report.RuleUseAfterError, errcheck.CheckUsesAfterNotOK},
	{report.RuleEarlyUse, errcheck.CheckEarlyUses},
	{report.RuleAfterCancel, resource.CheckAfterCancel},
	{report.RuleAfterCancel, httpserver.CheckCanceledGoroutines},
	{report.RuleEndedContext, resource.CheckEndedContexts},
	{report.RuleReplyAfterError, httpserver.CheckRepliesAfterError},
	{report.RuleHeaderAfterReply, httpserver.CheckLateHeaders},
	{report.RuleIterationError, errcheck.CheckIterations},
	{report.RuleCommitError, resource.CheckCommits},
	{report.RuleStaleError, errcheck.CheckStaleErrors},
	{report.RuleNilError, errcheck.CheckNilErrors},
	{report.RuleNilUse, errcheck.CheckNilUses},
	{report.RuleShadowedError, errcheck.CheckShadowedErrors},
	{report.RuleOnceError, errcheck.CheckOnceErrors},
	{report.RuleUnflushedWriter, resource.CheckFlushes},
	{report.RuleMissingTruncate, misuse.CheckTruncates},
	{report.RuleTransportPerCall, resource.CheckTransports},
	{report.RuleShortRead, resource.CheckShortReads},
	{report.RuleWaitBeforeRead, resource.CheckPipeReads},
	{report.RuleSpinAfterDone, resource.CheckSpins},
	{report.RuleBusyWait, resource.CheckBusyWaits},
	{report.RuleUnclosedPipe, resource.CheckPipes},
	{report.RuleDrainedReader, resource.CheckDrained},
	{report.RuleWaitBeforeReceive, resource.CheckWaitsBeforeReceive},
	{report.RuleDeferredError, errcheck.CheckDeferredErrors},
	{report.RuleTypedNil, errcheck.CheckTypedNils},
	{report.RuleRemovalInLoop, misuse.CheckRemovals},
	{report.RuleOverwrittenElement, misuse.CheckReusedBuffers},
	{report.RuleOverwrittenElement, misuse.CheckOverwritten},
	{report.RuleAtomicCheck, resource.CheckAtomicFlags},
	{report.RuleLostFieldWrite, misuse.CheckLostWrites},
	{report.RuleLostResult, misuse.CheckLostResults},
	{report.RuleDeferredNilError, errcheck.CheckDeferredArguments},
	{report.RuleUnitlessDuration, misuse.CheckDurations},
	{report.RuleTrimCutset, misuse.CheckCutsets},
	{report.RuleTimeLayout, misuse.CheckTimeLayouts},
	{report.RuleDecimalFileMode, misuse.CheckFileModes},
	{report.RuleAppendAfterZeros, misuse.CheckAppendAfterZeros},
	{report.RuleCopyToEmpty, misuse.CheckEmptyCopies},
	{report.RuleOtherSliceSort, misuse.CheckOtherSliceSorts},
	{report.RuleLostFraction, misuse.CheckLostFractions},
	{report.RuleRandomMissesLast, misuse.CheckRandomIndexes},
	{report.RuleSwappedErrorTarget, errcheck.CheckSwappedErrors},
	{report.RuleCommandWithArguments, misuse.CheckCommandNames},
	{report.RuleIndexPastCheck, misuse.CheckIndexes},
	{report.RuleWrappedErrorTest, errcheck.CheckWrappedErrors},
	{report.RuleNilResultUse, errcheck.CheckNilResults},
	{report.RuleFailedRetry, errcheck.CheckFailedRetries},
	{report.RuleUncheckedWalkError, errcheck.CheckWalkErrors},
	{report.RuleNilMapWrite, errcheck.CheckNilMapWrites},
	{report.RuleUnreleasedSlot, resource.CheckSlots},
	{report.RuleClosedResult, resource.CheckClosedResults},
	{report.RuleFreshErrorCompare, errcheck.CheckFreshErrors},
	{report.RuleSwappedArguments, misuse.CheckSwappedArguments},
	{report.RuleUnhashedData, misuse.CheckUnhashedData},
	{report.RuleUselessRecover, errcheck.CheckUselessRecovers},
	{report.RuleUnparsedFlag, misuse.CheckUnparsedFlags},
	{report.RuleEndlessMarshal, misuse.CheckEndlessMarshals},
	{report.RuleImpossibleNotFound, errcheck.CheckImpossibleNotFound},
	{report.RuleSQLCount, misuse.CheckSQLCounts},
	{report.RuleShellSyntax, misuse.CheckShellSyntax},
	{report.RuleJoinedURL, misuse.CheckJoinedURLs},
	{report.RuleUselessCount, misuse.CheckUselessCounts},
	{report.RuleLocalTimeAsUTC, misuse.CheckLocalTimeAsUTC},
	{report.RuleWriteToReadOnlyFile, misuse.CheckReadOnlyWrites},
	{report.RuleWrongLetterCase, misuse.CheckLetterCases},
	{report.RuleErrorAsJSON, httpserver.CheckErrorsAsJSON},
	{report.RuleIgnoredTagOption, misuse.CheckTagOptions},
	{report.RuleNoContentBody, httpserver.CheckNoContentBodies},
	{report.RuleMixedTimeUnits, misuse.CheckTimeUnits},
	{report.RuleWrongAddress, misuse.CheckAddresses},
	{report.RuleFatalInHandler, httpserver.CheckFatalHandlers},
	{report.RuleTargetWithoutPointer, httpserver.CheckTargets},
	{report.RuleReplyAfterBind, httpserver.CheckRepliesAfterBind},
	{report.RuleMiddlewareWithoutAbort, httpserver.CheckMiddlewareAborts},
	{report.RuleWildcardCredentials, security.CheckWildcardCredentials},
	{report.RuleEarlyEnv, misuse.CheckEarlyEnv},
	{report.RuleTokenKey, misuse.CheckTokenKeys},
	{report.RuleZeroField, misuse.CheckZeroFields},
	{report.RuleRequestInSQL, security.CheckRequestSQL},
	{report.RuleRequestInPath, security.CheckRequestPaths},
	{report.RuleCountAfterOffset, misuse.CheckCounts},
	{report.RuleRequestInCommand, security.CheckRequestCommands},
	{report.RuleRequestInRedirect, security.CheckRequestRedirects},
	{report.RuleConstantTokenKey, security.CheckConstantKeys},
	{report.RuleTimingCompare, security.CheckMACComparisons},
	{report.RuleArchivePath, security.CheckArchivePaths},
	{report.RuleRequestInHTML, security.CheckRequestHTML},
	{report.RulePlainPassword, security.CheckPlainPasswords},
	{report.RuleWeakPasswordHash, security.CheckWeakPasswordHashes},
	{report.RulePredictableSecret, security.CheckPredictableSecrets},
	{report.RuleReflectedOrigin, security.CheckReflectedOrigins},
	{report.RuleNoneCookie, security.CheckNoneCookies},
	{report.RuleWrongTokenTime, security.CheckTokenTimes},
	{report.RuleConstantIV, security.CheckConstantIVs},
	{report.RuleRequestSetsRole, security.CheckRequestRoles},
	{report.RuleRequestInURL, security.CheckRequestURLs},
	{report.RulePasswordInReply, security.CheckPasswordReplies},
	{report.RuleUncheckedToken, security.CheckUncheckedTokens},
	{report.RuleServedEnvFile, security.CheckServedEnvFiles},
	{report.RuleTokenWithoutEnd, security.CheckTokensWithoutEnd},
	{report.RulePasswordInLog, security.CheckPasswordLogs},
	{report.RuleTokenInLog, security.CheckTokenLogs},
	{report.RuleCodeInReply, security.CheckCodeReplies},
	{report.RulePublicProfiler, security.CheckPublicProfilers},
	{report.RuleIgnoredHashError, security.CheckHashErrors},
	{report.RuleDefaultTokenKey, security.CheckDefaultKeys},
	{report.RuleConstantPassword, security.CheckConstantPasswords},
	{report.RuleReadableCookie, security.CheckReadableCookies},
	{report.RuleRequestTokenInLog, security.CheckRequestTokenLogs},
	{report.RuleKeptCondition, misuse.CheckKeptConditions},
	{report.RuleLooseOr, misuse.CheckLooseOrs},
	{report.RuleLostUpdate, misuse.CheckLostUpdates},
	{report.RuleHostInLink, security.CheckHostLinks},
	{report.RulePlainCookie, security.CheckPlainCookies},
	{report.RuleIgnoredRequest, errcheck.CheckIgnoredRequestErrors},
	{report.RuleLostQueryError, resource.CheckLostQueryErrors},
	{report.RuleRequestStopsServer, security.CheckRequestPanics},
	{report.RuleReusedRequestText, httpserver.CheckReusedTexts},
	{report.RuleUnlimitedMessage, security.CheckMessageLengths},
	{report.RuleOpenWebSocket, security.CheckOpenWebSockets},
	{report.RuleClientStopsServer, security.CheckClientStops},
	{report.RuleWeakRedirectCheck, security.CheckRedirectChecks},
	{report.RuleWeakOriginCheck, security.CheckOriginChecks},
	{report.RuleWeakHostCheck, security.CheckHostChecks},
	{report.RuleTokenForWrongHost, security.CheckTokenHosts},
	{report.RuleTokenFollowsRedirect, security.CheckRedirectTokens},
	{report.RuleWeakPathCheck, security.CheckPathChecks},
	{report.RuleRequestAsOption, security.CheckRequestOptions},
	{report.RuleRequestInMailHeader, security.CheckMailHeaders},
	{report.RuleRequestSizedMemory, security.CheckRequestSizes},
	{report.RuleUnlimitedDecompression, security.CheckDecompression},
	{report.RuleUnlimitedImageSize, security.CheckRequestImages},
	{report.RuleConstantOAuthState, security.CheckConstantStates},
	{report.RuleUnverifiedWebhook, security.CheckWebhooks},
	{report.RuleUnescapedLDAP, security.CheckLDAPFilters},
	{report.RuleRequestPartPanic, security.CheckRequestParts},
	{report.RuleUncheckedDownload, errcheck.CheckDownloads},
	{report.RuleReadableKey, security.CheckPrivateKeys},
	{report.RuleSkippedLogin, security.CheckSkippedLogins},
	{report.RuleMissingSecret, security.CheckMissingSecrets},
	{report.RuleUncheckedUpdate, misuse.CheckUncheckedUpdates},
	{report.RuleOutsideTransaction, resource.CheckTransactions},
	{report.RuleDeferInLoop, resource.CheckDeferInLoops},
}
