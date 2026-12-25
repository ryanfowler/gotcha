// Package leaks is the analyzer for the modules leaks and security of gotcha. It
// finds goroutines and resources that nothing ends, mistakes in the use of common
// packages, and vulnerabilities.
//
// The table checks connects each rule to the code that looks for it. The catalog
// report.Rules describes the rules.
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

	"github.com/ryanfowler/gotcha/internal/claim"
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
	Findings []claim.Finding
}

// Analyzer is the leaks module with the default configuration.
var Analyzer = NewAnalyzer(Config{})

// NewAnalyzer returns a leaks analyzer with the given configuration.
func NewAnalyzer(cfg Config) *analysis.Analyzer {
	cfg.Rules = maps.Clone(cfg.Rules)
	return &analysis.Analyzer{
		Name:       "gotchaleaks",
		Doc:        report.AnalyzerDoc("reports leaks of goroutines and resources, mistakes in the use of common packages, and vulnerabilities", report.ModuleLeaks, report.ModuleSecurity),
		Requires:   []*analysis.Analyzer{engine.Syntax, engine.Analyzer, HelperAnalyzer, FailureAnalyzer, NilErrorAnalyzer, NilResultAnalyzer, ContextAnalyzer, EnvAnalyzer},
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
			for _, check := range checks {
				if cfg.enabled(check.rule) {
					check.run(c)
				}
			}
			return &Result{Findings: c.findings}, nil
		},
	}
}

// checks has the code that looks for the findings of each rule. A rule can have
// several checks. The order is important: a position has at most one finding, and
// the first check that reports it wins.
var checks = []struct {
	rule string
	run  func(*checker)
}{
	{report.RuleGoroutineLeak, (*checker).checkGoroutineLeaks},
	{report.RuleGoroutineLeak, (*checker).checkStuckReceivers},
	{report.RuleGoroutineLeak, (*checker).checkStoppedTickers},
	{report.RuleMissingSignal, (*checker).checkMissingSignals},
	{report.RuleShutdownWait, (*checker).checkShutdowns},
	{report.RuleRequestUse, (*checker).checkRequestUses},
	{report.RuleHTTPBodyLeak, (*checker).checkHTTPBodyLeaks},
	{report.RuleResourceLeak, (*checker).checkResources},
	{report.RuleUseAfterError, (*checker).checkUsesAfterError},
	{report.RuleEarlyUse, (*checker).checkEarlyUses},
	{report.RuleAfterCancel, (*checker).checkAfterCancel},
	{report.RuleAfterCancel, (*checker).checkCanceledGoroutines},
	{report.RuleEndedContext, (*checker).checkEndedContexts},
	{report.RuleReplyAfterError, (*checker).checkRepliesAfterError},
	{report.RuleHeaderAfterReply, (*checker).checkLateHeaders},
	{report.RuleIterationError, (*checker).checkIterations},
	{report.RuleCommitError, (*checker).checkCommits},
	{report.RuleStaleError, (*checker).checkStaleErrors},
	{report.RuleNilError, (*checker).checkNilErrors},
	{report.RuleNilUse, (*checker).checkNilUses},
	{report.RuleShadowedError, (*checker).checkShadowedErrors},
	{report.RuleOnceError, (*checker).checkOnceErrors},
	{report.RuleUnflushedWriter, (*checker).checkFlushes},
	{report.RuleMissingTruncate, (*checker).checkTruncates},
	{report.RuleTransportPerCall, (*checker).checkTransports},
	{report.RuleShortRead, (*checker).checkShortReads},
	{report.RuleWaitBeforeRead, (*checker).checkPipeReads},
	{report.RuleSpinAfterDone, (*checker).checkSpins},
	{report.RuleBusyWait, (*checker).checkBusyWaits},
	{report.RuleUnclosedPipe, (*checker).checkPipes},
	{report.RuleDrainedReader, (*checker).checkDrained},
	{report.RuleWaitBeforeReceive, (*checker).checkWaitsBeforeReceive},
	{report.RuleDeferredError, (*checker).checkDeferredErrors},
	{report.RuleTypedNil, (*checker).checkTypedNils},
	{report.RuleRemovalInLoop, (*checker).checkRemovals},
	{report.RuleOverwrittenElement, (*checker).checkReusedBuffers},
	{report.RuleOverwrittenElement, (*checker).checkOverwritten},
	{report.RuleAtomicCheck, (*checker).checkAtomicFlags},
	{report.RuleLostFieldWrite, (*checker).checkLostWrites},
	{report.RuleLostResult, (*checker).checkLostResults},
	{report.RuleDeferredNilError, (*checker).checkDeferredArguments},
	{report.RuleUnitlessDuration, (*checker).checkDurations},
	{report.RuleTrimCutset, (*checker).checkCutsets},
	{report.RuleTimeLayout, (*checker).checkTimeLayouts},
	{report.RuleDecimalFileMode, (*checker).checkFileModes},
	{report.RuleAppendAfterZeros, (*checker).checkAppendAfterZeros},
	{report.RuleCopyToEmpty, (*checker).checkEmptyCopies},
	{report.RuleOtherSliceSort, (*checker).checkOtherSliceSorts},
	{report.RuleLostFraction, (*checker).checkLostFractions},
	{report.RuleRandomMissesLast, (*checker).checkRandomIndexes},
	{report.RuleSwappedErrorTarget, (*checker).checkSwappedErrors},
	{report.RuleCommandWithArguments, (*checker).checkCommandNames},
	{report.RuleAlwaysTrueCheck, (*checker).checkContradictions},
	{report.RuleInvertedGuard, (*checker).checkInvertedGuards},
	{report.RuleIndexPastCheck, (*checker).checkIndexes},
	{report.RuleUncheckedSearch, (*checker).checkSeparators},
	{report.RuleDurationProduct, (*checker).checkDurationProducts},
	{report.RuleWrappedErrorTest, (*checker).checkWrappedErrors},
	{report.RuleNilResultUse, (*checker).checkNilResults},
	{report.RuleFailedRetry, (*checker).checkFailedRetries},
	{report.RuleUncheckedWalkError, (*checker).checkWalkErrors},
	{report.RuleNilMapWrite, (*checker).checkNilMapWrites},
	{report.RuleUnreleasedSlot, (*checker).checkSlots},
	{report.RuleStuckFlag, (*checker).checkStuckFlags},
	{report.RuleClosedResult, (*checker).checkClosedResults},
	{report.RuleFreshErrorCompare, (*checker).checkFreshErrors},
	{report.RuleRangeVariableChange, (*checker).checkRangeChanges},
	{report.RuleSwappedArguments, (*checker).checkSwappedArguments},
	{report.RuleChainedContext, (*checker).checkChainedContexts},
	{report.RuleUnhashedData, (*checker).checkUnhashedData},
	{report.RuleUselessRecover, (*checker).checkUselessRecovers},
	{report.RuleUnparsedFlag, (*checker).checkUnparsedFlags},
	{report.RuleEndlessMarshal, (*checker).checkEndlessMarshals},
	{report.RuleLostBuffer, (*checker).checkLostBuffers},
	{report.RuleImpossibleNotFound, (*checker).checkImpossibleNotFound},
	{report.RuleSQLCount, (*checker).checkSQLCounts},
	{report.RuleShellSyntax, (*checker).checkShellSyntax},
	{report.RuleJoinedURL, (*checker).checkJoinedURLs},
	{report.RuleUselessCount, (*checker).checkUselessCounts},
	{report.RuleLocalTimeAsUTC, (*checker).checkLocalTimeAsUTC},
	{report.RuleRefusedCommand, (*checker).checkRefusedCommands},
	{report.RuleWriteToReadOnlyFile, (*checker).checkReadOnlyWrites},
	{report.RuleWrongLetterCase, (*checker).checkLetterCases},
	{report.RuleUntrimmedLine, (*checker).checkUntrimmedLines},
	{report.RuleRecursiveGlob, (*checker).checkRecursiveGlobs},
	{report.RuleErrorAsJSON, (*checker).checkErrorsAsJSON},
	{report.RuleIgnoredTagOption, (*checker).checkTagOptions},
	{report.RuleNoContentBody, (*checker).checkNoContentBodies},
	{report.RuleMixedTimeUnits, (*checker).checkTimeUnits},
	{report.RuleWrongAddress, (*checker).checkAddresses},
	{report.RuleFatalInHandler, (*checker).checkFatalHandlers},
	{report.RuleEmptyJSON, (*checker).checkEmptyJSON},
	{report.RuleTargetWithoutPointer, (*checker).checkTargets},
	{report.RuleReplyAfterBind, (*checker).checkRepliesAfterBind},
	{report.RuleMiddlewareWithoutAbort, (*checker).checkMiddlewareAborts},
	{report.RuleWildcardCredentials, (*checker).checkWildcardCredentials},
	{report.RuleEarlyEnv, (*checker).checkEarlyEnv},
	{report.RuleTokenKey, (*checker).checkTokenKeys},
	{report.RuleZeroField, (*checker).checkZeroFields},
	{report.RuleRequestInSQL, (*checker).checkRequestSQL},
	{report.RuleRequestInPath, (*checker).checkRequestPaths},
	{report.RuleCountAfterOffset, (*checker).checkCounts},
	{report.RuleRequestInCommand, (*checker).checkRequestCommands},
	{report.RuleRequestInRedirect, (*checker).checkRequestRedirects},
	{report.RuleConstantTokenKey, (*checker).checkConstantKeys},
	{report.RuleTimingCompare, (*checker).checkMACComparisons},
	{report.RuleArchivePath, (*checker).checkArchivePaths},
	{report.RuleRequestInHTML, (*checker).checkRequestHTML},
	{report.RulePlainPassword, (*checker).checkPlainPasswords},
	{report.RuleWeakPasswordHash, (*checker).checkWeakPasswordHashes},
	{report.RulePredictableSecret, (*checker).checkPredictableSecrets},
	{report.RuleReflectedOrigin, (*checker).checkReflectedOrigins},
	{report.RuleNoneCookie, (*checker).checkNoneCookies},
	{report.RuleWrongTokenTime, (*checker).checkTokenTimes},
	{report.RuleConstantIV, (*checker).checkConstantIVs},
	{report.RuleRequestSetsRole, (*checker).checkRequestRoles},
	{report.RuleOutsideTransaction, (*checker).checkTransactions},
	{report.RuleDeferInLoop, (*checker).checkDeferInLoops},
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
	findings      []claim.Finding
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

func (c *checker) emit(fn *ssa.Function, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence) *claim.Finding {
	return c.emitIn(engine.Frame(fn).RelString(c.pass.Pkg), rule, pos, symbol, title, msg, evidence)
}

// emitIn is like emit, for a finding that is in the declaration with the name owner.
func (c *checker) emitIn(owner, rule string, pos token.Pos, symbol, title, msg string, evidence []report.Evidence) *claim.Finding {
	if !c.cfg.enabled(rule) || !pos.IsValid() || c.skip(pos) || c.reported[pos] {
		return nil
	}
	c.reported[pos] = true
	f := report.Emit(c.pass, rule, pos, symbol, msg, evidence)
	f.Title = title
	f.Struct = owner
	c.findings = append(c.findings, claim.Of(f, nil))
	return &c.findings[len(c.findings)-1]
}

func unreachableBlock(b *ssa.BasicBlock) bool {
	if b == nil {
		return true
	}
	fn := b.Parent()
	return b == fn.Recover || (b != fn.Blocks[0] && len(b.Preds) == 0)
}
