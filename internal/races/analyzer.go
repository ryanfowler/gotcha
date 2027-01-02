// Package races is the races module of gotcha: data races that need no
// mutex to be seen.
//
// The lock module infers a guard from the accesses that hold a lock, so
// it says nothing about memory that no code locks. This module looks for
// pairs of accesses that two goroutines can make at the same time:
//
//   - goroutine-race: a go statement starts a goroutine, and the code
//     after it, or a second goroutine, uses the same memory;
//   - close-send-race: one goroutine closes a channel, and another can
//     send on it or close it at the same time;
//   - double-close: a channel is closed more than once on the same path;
//   - send-after-close: a channel is sent on after it was already closed;
//   - pool-use-after-put: an object is used or returned after sync.Pool.Put;
//   - pool-put-after-failed-request: a request body goes back to its pool after
//     the request failed;
//   - write-through-shallow-copy: a write through a copy of a struct changes
//     memory of the original;
//   - append-to-package-slice: append can write to the array of a package
//     variable;
//   - contract-race: a net.Conn or an http.RoundTripper changes a field, and
//     its contract permits a second call at the same time;
//   - mixed-atomic-access: a struct field is used with sync/atomic in
//     one place and without it in another;
//   - test-use-after-end: a goroutine uses a *testing.T, and the test can
//     end before that;
//   - test-fatal-in-goroutine: a goroutine calls Fatal, FailNow, or Skip
//     on a *testing.T or *testing.B;
//   - wg-add-in-goroutine: sync.WaitGroup.Add is called inside a goroutine
//     that Wait can outrun;
//   - wg-add-after-go: sync.WaitGroup.Add is called after a go statement
//     whose goroutine calls Done.
//
// A finding needs positive evidence for each step: the two accesses name
// the same memory, at least one is a write, no common lock is held, and
// no synchronization orders them on at least one path. If one step is not
// certain, as after a call of unknown code, the module stays silent.
//
// The check of a function includes the work of the functions that it
// calls in the same package. Each function has a summary (summary.go): its
// accesses and goroutines, from the view of its caller. The flow of a
// function (flow.go) tells what its paths wait for, and the orders
// (order.go) tell what one instruction waits for. A function that runs its
// argument has a summary for each argument (callback.go). A wait on a
// channel that the goroutine does not use orders nothing (hear.go), and
// neither does any wait if the goroutine signals only on objects that
// its function keeps (audience.go). A call makes an access for certain if
// the accesses of its branches cover each path to a return (cover.go). A
// call of a function that returns the same object each time names that
// object (result.go).
package races

import (
	"cmp"
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Config holds the parameters of the races module.
type Config struct {
	Trace *Trace
	// IncludeTests makes code in _test.go files reportable.
	IncludeTests bool
	// Rules selects which rules to run. A nil map enables all rules.
	Rules map[string]bool
	// IfSupported holds rules whose findings count only if the analysis of the
	// whole program supports their claims. Rules does not hold them.
	IfSupported map[string]bool
	// FactsOnly skips diagnostic checks and only computes and exports
	// cross-package facts (used for non-root dependency packages).
	FactsOnly bool
}

func (c Config) enabled(rule string) bool {
	return c.Rules == nil || c.Rules[rule]
}

// Result is the output of the races module for one package.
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

// Analyzer is the races module with the default configuration.
var Analyzer = NewAnalyzer(Config{})

// MayExportFacts reports whether a FactsOnly races analyzer with cfg could
// possibly export facts for pkg.
func MayExportFacts(cfg Config, pkg *types.Package) bool {
	needGoroutines := cfg.enabled(report.RuleGoroutineRace) || cfg.enabled(report.RuleUnrelatedWait) || cfg.enabled(report.RuleCloseRace) || cfg.enabled(report.RuleTestEnd) || cfg.enabled(report.RuleTestFatal) || cfg.enabled(report.RuleWGAddInGoroutine) || cfg.enabled(report.RuleWGAddAfterGo)
	needPoolFacts := cfg.enabled(report.RulePoolUseAfterPut) || cfg.enabled(report.RulePoolAfterFailure)
	needAtomics := cfg.enabled(report.RuleMixedAtomic)
	return (needGoroutines || needAtomics || needPoolFacts) && !skipFactPkg(pkg.Path())
}

// NewAnalyzer returns a races analyzer with the given configuration.
func NewAnalyzer(cfg Config) *analysis.Analyzer {
	cfg.Rules = maps.Clone(cfg.Rules)
	cfg.IfSupported = maps.Clone(cfg.IfSupported)
	requires := []*analysis.Analyzer{report.MetaAnalyzer, syntaxAnalyzer, engine.Analyzer, lockset.Analyzer, outcome.Analyzer}
	if cfg.FactsOnly {
		requires = []*analysis.Analyzer{engine.Analyzer, lockset.AccessAnalyzer, outcome.Analyzer}
	}
	return &analysis.Analyzer{
		Name:       "gotcharaces",
		Doc:        "reports data races that need no mutex to be seen",
		Requires:   requires,
		FactTypes:  []analysis.Fact{new(facts.RaceSummary), new(facts.AtomicFields)},
		ResultType: reflect.TypeFor[*Result](),
		Run: func(pass *analysis.Pass) (any, error) {
			needGoroutines := cfg.enabled(report.RuleGoroutineRace) || cfg.enabled(report.RuleUnrelatedWait) || cfg.enabled(report.RuleCloseRace) || cfg.enabled(report.RuleTestEnd) || cfg.enabled(report.RuleTestFatal) || cfg.enabled(report.RuleWGAddInGoroutine) || cfg.enabled(report.RuleWGAddAfterGo)
			needCloseChecks := !cfg.FactsOnly && (cfg.enabled(report.RuleDoubleClose) || cfg.enabled(report.RuleSendAfterClose))
			needPoolFacts := cfg.enabled(report.RulePoolUseAfterPut) || cfg.enabled(report.RulePoolAfterFailure)
			needPoolChecks := !cfg.FactsOnly && needPoolFacts
			// Accesses in two packages have no claim, so support needs no facts.
			needAtomics := cfg.enabled(report.RuleMixedAtomic) || !cfg.FactsOnly && cfg.IfSupported[report.RuleMixedAtomic]
			if cfg.FactsOnly && !MayExportFacts(cfg, pass.Pkg) {
				return &Result{}, nil
			}
			prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
			c := &checker{
				pass:     pass,
				cfg:      cfg,
				prog:     prog,
				locks:    make(map[*ssa.Function]*lockset.FuncAccesses),
				orders:   newOrders(pass, prog),
				outcomes: pass.ResultOf[outcome.Analyzer].(*outcome.Results),
				summaryState: summaryState{
					flows:       make(map[*ssa.Function]*flow),
					summaries:   make(map[summaryKey]*summary),
					contexts:    make(map[*ssa.Function]int),
					sameResults: make(map[*ssa.Function]*engine.Location),
					reached:     make(map[summaryKey]map[*ssa.Function]bool),
					runWaits:    make(map[summaryKey][]ssa.Instruction),
					helperChans: make(map[helperKey][]helperChanClose),
				},
				reportState: reportState{
					reported:   make(map[token.Pos]bool),
					pairs:      make(map[[2]token.Pos]bool),
					startersAt: make(map[token.Pos]int),
					meter:      newMeter(cfg),
				},
			}
			c.servesDefault = sync.OnceValue(func() bool { return prog.Serving().Default })
			c.baseLocator = engine.Locator{Stable: c.stable, StableMap: c.stableMap, Result: c.resultLocation}
			if cfg.FactsOnly {
				accesses := pass.ResultOf[lockset.AccessAnalyzer].(*lockset.Accesses)
				c.foreignLocks = accesses.ForeignSummaries
				for _, fa := range accesses.Funcs {
					c.locks[fa.Fn] = fa
				}
			} else {
				c.syntax = pass.ResultOf[syntaxAnalyzer].(*syntaxMeta)
				c.infos = make(map[*ssa.Function]*lockset.FuncInfo)
				locks := pass.ResultOf[lockset.Analyzer].(*lockset.Result)
				c.foreignLocks = locks.ForeignSummaries
				for _, fi := range locks.Funcs {
					c.locks[fi.Fn], c.infos[fi.Fn] = &fi.FuncAccesses, fi
				}
			}
			if needGoroutines || needAtomics || needCloseChecks {
				c.findReassigned()
			}
			if needGoroutines || needPoolFacts {
				c.poolWrappers = c.findPoolPutWrappers()
			}
			if needGoroutines {
				starts := c.starters()
				c.starterFns = starts
				visit := c.checkGoroutines
				if cfg.FactsOnly {
					visit = c.relay
				}
				for _, fn := range prog.Funcs {
					if starts[fn] && !c.skip(fn.Pos()) {
						visit(c.summary(fn, nil))
					}
				}
				for _, s := range c.special {
					visit(s)
				}
				for _, check := range c.undecidedPairs {
					check()
				}
				c.exportFacts()
			} else if needPoolFacts {
				c.exportPoolFacts()
			}
			if needCloseChecks {
				c.checkChannelClose()
			}
			if needPoolChecks {
				c.checkPoolUseAfterPut()
			}
			if !cfg.FactsOnly && cfg.enabled(report.RuleWriteAfterCopy) {
				c.checkShallowCopies()
			}
			if !cfg.FactsOnly && cfg.enabled(report.RulePackageAppend) {
				c.checkSharedAppends()
			}
			if !cfg.FactsOnly && cfg.enabled(report.RuleContractRace) {
				c.checkContracts()
			}
			if needAtomics {
				if cfg.FactsOnly {
					c.exportAtomicsOnly()
				} else {
					c.checkAtomics()
				}
			}
			if cfg.Trace != nil && !cfg.FactsOnly {
				for _, name := range c.syntax.fileNames {
					cfg.Trace.markFile(name)
				}
				cfg.Trace.collect(pass.Fset, c.meter)
			}
			c.meter.write(pass.Pkg.Path())
			return &Result{Findings: outcome.WithRun(c.outcomes, c.findings)}, nil
		},
	}
}

// checker holds the state of one pass, grouped by subsystem.
type checker struct {
	pass   *analysis.Pass
	cfg    Config
	prog   *engine.Program
	syntax *syntaxMeta // nil if the pass makes only facts
	locks  map[*ssa.Function]*lockset.FuncAccesses
	infos  map[*ssa.Function]*lockset.FuncInfo // nil if the pass makes only facts
	// foreignLocks has the lock summaries of the functions of other packages that the package calls.
	foreignLocks map[*types.Func]*facts.LockSummary
	orders       *orders
	outcomes     *outcome.Results
	// setters holds the functions that give each field a value; see setElsewhere. It is nil before the first use.
	setters map[engine.FieldKey][]*ssa.Function

	summaryState
	syncState
	cacheState
	reportState
}

// summaryState holds per-function flow, interprocedural summary, and selective
// refinement caches.
type summaryState struct {
	flows            map[*ssa.Function]*flow
	summaries        map[summaryKey]*summary
	buffers          [][]access            // see takeBuffer
	contexts         map[*ssa.Function]int // the number of contexts of each function in summaries
	refinedContexts  map[*ssa.Function]int // same for refinedSummaries
	sameResults      map[*ssa.Function]*engine.Location
	reached          map[summaryKey]map[*ssa.Function]bool // see runs
	helperChans      map[helperKey][]helperChanClose       // see chansIn
	runWaits         map[summaryKey][]ssa.Instruction      // see waitsIn
	waitsOf          *summary                              // see waitsWith
	waitsByUser      map[*ssa.Function][][]ssa.Instruction
	special          []*summary              // summaries that have a context and goroutines
	refined          bool                    // true while selectively refining a truncated starter
	refinements      int                     // number of selective refinements performed in this package
	refinedSummaries map[summaryKey]*summary // shared refined summary cache per package
}

// syncState holds lazily computed channel, WaitGroup, pool, confinement, and
// goroutine-starter metadata for the package.
type syncState struct {
	fieldChans   map[engine.FieldKey]*fieldChanInfo       // closed-world unexported channel fields
	starterFns   map[*ssa.Function]bool                   // functions that start a goroutine, directly or via callees
	singleCalls  map[*ssa.Function]*ssa.Call              // lazy direct call index; nil entries have multiple calls
	stableMaps   map[*ssa.MakeMap]bool                    // cached immutable-after-init local maps
	localWGs     map[*ssa.Alloc]*localWGInfo              // cached local WaitGroup inspections
	fieldWGs     map[engine.FieldKey]*fieldWGInfo         // closed-world unexported WaitGroup fields
	initInv      *initInvariants                          // constructor invariants for unexported structs
	poolWrappers map[*ssa.Function]int                    // local sync.Pool.Put wrappers -> param index
	confinedObjs map[*ssa.Function]*confined              // see confinedIn
	called       map[*ssa.Function]map[*ssa.Function]bool // see calls
	audiences    map[audienceKey]*audience                // see audience
	allFollowed  map[*summary]bool                        // see followed
	idle         *bool                                    // see waitsForIdle
	lockUsers    map[*ssa.Function]map[lockName]lockUse   // see usesOf
}

// cacheState holds memoized lookup tables for stability, locks, branches, and
// FileSet positions.
type cacheState struct {
	// reassigned and reassignedGlobals hold the fields and package
	// variables that the package changes after construction. Memory
	// behind such a pointer is not the same memory at two times.
	reassigned        map[engine.FieldKey]bool
	reassignedGlobals map[*ssa.Global]bool
	replaced          map[engine.FieldKey][]*ssa.Store // the stores to private objects; see doubtOfPointer
	// looseGlobals and looseFields are filled by findLooseCells.
	looseGlobals map[*ssa.Global]bool
	looseFields  map[engine.FieldKey]bool

	// Cached base locator for ctx == nil, avoiding per-call method-value
	// closure allocations for c.stable and c.stableMap.
	baseLocator engine.Locator

	// Per-block caches for noteSplit and claims, which depend only on the
	// instruction's basic block (and its dominating branch guards).
	blockSplits map[*ssa.BasicBlock]blockSplit
	blockClaims map[*ssa.BasicBlock]engine.Turn
	// servesDefault reports whether the package has a server that uses http.DefaultServeMux.
	servesDefault func() bool
	// resetFields caches the results of canReset.
	resetFields map[*types.Var]bool
	// onceAt caches the results of once.
	onceAt map[ssa.Instruction]bool
	// Per-function cache for heldIn.
	heldCache map[*ssa.Function]map[ssa.Instruction]heldLocks

	// Cached last FileSet lookup for checker.before, avoiding shared FileSet
	// RWMutex contention across workers when comparing positions in the same file.
	lastFile *token.File
	lastBase token.Pos
	lastEnd  token.Pos
}

// reportState holds deduplication sets, collected findings, and silence metrics.
type reportState struct {
	meter      *meter // nil if the measurement is off; see silence.go
	reported   map[token.Pos]bool
	pairs      map[[2]token.Pos]bool // the races that have a finding
	startersAt map[token.Pos]int     // the index in findings of the finding with Starters at a position
	findings   []claim.Finding
	// named has the operations of the package with the names of their objects; see unrelated.go. undecidedPairs has the checks that need
	// it. They run last, so that a pair has only one finding.
	named          *engine.Signals
	namedAfter     map[ssa.Instruction][]engine.Signal // see operationsAfter
	namedRelays    [][]engine.Signal                   // see farRelays
	namedSpeakers  map[speakerKey]*spoken              // see spokenAfter
	namedGroups    map[*summary][]relayGroup           // see relayGroups
	frameFuncs     map[*ssa.Function][]*ssa.Function   // functions grouped by engine.Frame
	undecidedPairs []func()
}

// findReassigned fills reassigned and reassignedGlobals.
func (c *checker) findReassigned() {
	c.reassigned = make(map[engine.FieldKey]bool)
	c.reassignedGlobals = make(map[*ssa.Global]bool)
	c.replaced = make(map[engine.FieldKey][]*ssa.Store)
	for _, fn := range c.prog.Funcs {
		// A store to a new object is construction. Package lockset also
		// knows the objects that a constructor helper gets.
		var private map[*ssa.FieldAddr]bool
		privateBuilt := false
		var fresh engine.Freshness
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				store, ok := instr.(*ssa.Store)
				if !ok {
					continue
				}
				switch addr := store.Addr.(type) {
				case *ssa.FieldAddr:
					key, ok := engine.ResolveFieldKey(addr)
					if !ok || c.reassigned[key] {
						continue
					}
					if !privateBuilt {
						privateBuilt = true
						// Each FieldAddr has at most one Touch in fi.Touches.
						if fi := c.locks[fn]; fi != nil {
							for _, t := range fi.Touches {
								if t.Private && t.Kind == facts.AccessWrite {
									if private == nil {
										private = make(map[*ssa.FieldAddr]bool)
									}
									private[t.Addr] = true
								}
							}
						}
					}
					if private[addr] || fresh.Private(addr, store) {
						c.replaced[key] = append(c.replaced[key], store)
					} else {
						c.reassigned[key] = true
					}
				case *ssa.Global:
					if !strings.HasPrefix(fn.Name(), "init#") {
						c.reassignedGlobals[addr] = true
					}
				}
			}
		}
	}
}

// stable reports whether the pointer stored at addr never changes after
// the owner of addr is built. Only the package that declares a field or
// variable is known to assign it.
func (c *checker) stable(addr ssa.Value) bool {
	switch x := addr.(type) {
	case *ssa.FieldAddr:
		key, ok := engine.ResolveFieldKey(x)
		return ok && key.PkgPath == c.pass.Pkg.Path() && !c.reassigned[key]
	case *ssa.Global:
		return x.Pkg == c.prog.SSA.Pkg && !c.reassignedGlobals[x]
	}
	return false
}

// skip reports whether code at pos is test code that must not count.
func (c *checker) skip(pos token.Pos) bool {
	return !c.cfg.IncludeTests && strings.HasSuffix(c.pass.Fset.Position(pos).Filename, "_test.go")
}

// emit reports one finding. A position is reported once.
func (c *checker) emit(fn *ssa.Function, rule string, pos token.Pos, what, title, msg string, evidence []report.Evidence) *claim.Finding {
	return c.emitClaim(fn, rule, pos, what, title, msg, evidence, nil, nil)
}

// emitClaim reports one finding with optional suggested fixes, and with a claim
// that the whole program can prove, or nil. The caller can add to the impact of
// the result. The result is nil if there is no new finding.
func (c *checker) emitClaim(fn *ssa.Function, rule string, pos token.Pos, what, title, msg string, evidence []report.Evidence, fixes []analysis.SuggestedFix, about *claim.Claim) *claim.Finding {
	if c.reported[pos] || c.skip(pos) {
		return nil
	}
	if !c.cfg.enabled(rule) {
		if !c.cfg.IfSupported[rule] {
			return nil
		}
		about = claim.NeedSupport(about)
	}
	symbol := engine.Frame(fn).RelString(c.pass.Pkg) + ":" + what
	f := report.EmitWithFixes(c.pass, rule, pos, symbol, msg, evidence, fixes)
	f.Title = title
	found := claim.Of(f, about)
	if found.Final() {
		c.reported[pos] = true
	}
	c.findings = append(c.findings, found)
	if rule == report.RuleMixedAtomic || rule == report.RulePoolUseAfterPut {
		c.traceAt(pos, "%s: %s reported", rule, what)
	}
	return &c.findings[len(c.findings)-1]
}

// emitTogether is emit for a defect that needs several steps in one function. It reports nothing if no run does all the
// steps, and it names the condition that possibly prevents this.
func (c *checker) emitTogether(steps []ssa.Instruction, rule string, pos token.Pos, what, title, msg string, evidence []report.Evidence) *claim.Finding {
	assumptions, possible := c.outcomes.Together(steps...)
	if !possible {
		return nil
	}
	for _, step := range steps { // Together takes it that a run gets to the first step
		doubt, found := c.outcomes.DoubtAt(step)
		if !found {
			return nil
		}
		if doubt != "" && !slices.Contains(assumptions, doubt) {
			assumptions = append(assumptions, doubt)
		}
	}
	return assume(c.emit(steps[0].Parent(), rule, pos, what, title, msg, evidence), assumptions)
}

// assume adds assumptions to f, which can be nil.
func assume(f *claim.Finding, assumptions []string) *claim.Finding {
	if f != nil {
		for _, text := range assumptions {
			f.Assume(text)
		}
	}
	return f
}

// at formats a position for a message, as "store.go:42".
func (c *checker) at(pos token.Pos) string {
	p := c.pass.Fset.Position(pos)
	return fmt.Sprintf("%s:%d", filepath.Base(p.Filename), p.Line)
}

func (c *checker) fileOf(p token.Pos) *token.File {
	if !p.IsValid() {
		return nil
	}
	if c.lastFile != nil && p >= c.lastBase && p <= c.lastEnd {
		return c.lastFile
	}
	f := c.pass.Fset.File(p)
	if f != nil {
		c.lastFile = f
		c.lastBase = token.Pos(f.Base())
		c.lastEnd = token.Pos(f.Base() + f.Size())
	}
	return f
}

// before orders positions by physical file name and offset. The order of
// token.Pos values is not stable: it follows the order in which the loader
// parsed the files.
func (c *checker) before(a, b token.Pos) int {
	if a == b {
		return 0
	}
	fa, fb := c.fileOf(a), c.fileOf(b)
	if fa == fb {
		if fa == nil {
			return 0
		}
		return cmp.Compare(a, b)
	}
	if fa == nil {
		return -1
	}
	if fb == nil {
		return 1
	}
	return cmp.Or(cmp.Compare(fa.Name(), fb.Name()), cmp.Compare(fa.Offset(a), fb.Offset(b)))
}

// sortBy sorts items by a position.
func sortBy[T any](c *checker, items []T, pos func(T) token.Pos) {
	if len(items) <= 1 {
		return
	}
	slices.SortStableFunc(items, func(a, b T) int { return c.before(pos(a), pos(b)) })
}
