package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
	"github.com/ryanfowler/gotcha/internal/tty"
)

// options select and tune the analysis. The subcommands check and
// serve share them.
type options struct {
	locks         locks.Config
	includeTests  bool
	enable        string
	disable       string
	configPath    string
	cache         bool
	cacheExplicit bool
	cacheDir      string
	color         string // value of the -color flag
	// status shows the stage of the run to the user. It can be nil.
	status *status
}

// register adds the analysis flags to a flag set.
func (o *options) register(fs *flag.FlagSet) {
	o.locks = locks.DefaultConfig()
	o.color = tty.ColorAuto
	fs.Func("color", "`mode` of the colors in the output: auto, always, or never; the default is auto, which uses colors on a terminal if the environment variable NO_COLOR is not set",
		func(mode string) error {
			if mode != tty.ColorAuto && mode != tty.ColorAlways && mode != tty.ColorNever {
				return errors.New("use auto, always, or never")
			}
			o.color = mode
			return nil
		})
	fs.StringVar(&o.configPath, "config", "",
		"path to a .gotcha.json config file; by default gotcha searches upward to the repository root; pass -config=\"\" to disable")
	fs.BoolVar(&o.cache, "cache", false,
		"enable the on-disk incremental analysis cache (defaults to $GOTCHA_CACHE or the user cache directory)")
	fs.StringVar(&o.cacheDir, "cache-dir", "",
		"enable the incremental analysis cache in this directory (implies -cache; pass \"off\" to disable)")
	fs.IntVar(&o.locks.MinAccesses, "min-accesses", o.locks.MinAccesses,
		"smallest number of accesses to a field for which a guard is inferred")
	fs.Float64Var(&o.locks.DominanceRatio, "dominance-ratio", o.locks.DominanceRatio,
		"smallest share of the accesses to a field that must hold the same lock")
	fs.BoolVar(&o.includeTests, "include-tests", false,
		"analyze _test.go files too")
	fs.StringVar(&o.enable, "enable", "",
		"comma-separated modules (locks, unsafe, races) or rules to run; the default is all modules. The rules "+
			strings.Join(report.OptInRules(), " and ")+" can report correct code; they run only if this list names them")
	fs.StringVar(&o.disable, "disable", "",
		"comma-separated modules (locks, unsafe, races) or rules not to run")
}

// suite returns the analyzers and the rules that the options select.
func (o *options) suite() (*suite.Suite, error) {
	return suite.New(suite.Config{
		Locks:        o.locks,
		IncludeTests: o.includeTests,
		Enable:       strings.Split(o.enable, ","),
		Disable:      strings.Split(o.disable, ","),
	})
}

// load loads the packages that the patterns name. It returns the
// packages that compile. A package that does not compile, or that
// imports one, has no reliable analysis: broken names these packages
// and gives their errors.
func load(o *options, patterns []string) (pkgs []*packages.Package, broken, err error) {
	for _, pattern := range patterns {
		if strings.HasPrefix(pattern, "-") {
			return nil, nil, fmt.Errorf("the flag %s is after a package; put the flags before the packages", pattern)
		}
	}
	o.status.set("loading packages")
	all, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax | packages.NeedModule, Tests: o.includeTests}, patterns...)
	if err != nil {
		return nil, nil, err
	}
	if len(all) == 0 {
		return nil, nil, fmt.Errorf("no packages match %s", strings.Join(patterns, " "))
	}
	// With tests, the loader gives a package p two times: alone, and
	// as the variant "p [p.test]" that also has the test files of the
	// package. The variant has all the code of p, so p alone would
	// only repeat its findings.
	variants := make(map[string]bool)
	for _, pkg := range all {
		if id, _, ok := strings.Cut(pkg.ID, " ["); ok {
			variants[id] = true
		}
	}
	all = slices.DeleteFunc(all, func(pkg *packages.Package) bool { return variants[pkg.ID] })

	var skipped []string
	for _, pkg := range all {
		if pkg.IllTyped || len(pkg.Errors) > 0 {
			skipped = append(skipped, pkg.ID)
		} else {
			pkgs = append(pkgs, pkg)
		}
	}
	if len(skipped) == 0 {
		return pkgs, nil, nil
	}
	return pkgs, fmt.Errorf("packages with errors: %s\n%s", strings.Join(skipped, ", "), loadErrors(all)), nil
}

// analyzePerPackage runs the analyzers of the suite on pkgs and returns
// per-package findings (after inline //gotcha:ignore filtering) and
// lock matrices.
func analyzePerPackage(s *suite.Suite, pkgs []*packages.Package) (map[*packages.Package][]report.Finding, map[*packages.Package][]report.LockMatrixReport, error) {
	graph, err := checker.Analyze(s.Analyzers, pkgs, nil)
	if err != nil {
		return nil, nil, err
	}

	pkgSet := make(map[*packages.Package]bool, len(pkgs))
	for _, pkg := range pkgs {
		pkgSet[pkg] = true
	}
	byPkgFindings := make(map[*packages.Package][]report.Finding, len(pkgs))
	byPkgMatrices := make(map[*packages.Package][]report.LockMatrixReport, len(pkgs))
	for act := range graph.All() {
		if !pkgSet[act.Package] {
			continue
		}
		if act.Err != nil {
			return nil, nil, fmt.Errorf("%s: %w", act, act.Err)
		}
		byPkgFindings[act.Package] = append(byPkgFindings[act.Package], s.Findings(act.Result)...)
		byPkgMatrices[act.Package] = append(byPkgMatrices[act.Package], s.Matrices(act.Result)...)
	}
	for _, pkg := range pkgs {
		ignores := &report.IgnoreSet{}
		ignores.AddFiles(pkg.Fset, pkg.Syntax)
		byPkgFindings[pkg], _ = ignores.Filter(byPkgFindings[pkg])
	}
	return byPkgFindings, byPkgMatrices, nil
}

// analyze runs the analyzers of the suite on the packages and returns
// the findings and the lock matrices. The findings are sorted and have
// identifiers.
func analyze(o *options, s *suite.Suite, pkgs []*packages.Package) (*report.Report, error) {
	o.status.set("analyzing " + plural(len(pkgs), "package"))
	byPkgFindings, byPkgMatrices, err := analyzePerPackage(s, pkgs)
	if err != nil {
		return nil, err
	}
	var findings []report.Finding
	var matrices []report.LockMatrixReport
	for _, pkg := range pkgs {
		findings = append(findings, byPkgFindings[pkg]...)
		matrices = append(matrices, byPkgMatrices[pkg]...)
	}
	slices.SortFunc(matrices, func(a, b report.LockMatrixReport) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Struct, b.Struct))
	})
	rep := report.NewReport(report.Prepare(findings), matrices, sourceRoot(pkgs))
	rep.Packages = len(pkgs)
	return rep, nil
}

// loadAndAnalyze loads and analyzes patterns, reusing cached per-package
// results when caching is enabled and package contents (and transitive
// dependencies) have not changed.
func loadAndAnalyze(o *options, s *suite.Suite, patterns []string) (rep *report.Report, broken, err error) {
	cache := openDiskCache(o, s)
	if cache == nil {
		pkgs, broken, err := load(o, patterns)
		if err != nil {
			return nil, nil, err
		}
		if len(pkgs) == 0 {
			return nil, broken, nil
		}
		rep, err = analyze(o, s, pkgs)
		return rep, broken, err
	}
	for _, pattern := range patterns {
		if strings.HasPrefix(pattern, "-") {
			return nil, nil, fmt.Errorf("the flag %s is after a package; put the flags before the packages", pattern)
		}
	}

	// Phase 1: fast metadata load (no parsing/typechecking) to compute
	// transitive content hashes for every target package.
	metaMode := packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
		packages.NeedImports | packages.NeedDeps | packages.NeedModule
	o.status.set("loading packages")
	metaAll, err := packages.Load(&packages.Config{Mode: metaMode, Tests: o.includeTests}, patterns...)
	if err != nil {
		return nil, nil, err
	}
	if len(metaAll) == 0 {
		return nil, nil, fmt.Errorf("no packages match %s", strings.Join(patterns, " "))
	}
	variants := make(map[string]bool)
	for _, pkg := range metaAll {
		if id, _, ok := strings.Cut(pkg.ID, " ["); ok {
			variants[id] = true
		}
	}
	metaAll = slices.DeleteFunc(metaAll, func(pkg *packages.Package) bool { return variants[pkg.ID] })

	var findings []report.Finding
	var matrices []report.LockMatrixReport
	analyzedCount := 0

	missedIDs := make(map[string]string) // pkg.ID -> cache key ("" if uncacheable)
	missedDirSet := make(map[string]bool)
	fallbackPatterns := false
	for _, pkg := range metaAll {
		if key, ok := cache.pkgKey(pkg); ok {
			if entry, hit := cache.get(key); hit {
				findings = append(findings, entry.Findings...)
				matrices = append(matrices, entry.Matrices...)
				analyzedCount++
				continue
			}
			missedIDs[pkg.ID] = key
		} else {
			missedIDs[pkg.ID] = ""
		}
		// File-list patterns (command-line-arguments) must be reloaded
		// with the original patterns, not their directory.
		if pkg.ID == "command-line-arguments" || strings.HasPrefix(pkg.ID, "command-line-arguments ") {
			fallbackPatterns = true
			continue
		}
		dir := pkg.Dir
		if dir == "" && len(pkg.GoFiles) > 0 {
			dir = filepath.Dir(pkg.GoFiles[0])
		}
		if dir != "" {
			missedDirSet[dir] = true
		} else {
			fallbackPatterns = true
		}
	}

	// Phase 2: full syntax/typecheck/SSA analysis only for cache misses.
	if len(missedIDs) > 0 {
		phase2Patterns := patterns
		if !fallbackPatterns && len(missedIDs) < len(metaAll) && len(missedDirSet) > 0 {
			phase2Patterns = slices.Sorted(maps.Keys(missedDirSet))
		}
		pkgs, brk, err := load(o, phase2Patterns)
		if err != nil {
			return nil, nil, err
		}
		broken = brk
		var toAnalyze []*packages.Package
		foundIDs := make(map[string]bool, len(pkgs))
		for _, pkg := range pkgs {
			if _, wanted := missedIDs[pkg.ID]; wanted {
				toAnalyze = append(toAnalyze, pkg)
				foundIDs[pkg.ID] = true
			}
		}
		// If directory reloading missed any expected package ID (and no
		// compile error explains it), fall back to the original patterns.
		if broken == nil && len(foundIDs) < len(missedIDs) && !slices.Equal(phase2Patterns, patterns) {
			pkgs, brk, err = load(o, patterns)
			if err != nil {
				return nil, nil, err
			}
			broken = brk
			toAnalyze = nil
			for _, pkg := range pkgs {
				if _, wanted := missedIDs[pkg.ID]; wanted {
					toAnalyze = append(toAnalyze, pkg)
				}
			}
		}
		if len(toAnalyze) > 0 {
			o.status.set("analyzing " + plural(len(toAnalyze), "package"))
			byPkgFindings, byPkgMatrices, err := analyzePerPackage(s, toAnalyze)
			if err != nil {
				return nil, nil, err
			}
			// Recompute keys from the Phase 2 packages so files edited
			// between Phase 1 and Phase 2 are never cached under a stale key.
			cache.resetHashes()
			for _, pkg := range toAnalyze {
				pf := byPkgFindings[pkg]
				pm := byPkgMatrices[pkg]
				findings = append(findings, pf...)
				matrices = append(matrices, pm...)
				analyzedCount++
				if oldKey := missedIDs[pkg.ID]; oldKey != "" {
					if newKey, ok := cache.pkgKey(pkg); ok && newKey == oldKey {
						cache.put(newKey, pkgCacheEntry{Findings: pf, Matrices: pm})
					}
				}
			}
		}
	}

	if analyzedCount == 0 && broken != nil {
		return nil, broken, nil
	}
	slices.SortFunc(matrices, func(a, b report.LockMatrixReport) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Struct, b.Struct))
	})
	rep = report.NewReport(report.Prepare(findings), matrices, sourceRoot(metaAll))
	rep.Packages = analyzedCount
	return rep, broken, nil
}

// loadErrors returns the first errors of the loaded packages and of
// their dependencies, one on each line.
func loadErrors(pkgs []*packages.Package) string {
	var msgs []string
	packages.Visit(pkgs, nil, func(pkg *packages.Package) {
		for _, e := range pkg.Errors {
			// An error without a position has the position "-".
			if e.Pos == "" || e.Pos == "-" {
				msgs = append(msgs, e.Msg)
			} else {
				msgs = append(msgs, e.Error())
			}
		}
	})
	const limit = 10
	if len(msgs) > limit {
		msgs = append(msgs[:limit], fmt.Sprintf("... and %d more errors", len(msgs)-limit))
	}
	return strings.Join(msgs, "\n")
}

// sourceRoot returns the directory of the source code of the packages.
// It is the directory of the main module. In a workspace, it is the
// nearest directory that contains all the main modules. Without a
// module, it is the working directory.
//
// The modules of dependencies do not count: the root must not change
// when the user also names a package of a dependency.
func sourceRoot(pkgs []*packages.Package) string {
	root := ""
	for _, pkg := range pkgs {
		if pkg.Module == nil || !pkg.Module.Main || pkg.Module.Dir == "" {
			continue
		}
		if root == "" {
			root = pkg.Module.Dir
		}
		// Two volumes have no common directory: the loop stops at the
		// top of the first one.
		for !within(root, pkg.Module.Dir) && filepath.Dir(root) != root {
			root = filepath.Dir(root)
		}
	}
	if root == "" {
		root, _ = os.Getwd()
	}
	return root
}

// within reports whether the directory dir is root or is below it.
func within(root, dir string) bool {
	rel, err := filepath.Rel(root, dir)
	return err == nil && filepath.IsLocal(rel)
}

// repositoryRoot returns the nearest directory at or above dir that is
// the top of a Git repository. If there is none, it returns dir.
func repositoryRoot(dir string) string {
	for top := dir; ; top = filepath.Dir(top) {
		if _, err := os.Lstat(filepath.Join(top, ".git")); err == nil {
			return top
		}
		if filepath.Dir(top) == top {
			return dir
		}
	}
}
