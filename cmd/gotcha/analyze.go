package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
	"github.com/ryanfowler/gotcha/internal/tty"
)

// options select and tune the analysis.
type options struct {
	explain       string
	explainRace   string
	trace         *races.Trace
	locks         locks.Config
	includeTests  bool
	enable        string
	disable       string
	configPath    string
	cache         bool
	cacheExplicit bool
	cacheDir      string
	jobs          int
	color         string // value of the -color flag
	// status shows the stage of the run to the user. It can be nil.
	status *status
}

// register adds the analysis flags to a flag set.
func (o *options) register(fs *flag.FlagSet) {
	o.locks = locks.DefaultConfig()
	fs.StringVar(&o.explain, "explain", "", "show analysis decisions (races, locks, resource-leak) at `file:line` on stderr (disables cache)")
	fs.StringVar(&o.explainRace, "explain-race", "", "show goroutine race decisions at `file:line` on stderr (disables cache)")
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
	fs.IntVar(&o.jobs, "jobs", defaultWorkers(),
		"maximum number of packages to analyze concurrently")
	fs.IntVar(&o.locks.MinAccesses, "min-accesses", o.locks.MinAccesses,
		"smallest number of accesses to a field for which a guard is inferred")
	fs.Float64Var(&o.locks.DominanceRatio, "dominance-ratio", o.locks.DominanceRatio,
		"smallest share of the accesses to a field that must hold the same lock")
	fs.BoolVar(&o.includeTests, "include-tests", false,
		"analyze _test.go files too")
	fs.StringVar(&o.enable, "enable", "",
		"comma-separated modules ("+strings.Join(report.Modules, ", ")+") or rules to run; the default is all modules. The rules "+
			joinList(report.OptInRules())+" can report correct code; they run only if this list names them or contains \"all\", which selects every rule. If this list names unlocked-access-outlier or protected-data, that rule reports all its findings, and not only the ones that the whole program supports")
	fs.StringVar(&o.disable, "disable", "",
		"comma-separated modules ("+strings.Join(report.Modules, ", ")+") or rules not to run")
}

// suite returns the analyzers and the rules that the options select.
func (o *options) suite() (*suite.Suite, error) {
	explainAll := false
	if o.explain != "" && o.explainRace != "" {
		return nil, errors.New("-explain and -explain-race cannot be combined")
	}
	if o.explain != "" {
		trace, err := races.NewTraceWithFlag("-explain", o.explain)
		if err != nil {
			return nil, err
		}
		o.trace = trace
		o.cacheDir = "off"
		explainAll = true
	} else if o.explainRace != "" {
		trace, err := races.NewTrace(o.explainRace)
		if err != nil {
			return nil, err
		}
		o.trace = trace
		o.cacheDir = "off"
	}
	return suite.New(suite.Config{
		RaceTrace:    o.trace,
		ExplainAll:   explainAll,
		Locks:        o.locks,
		IncludeTests: o.includeTests,
		Enable:       strings.Split(o.enable, ","),
		Disable:      strings.Split(o.disable, ","),
	})
}

// goListEnv returns the environment of the command go list. This command runs
// for a short time, but it makes many objects. With the default setting, it uses
// a large part of its time to collect garbage.
func goListEnv() []string {
	env := os.Environ()
	if _, set := os.LookupEnv("GOGC"); !set {
		env = append(env, "GOGC=400")
	}
	return env
}

// loadAndAnalyze loads package metadata for patterns,
// then streams analysis bottom-up across the dependency DAG with bounded
// concurrency, evicting AST, type info, SSA, and VTA state after each
// package completes. When caching is enabled, per-package facts and root
// results are reused from disk.
func loadAndAnalyze(o *options, s *suite.Suite, patterns []string) (rep *report.Report, broken, err error) {
	if o.jobs < 1 {
		return nil, nil, fmt.Errorf("jobs must be 1 or more, got %d", o.jobs)
	}
	for _, pattern := range patterns {
		if strings.HasPrefix(pattern, "-") {
			return nil, nil, fmt.Errorf("the flag %s is after a package; put the flags before the packages", pattern)
		}
	}

	loadStart := time.Now()
	cache := openDiskCache(o, s, loadStart)
	mode := packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
		packages.NeedImports | packages.NeedDeps | packages.NeedModule | packages.NeedTypesSizes
	o.status.set("loading packages")
	all, err := packages.Load(&packages.Config{Mode: mode, Env: goListEnv(), Tests: o.includeTests}, patterns...)
	if err != nil {
		return nil, nil, err
	}
	if len(all) == 0 {
		return nil, nil, fmt.Errorf("no packages match %s%s", strings.Join(patterns, " "), moduleHint("."))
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

	errMemo := make(map[*packages.Package]bool)
	var pkgHasErrors func(p *packages.Package) bool
	pkgHasErrors = func(p *packages.Package) bool {
		if p == nil {
			return false
		}
		if bad, ok := errMemo[p]; ok {
			return bad
		}
		// Mark false first to guard against cycles.
		errMemo[p] = false
		if p.IllTyped || len(p.Errors) > 0 {
			errMemo[p] = true
			return true
		}
		for _, imp := range p.Imports {
			if pkgHasErrors(imp) {
				errMemo[p] = true
				return true
			}
		}
		return false
	}

	var pkgs []*packages.Package
	var skipped []string
	for _, pkg := range all {
		if pkgHasErrors(pkg) {
			skipped = append(skipped, pkg.ID)
		} else {
			pkgs = append(pkgs, pkg)
			if o.trace != nil {
				for _, f := range pkg.CompiledGoFiles {
					o.trace.MarkFile(f)
				}
			}
		}
	}

	if len(pkgs) == 0 {
		return nil, fmt.Errorf("packages with errors: %s\n%s", strings.Join(skipped, ", "), loadErrors(all)), nil
	}

	o.status.set("analyzing " + plural(len(pkgs), "package"))
	res, err := analyzeStreaming(s, pkgs, cache, o.jobs, o.status)
	if err != nil {
		return nil, nil, err
	}
	cache.prune(time.Now())

	var findings []report.Finding
	var matrices []report.LockMatrixReport
	var extraErrs []string
	analyzedCount := 0
	for _, pkg := range pkgs {
		if terr, ok := res.typeErrors[pkg]; ok {
			skipped = append(skipped, pkg.ID)
			extraErrs = append(extraErrs, terr.Error())
			continue
		}
		findings = append(findings, res.findings[pkg]...)
		matrices = append(matrices, res.matrices[pkg]...)
		analyzedCount++
	}

	findings = s.Finish(findings, res.reach)

	if len(skipped) > 0 {
		errMsg := loadErrors(all)
		if len(extraErrs) > 0 {
			if errMsg != "" {
				errMsg += "\n"
			}
			errMsg += strings.Join(extraErrs, "\n")
		}
		broken = fmt.Errorf("packages with errors: %s\n%s", strings.Join(skipped, ", "), errMsg)
	}
	if analyzedCount == 0 && broken != nil {
		return nil, broken, nil
	}

	slices.SortFunc(matrices, func(a, b report.LockMatrixReport) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Struct, b.Struct))
	})
	rep = report.NewReport(report.Prepare(findings), matrices, sourceRoot(all))
	rep.Packages = analyzedCount
	return rep, broken, nil
}

// moduleHint tells which modules are below dir, because a pattern such as
// "./..." does not match the packages of other modules. It returns "" if there
// are none.
func moduleHint(dir string) string {
	var modules []string
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return nil // a directory that is not readable has no modules to name
		}
		name := d.Name()
		if d.IsDir() && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "vendor" || name == "testdata" || name == "node_modules") {
			return filepath.SkipDir
		}
		if parent := filepath.Dir(path); name == "go.mod" && parent != dir {
			modules = append(modules, parent)
		}
		return nil
	})
	if len(modules) == 0 {
		return ""
	}
	const limit = 3
	names := strings.Join(modules[:min(len(modules), limit)], ", ")
	if n := len(modules) - limit; n > 0 {
		names += fmt.Sprintf(", and %d more", n)
	}
	return "\nThe pattern does not match packages of other modules. Run gotcha in the directory of each module: " + names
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

// joinList formats items as an English list ("a", "a and b", or "a, b, and c").
func joinList(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	case 2:
		return items[0] + " and " + items[1]
	default:
		return strings.Join(items[:len(items)-1], ", ") + ", and " + items[len(items)-1]
	}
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
