package main

import (
	"cmp"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
)

// options select and tune the analysis. The subcommands check and
// serve share them.
type options struct {
	locks        locks.Config
	includeTests bool
	enable       string
	disable      string
	configPath   string
}

// register adds the analysis flags to a flag set.
func (o *options) register(fs *flag.FlagSet) {
	o.locks = locks.DefaultConfig()
	fs.StringVar(&o.configPath, "config", "",
		"path to a .gotcha.json config file; by default gotcha searches upward to the repository root; pass -config=\"\" to disable")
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

// analyze runs the analyzers of the suite on the packages and returns
// the findings and the lock matrices. The findings are sorted and have
// identifiers.
func analyze(s *suite.Suite, pkgs []*packages.Package) (*report.Report, error) {
	graph, err := checker.Analyze(s.Analyzers, pkgs, nil)
	if err != nil {
		return nil, err
	}

	// The graph also holds the actions on the dependencies, which
	// compute facts. Only the results for the named packages count.
	var findings []report.Finding
	var matrices []report.LockMatrixReport
	for act := range graph.All() {
		if !slices.Contains(pkgs, act.Package) {
			continue
		}
		if act.Err != nil {
			return nil, fmt.Errorf("%s: %w", act, act.Err)
		}
		findings = append(findings, s.Findings(act.Result)...)
		matrices = append(matrices, s.Matrices(act.Result)...)
	}
	ignores := &report.IgnoreSet{}
	for _, pkg := range pkgs {
		ignores.AddFiles(pkg.Fset, pkg.Syntax)
	}
	findings, _ = ignores.Filter(findings)
	slices.SortFunc(matrices, func(a, b report.LockMatrixReport) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Struct, b.Struct))
	})
	return report.NewReport(report.Prepare(findings), matrices, sourceRoot(pkgs)), nil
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
