// Package driver runs the analyzers of a suite on Go packages and all their
// dependencies, and makes the report.
//
// It analyzes the packages in the order of their imports, several at the same
// time. After each package, it keeps only the exported types and the facts, and
// only until the last importer used them. A cache on the disk can keep the facts
// and the results for the next run.
package driver

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/measure"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
)

// Options tell how to run a suite. Only Tags can change the findings.
type Options struct {
	// Dir is the working directory for loading packages. If empty, the current
	// working directory is used.
	Dir string
	// Tags are the build tags that select the source files, with commas between
	// them. If there are none, those of the environment variable GOFLAGS apply.
	Tags string
	// Jobs is the largest number of packages to analyze at the same time. It
	// must be 1 or more.
	Jobs int
	// CacheDir is the directory of the cache. If it is empty, there is no cache.
	CacheDir string
	// Unsupported adds the findings with report.ConfidenceUnsupported to the report.
	// Without it, the report has only their number.
	Unsupported bool
	// Progress gets the progress of the run. It can be nil.
	Progress Progress
}

// Progress shows the progress of a run to the user.
type Progress interface {
	// Stage tells what the run does now.
	Stage(name string)
	// Packages starts the analysis of a number of packages. If withDeps is
	// true, the number includes dependencies.
	Packages(total int, withDeps bool)
	// Done tells that one package is complete. If cached is true, its result
	// is from an earlier run. Several goroutines can call it at the same time.
	Done(cached bool)
}

type noProgress struct{}

func (noProgress) Stage(string)       {}
func (noProgress) Packages(int, bool) {}
func (noProgress) Done(bool)          {}

// Run analyzes the packages that the patterns name. The patterns are those of
// the go command. If ctx ends before the analysis is complete, the run stops
// after the packages in progress, and err is the cause of the end.
//
// The error broken names the packages that do not compile, or that gotcha cannot
// analyze because of a defect of its own. The report has the
// findings of the other packages; see run.doubt. It is nil if there are no
// other packages. If err is not nil, the run failed, and there is no report.
func Run(ctx context.Context, s *suite.Suite, patterns []string, o Options) (rep *report.Report, broken, err error) {
	if o.Jobs < 1 {
		return nil, nil, fmt.Errorf("jobs must be 1 or more, got %d", o.Jobs)
	}
	measure.Phase("load")
	if o.Progress == nil {
		o.Progress = noProgress{}
	}

	start := time.Now()
	o.Progress.Stage("loading packages")
	tags := normalTags(o.Tags)
	l, err := load(ctx, o.Dir, patterns, s.IncludeTests, tags)
	if ctx.Err() != nil { // the error of the stopped go command does not tell why
		return nil, nil, context.Cause(ctx)
	}
	if err != nil {
		return nil, nil, err
	}
	files, modules := make(map[string]string), make(map[string]string)
	for _, pkg := range l.good {
		if pkg.Module != nil {
			modules[pkg.PkgPath] = pkg.Module.Path
		}
		for _, name := range pkg.CompiledGoFiles {
			files[name] = pkg.PkgPath
		}
	}
	measure.Note("packages to report", len(l.good))
	measure.Note("packages with load errors", len(l.bad))
	s.SetFiles(sourceRoot(l.all, o.Dir), files, modules)

	r := &run{} // without packages
	if len(l.good) > 0 {
		measure.Phase("look-up-cache")
		o.Progress.Stage("analyzing packages")
		c := openCache(o.CacheDir, s, tags, start)
		if r, err = analyze(ctx, s, l.good, c, o); err != nil {
			return nil, nil, err
		}
		measure.Phase("settle")
		o.Progress.Stage("settling findings")
	}
	settled, res, err := r.settle(ctx, s, len(l.bad) == 0, o.Progress)
	measure.Phase("prune-cache")
	r.cache.prune(time.Now()) // not before settle, which reads the types and the facts again
	if ctx.Err() != nil {
		return nil, nil, context.Cause(ctx)
	}
	if err != nil {
		return nil, nil, err
	}
	missing := slices.Concat(l.bad, res.missing)
	if len(missing) > 0 {
		msgs := res.errors
		if text := loadErrors(l.all); text != "" {
			msgs = append([]string{text}, msgs...)
		}
		var names []string
		for _, m := range missing {
			names = append(names, m.Package)
		}
		broken = fmt.Errorf("packages with errors: %s\n%s", strings.Join(names, ", "), strings.Join(msgs, "\n"))
		if res.packages == 0 {
			return nil, broken, nil
		}
	}
	measure.Phase("finish")
	r.doubt(settled)
	// Free the 64-bit analysis state before decide32 loads 32-bit packages.
	r, res.findings, res.summaries = nil, nil, nil
	settled = decide32(ctx, o.Dir, tags, o.Jobs, l.good, settled, o.Progress)
	if ctx.Err() != nil {
		return nil, nil, context.Cause(ctx)
	}
	s.HideUnlessNamed(settled)
	matrices := res.matrices
	var unsupported, harmless int
	if !o.Unsupported {
		settled = slices.DeleteFunc(settled, func(f report.Finding) bool {
			if f.Confidence != report.ConfidenceUnsupported {
				return false
			}
			if slices.Contains(f.Assumptions, report.AssumesEffectInTest) {
				harmless++
			} else {
				unsupported++
			}
			return true
		})
	}
	slices.SortFunc(matrices, func(a, b report.LockMatrixReport) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Struct, b.Struct))
	})
	rep = report.NewReport(report.Prepare(settled), matrices, sourceRoot(l.all, o.Dir))
	rep.Missing = missing
	rep.Unsupported, rep.HarmlessInTests = unsupported, harmless
	rep.Packages = res.packages
	return rep, broken, nil
}

// maxRounds is the number of times that settle decides the doubts of its findings. The answers can show other runs with other doubts.
const maxRounds = 8

// settle returns the findings of the complete program, and the results of the packages from
// which they come. If hasAll is false, some packages of the program are not in the run.
func (r *run) settle(ctx context.Context, s *suite.Suite, hasAll bool, progress Progress) (settled []report.Finding, res results, err error) {
	for round := 0; ; round++ {
		res = r.results()
		// The analysis of decide can fail. A dependency that is not a root has no summary in any run, so its defect changes nothing here.
		complete := hasAll && res.packages == len(r.roots)
		var asked map[string]bool
		measure.Note("settle round", round)
		measure.Note("summaries", len(res.summaries))
		measure.Note("findings before settle", len(res.findings))
		finished := measure.Timer("decide the findings of the program")
		err := guard(func() error {
			settled, asked = s.FinishAndAsk(res.findings, res.summaries, complete, round < maxRounds)
			return nil
		})
		finished()
		measure.Note("open doubts", len(asked))
		if err != nil {
			// The defect is not in one package, thus no part of the report is certain.
			return nil, res, fmt.Errorf("internal error of gotcha in the analysis of the complete program: %w", err)
		}
		if len(asked) == 0 {
			return settled, res, nil
		}
		if isNew, err := r.decide(ctx, asked, progress); err != nil || !isNew {
			return settled, res, err
		}
	}
}

// results has the results of the packages without errors, and the others: the roots
// with an error, and each package with a defect. In errors, an error of a dependency
// is there only one time, and a defect has its stack.
type results struct {
	missing   []report.MissingPackage
	errors    []string
	packages  int
	findings  []claim.Finding
	matrices  []report.LockMatrixReport
	summaries []*reach.Summary
}

// doubt adds an assumption to each finding for which gotcha did not have the facts of a package with a defect. A finding needs the facts of
// the dependencies of its package. For a race or a deadlock, also the importers of the package show the runs, with the facts that they need.
func (r *run) doubt(settled []report.Finding) {
	without, withRuns := make(map[string][]string), make(map[string][]string) // by the path of the package
	for _, n := range r.roots {
		if len(n.without) == 0 {
			continue
		}
		without[n.pkg.PkgPath] = append(without[n.pkg.PkgPath], n.without...)
		seen := make(map[*pkgNode]bool)
		var add func(dep *pkgNode)
		add = func(dep *pkgNode) {
			if !seen[dep] {
				seen[dep] = true
				withRuns[dep.pkg.PkgPath] = append(withRuns[dep.pkg.PkgPath], n.without...)
				for _, next := range dep.deps {
					add(next)
				}
			}
		}
		add(n)
	}
	for i := range settled {
		f := &settled[i]
		if f.Confidence == report.ConfidenceUnsupported {
			continue // the doubt is there already
		}
		paths := without[f.Package]
		if rule, _ := report.LookupRule(f.Rule); rule.Module == report.ModuleRaces || rule.Module == report.ModuleLocks {
			paths = withRuns[f.Package]
		}
		slices.Sort(paths)
		for _, path := range paths {
			f.Assume("The package " + path + ", which gotcha did not examine, does not prevent the defect.")
		}
	}
}

func (r *run) results() (res results) {
	fail := func(n *pkgNode, reason, text string) {
		res.missing = append(res.missing, report.MissingPackage{Package: n.pkg.ID, Error: reason})
		if !slices.Contains(res.errors, text) {
			res.errors = append(res.errors, text)
		}
	}
	for _, n := range r.all {
		if n.defect != nil {
			// The stack after the first line is different in each run.
			text := n.defect.Error()
			reason, _, _ := strings.Cut(text, "\n")
			fail(n, reason, text)
		}
	}
	slices.SortFunc(res.missing, func(a, b report.MissingPackage) int { return cmp.Compare(a.Package, b.Package) })
	slices.Sort(res.errors)
	for _, n := range r.roots {
		if n.pkgErr != nil {
			fail(n, n.pkgErr.Error(), n.pkgErr.Error())
			continue
		} else if n.defect != nil {
			continue
		}
		res.packages++
		res.findings = append(res.findings, n.Findings...)
		res.matrices = append(res.matrices, n.Matrices...)
		if n.Reach != nil {
			n.Reach.Needs = importsOfModule(n.pkg)
			res.summaries = append(res.summaries, n.Reach)
		}
	}
	return res
}
