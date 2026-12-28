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
// findings of the other packages. It is nil if there are no other packages. If
// err is not nil, the run failed, and there is no report.
func Run(ctx context.Context, s *suite.Suite, patterns []string, o Options) (rep *report.Report, broken, err error) {
	if o.Jobs < 1 {
		return nil, nil, fmt.Errorf("jobs must be 1 or more, got %d", o.Jobs)
	}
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
	for _, pkg := range l.good {
		s.MarkFiles(pkg.CompiledGoFiles)
	}

	var res results
	var r *run
	if len(l.good) > 0 {
		o.Progress.Stage("analyzing packages")
		c := openCache(o.CacheDir, s, tags, start)
		if r, err = analyze(ctx, s, l.good, c, o); err != nil {
			return nil, nil, err
		}
		c.prune(time.Now())
		res = r.results()
	}

	complete := len(l.bad)+len(res.broken) == 0
	settled := s.Finish(res.findings, res.summaries, complete)
	for range maxRounds {
		asked := s.Undecided(settled, res.findings, res.summaries, complete)
		if len(asked) == 0 {
			break
		}
		if isNew, err := r.decide(ctx, asked); err != nil {
			return nil, nil, err
		} else if !isNew {
			break
		}
		res = r.results()
		complete = len(l.bad)+len(res.broken) == 0 // the new analysis can fail
		settled = s.Finish(res.findings, res.summaries, complete)
	}
	if !complete {
		msgs := res.errors
		if text := loadErrors(l.all); text != "" {
			msgs = append([]string{text}, msgs...)
		}
		broken = fmt.Errorf("packages with errors: %s\n%s", strings.Join(slices.Concat(l.bad, res.broken), ", "), strings.Join(msgs, "\n"))
		if res.packages == 0 {
			return nil, broken, nil
		}
	}
	matrices := res.matrices
	unsupported := 0
	if !o.Unsupported {
		all := len(settled)
		settled = slices.DeleteFunc(settled, func(f report.Finding) bool { return f.Confidence == report.ConfidenceUnsupported })
		unsupported = all - len(settled)
	}
	slices.SortFunc(matrices, func(a, b report.LockMatrixReport) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Struct, b.Struct))
	})
	rep = report.NewReport(report.Prepare(settled), matrices, sourceRoot(l.all, o.Dir))
	rep.Unsupported = unsupported
	rep.Packages = res.packages
	return rep, broken, nil
}

// maxRounds is the number of times that Run decides the doubts of its findings. The answers can show other runs with other doubts.
const maxRounds = 8

// results has the results of the packages without errors, and the names and the
// errors of the others. An error of a dependency is there only one time.
type results struct {
	broken    []string
	errors    []string
	packages  int
	findings  []claim.Finding
	matrices  []report.LockMatrixReport
	summaries []*reach.Summary
}

func (r *run) results() (res results) {
	for _, n := range r.roots {
		if n.pkgErr != nil {
			res.broken = append(res.broken, n.pkg.ID)
			if text := n.pkgErr.Error(); !slices.Contains(res.errors, text) {
				res.errors = append(res.errors, text)
			}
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
