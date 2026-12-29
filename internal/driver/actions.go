package driver

import (
	"fmt"
	"os"
	"reflect"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"

	"golang.org/x/tools/go/analysis"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// action is one analyzer on one package.
type action struct {
	once   sync.Once
	users  atomic.Int32 // the analyzers, and the caller, that did not use the result yet
	result any          // nil after the last user
	err    error
}

// use tells that one user of the result is complete.
func (act *action) use() {
	if act.users.Add(-1) == 0 {
		act.result = nil
	}
}

// newActions returns the actions for the analyzers and for all that they require.
// The caller uses the results of the analyzers.
func newActions(analyzers []*analysis.Analyzer) map[*analysis.Analyzer]*action {
	actions := make(map[*analysis.Analyzer]*action)
	var add func(a *analysis.Analyzer)
	add = func(a *analysis.Analyzer) {
		if actions[a] == nil {
			actions[a] = new(action)
			for _, req := range a.Requires {
				add(req)
			}
		}
		actions[a].users.Add(1)
	}
	for _, a := range analyzers {
		add(a)
	}
	return actions
}

// factFilters returns the types of the facts of the analyzers, and of all that
// they require.
func factFilters(lists ...[]*analysis.Analyzer) map[*analysis.Analyzer]map[reflect.Type]bool {
	filters := make(map[*analysis.Analyzer]map[reflect.Type]bool)
	for a := range newActions(slices.Concat(lists...)) {
		types := make(map[reflect.Type]bool, len(a.FactTypes))
		for _, f := range a.FactTypes {
			types[reflect.TypeOf(f)] = true
		}
		filters[a] = types
	}
	return filters
}

// filterDepAnalyzers returns the subset of analyzers that may export facts for
// the dependency package p. If none remain, or none of the remaining analyzers
// require engine.Analyzer, SSA construction is skipped for p.
func (r *run) filterDepAnalyzers(analyzers []*analysis.Analyzer, p *checkedPackage, facts *factSet) []*analysis.Analyzer {
	var kept []*analysis.Analyzer
	for i, a := range analyzers {
		keep := true
		if r.suite.HasDepFilter(a) {
			keep = r.suite.DepMayExportFacts(a, p.types, p.syntax.info, func() []analysis.PackageFact {
				return facts.allPackageFacts(r.filters[a])
			})
		}
		if keep {
			if kept != nil {
				kept = append(kept, a)
			}
		} else if kept == nil {
			kept = make([]*analysis.Analyzer, i, len(analyzers)-1)
			copy(kept, analyzers[:i])
		}
	}
	if kept == nil {
		return analyzers
	}
	return kept
}

// guard calls f. A panic in f is an error with the stack, so that a defect of gotcha
// in one package does not stop the analysis of the others.
func guard(f func() error) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panic: %v\n%s", v, debug.Stack())
		}
	}()
	return f()
}

// maxWork is the limit of [engine.LimitWork] for one package. The largest of 12,000 packages in real projects needs 20 million units.
var maxWork int64 = 200_000_000

// runAnalyzers runs the analyzers on a package, and adds the facts of the package
// to facts. It returns the results of the analyzers in the same order. It frees the
// syntax of the package, and each other result, after the last use. The results of a
// dependency can be nil.
func (r *run) runAnalyzers(n *pkgNode, analyzers []*analysis.Analyzer, p *checkedPackage, facts *factSet) ([]any, error) {
	actions := newActions(analyzers)
	if !n.isRoot { // the run needs only the facts
		for _, a := range analyzers {
			actions[a].use()
		}
	}
	for a := range actions {
		if engine.NeedsSyntax(a) {
			p.syntax.users.Add(1)
		}
	}
	module := &analysis.Module{}
	if m := n.pkg.Module; m != nil {
		module = &analysis.Module{Path: m.Path, Version: m.Version, GoVersion: m.GoVersion}
	}

	var run func(a *analysis.Analyzer)
	runAll := func(list []*analysis.Analyzer) {
		eachParallel(len(list), min(r.workers, len(list)), func(i int) { actions[list[i]].once.Do(func() { run(list[i]) }) })
	}
	run = func(a *analysis.Analyzer) {
		act := actions[a]
		runAll(a.Requires)
		inputs := make(map[*analysis.Analyzer]any, len(a.Requires))
		for _, req := range a.Requires {
			if act.err = actions[req].err; act.err != nil {
				return
			}
			inputs[req] = actions[req].result
		}
		pass := &analysis.Pass{
			Analyzer:          a,
			Fset:              r.fset,
			OtherFiles:        n.pkg.OtherFiles,
			IgnoredFiles:      n.pkg.IgnoredFiles,
			Pkg:               p.types,
			TypesSizes:        p.sizes,
			Module:            module,
			ResultOf:          inputs,
			Report:            func(analysis.Diagnostic) {},
			ReadFile:          os.ReadFile,
			ImportObjectFact:  facts.importObjectFact,
			ExportObjectFact:  facts.exportObjectFact,
			ImportPackageFact: facts.importPackageFact,
			ExportPackageFact: facts.exportPackageFact,
			AllPackageFacts:   func() []analysis.PackageFact { return facts.allPackageFacts(r.filters[a]) },
		}
		if engine.NeedsSyntax(a) {
			pass.Files, pass.TypesInfo = p.syntax.files, p.syntax.info
			defer p.syntax.release()
		}
		act.err = guard(func() (err error) {
			act.result, err = a.Run(pass)
			return err
		})
		if act.err != nil {
			act.err = fmt.Errorf("analyzer %s: %w", a.Name, act.err)
		}
		for _, req := range a.Requires {
			actions[req].use()
		}
	}

	endWork := engine.LimitWork(p.types, maxWork)
	runAll(analyzers)
	if err := endWork(); err != nil {
		return nil, err
	}
	results := make([]any, len(analyzers))
	for i, a := range analyzers {
		if err := actions[a].err; err != nil {
			return nil, err
		}
		results[i] = actions[a].result
	}
	return results, nil
}
