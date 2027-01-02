package driver

import (
	"context"
	"errors"
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/measure"
	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
)

// pkgNode represents one package in the graph of the imports.
type pkgNode struct {
	pkg       *packages.Package
	isRoot    bool       // a pattern of the run names the package
	deps      []*pkgNode // the direct imports
	rdeps     []*pkgNode // the packages with work in this run that import this one
	transDeps []*pkgNode // all dependencies; nil after the package is complete

	// The queue uses height and sourceBytes to select the next package.
	height      int   // the length of the longest path to a package without importers
	sourceBytes int64 // the size of the source files

	remDeps      atomic.Int32 // the direct imports that are not complete
	remImporters atomic.Int32 // the direct and indirect importers that are not complete

	// The keys and content digests of the cache. Managed by diskCache.
	// rootCacheKey and factCacheKey are empty if there is no cache, or if it
	// cannot store the package.
	rootCacheKey string
	factCacheKey string
	content      pkgContentKeys

	// needed is true if the run analyzes a package that depends on this one,
	// so this package must supply its types and facts.
	needed bool
	// changed is true if the source files of the package, or of a dependency,
	// are not those of the cache keys, or if one of them has a defect. The run
	// must not store results then.
	changed bool

	// The outputs for the importers. They are nil after remImporters is 0.
	tpkg     *types.Package
	ownFacts *pkgFacts
	files    []*token.File // the files with the positions of tpkg

	// The outputs of a root.
	pkgResult
	cached bool  // the result is from an earlier run
	pkgErr error // the error of the parser or of the type checker, also from a dependency
	// defect is an internal error of gotcha during the analysis of the package. The package then has types, but no facts and no results.
	defect error
	// without has the dependencies with a defect. The results do not use the facts of these packages.
	without []string
}

// pkgResult is the result of the analysis of a root package. The cache stores it
// with encoding/gob.
type pkgResult struct {
	Findings []claim.Finding           `json:"findings,omitempty"`
	Matrices []report.LockMatrixReport `json:"matrices,omitempty"`
	Reach    *reach.Summary            `json:"reach,omitempty"`
}

// needDeps marks all dependencies of n as needed.
func (n *pkgNode) needDeps() {
	for _, dn := range n.deps {
		if !dn.needed {
			dn.needed = true
			dn.needDeps()
		}
	}
}

// newGraph returns a node for each root, in the same order, and the nodes of all
// packages: the roots and their dependencies. The package unsafe has no source
// code, so it is not in all.
func newGraph(roots []*packages.Package) (rootNodes, all []*pkgNode) {
	nodes := make(map[*packages.Package]*pkgNode)
	var add func(p *packages.Package) *pkgNode
	add = func(p *packages.Package) *pkgNode {
		if n, ok := nodes[p]; ok {
			return n
		}
		n := &pkgNode{pkg: p}
		nodes[p] = n
		if p.PkgPath == "unsafe" {
			return n
		}
		all = append(all, n)
		seen := make(map[*packages.Package]bool, len(p.Imports))
		for _, imp := range p.Imports {
			if imp != nil && imp.PkgPath != "unsafe" && !seen[imp] {
				seen[imp] = true
				n.deps = append(n.deps, add(imp))
			}
		}
		return n
	}
	for _, p := range roots {
		n := add(p)
		n.isRoot = true
		rootNodes = append(rootNodes, n)
	}
	return rootNodes, all
}

// selectWork returns the nodes that the run must read, and sets their fields for
// the scheduler. The other nodes have a stored result, or no analyzed package
// depends on them. The cache can be nil.
func selectWork(all []*pkgNode, cache *diskCache) []*pkgNode {
	for _, n := range all {
		if n.isRoot && !n.cached {
			n.needDeps()
		}
	}
	var work []*pkgNode
	for _, n := range all {
		if n.needed || n.isRoot && !n.cached {
			work = append(work, n)
			for _, dn := range n.deps {
				dn.rdeps = append(dn.rdeps, n)
			}
		}
	}

	seen := make(map[*pkgNode]*pkgNode, len(work)) // the last node that has the key as a dependency
	var addDeps func(n, from *pkgNode)
	addDeps = func(n, from *pkgNode) {
		for _, dn := range from.deps {
			if seen[dn] != n {
				seen[dn] = n
				n.transDeps = append(n.transDeps, dn)
				dn.remImporters.Add(1)
				addDeps(n, dn)
			}
		}
	}
	heights := make(map[*pkgNode]bool, len(work))
	var setHeight func(n *pkgNode)
	setHeight = func(n *pkgNode) {
		if heights[n] {
			return
		}
		heights[n] = true
		for _, rdep := range n.rdeps {
			setHeight(rdep)
			n.height = max(n.height, rdep.height+1)
		}
	}
	for _, n := range work {
		addDeps(n, n)
		setHeight(n)
		n.remDeps.Store(int32(len(n.deps)))
		for _, f := range n.pkg.CompiledGoFiles {
			n.sourceBytes += cache.fileSize(f)
		}
	}
	return work
}

// run holds the state that all packages of one run share.
type run struct {
	suite   *suite.Suite
	cache   *diskCache // nil if there is no cache
	workers int
	filters map[*analysis.Analyzer]map[reflect.Type]bool // the fact types of each analyzer
	// fset has the files of all packages, because importers share the types of
	// a package.
	fset     *token.FileSet
	exportMu sync.Mutex // serializes gcexportdata.Read across workers

	roots, all []*pkgNode
	keepsTypes bool            // a new analysis of a package needs the types and the facts of its dependencies, and no cache has them
	asked      map[string]bool // see decide
	loaded     *loadedImports  // non-nil during decide when imports are preloaded from cache
}

// analyze runs the suite on the roots and on their dependencies. The run then has a
// node with the results for each root, in the same order.
func analyze(ctx context.Context, s *suite.Suite, roots []*packages.Package, cache *diskCache, o Options) (*run, error) {
	for _, analyzers := range [][]*analysis.Analyzer{s.Analyzers, s.DepAnalyzers} {
		if err := analysis.Validate(analyzers); err != nil {
			return nil, err
		}
		registerAnalyzerFacts(analyzers)
	}
	r := &run{
		suite:   s,
		cache:   cache,
		workers: o.Jobs,
		filters: factFilters(s.Analyzers, s.DepAnalyzers),
		fset:    token.NewFileSet(),
		asked:   make(map[string]bool),

		keepsTypes: cache == nil,
	}
	r.roots, r.all = newGraph(roots)
	if cache != nil {
		cache.lookUp(r.all, r.workers)
	}
	work := selectWork(r.all, cache)
	measure.Packages(len(r.all), len(r.all) > len(roots))
	o.Progress.Packages(len(r.all), len(r.all) > len(roots))
	for range len(r.all) - len(work) {
		measure.Done(true)
		o.Progress.Done(true)
	}
	if err := r.processAll(ctx, work, o.Progress); err != nil {
		return nil, err
	}
	return r, nil
}

// decide analyzes the roots with a doubt in asked again, and decides these doubts. The summary of a package does not have the answers for all
// its doubts, because only the complete program shows which of them matter. The rest of its results stays. decide reports whether there was
// such a root.
func (r *run) decide(ctx context.Context, asked map[string]bool, progress Progress) (isNew bool, err error) {
	maps.Copy(r.asked, asked)
	var todo []*pkgNode
	for _, n := range r.all {
		if n.isRoot && n.pkgErr == nil {
			n.cached = n.Reach == nil || !n.Reach.IsAsked(asked)
			if !n.cached {
				todo = append(todo, n)
			}
		}
		n.needed, n.rdeps, n.transDeps, n.height, n.sourceBytes = false, nil, nil, 0, 0
		n.remImporters.Store(0)
	}
	if len(todo) == 0 {
		return false, nil
	}
	defer progress.Stage("settling findings")
	defer measure.Phase("settle")
	measure.Note("packages to analyze again", len(todo))
	measure.Phase("load-imports-from-cache")

	if r.cache != nil {
		loaded, ok, err := r.loadImports(ctx, todo)
		if err != nil {
			return true, err
		}
		if ok {
			for _, n := range todo {
				n.remDeps.Store(0)
				for _, f := range n.pkg.CompiledGoFiles {
					n.sourceBytes += r.cache.fileSize(f)
				}
			}
			sub := &run{
				suite:   r.suite,
				cache:   r.cache,
				workers: r.workers,
				filters: r.filters,
				fset:    loaded.fset,
				asked:   r.asked,
				loaded:  loaded,
			}
			measure.Packages(len(todo), false)
			progress.Packages(len(todo), false)
			return true, sub.processAll(ctx, todo, progress)
		}
	}

	work := selectWork(r.all, r.cache)
	roots := 0
	for _, n := range work {
		if n.isRoot && !n.cached {
			roots++
		}
	}
	measure.Note("slow path, packages with dependencies", len(work))
	measure.Packages(len(work), len(work) > roots)
	progress.Packages(len(work), len(work) > roots)
	return true, r.processAll(ctx, work, progress)
}

// processAll processes the nodes, each one after its imports. It stops after the
// first error, or when ctx ends. It then waits for the packages in progress.
func (r *run) processAll(ctx context.Context, work []*pkgNode, progress Progress) error {
	if len(work) == 0 {
		return context.Cause(ctx)
	}
	ready := newReadyQueue(len(work), r.workers)
	for _, n := range work {
		if n.remDeps.Load() == 0 {
			ready.push(n)
		}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer context.AfterFunc(ctx, ready.close)() // wakes the workers that wait for a package
	var remaining atomic.Int64
	remaining.Store(int64(len(work)))

	var wg sync.WaitGroup
	for range min(r.workers, len(work)) {
		wg.Go(func() {
			for ctx.Err() == nil {
				n, weight, ok := ready.pop()
				if !ok {
					return
				}
				complete := measure.Package(n.isRoot, len(n.pkg.CompiledGoFiles))
				bytes := n.sourceBytes
				cached, err := r.process(n)
				complete(bytes)
				if err != nil {
					cancel(err)
					return
				}
				measure.Done(cached)
				progress.Done(cached)
				r.releaseDeps(n)
				for _, rdep := range n.rdeps {
					if rdep.remDeps.Add(-1) == 0 {
						ready.push(rdep)
					}
				}
				ready.release(weight)
				if remaining.Add(-1) == 0 {
					ready.close()
				}
			}
		})
	}
	wg.Wait()
	return context.Cause(ctx)
}

// releaseDeps tells the dependencies of n that n is complete. A dependency
// without other importers frees its types, its facts, and its files, if decide
// does not need them.
//
// Only the importers have types and facts with the positions of a dependency. All
// that is left of an importer has its positions as text: see pkgResult and pkgErr.
func (r *run) releaseDeps(n *pkgNode) {
	for _, dep := range n.transDeps {
		if dep.remImporters.Add(-1) == 0 && !r.keepsTypes {
			dep.tpkg = nil
			dep.ownFacts = nil
			removeFiles(r.fset, dep.files)
			dep.files = nil
		}
	}
	n.transDeps = nil
}

// maxWork is the limit of [engine.LimitWork] for one package. The largest of 12,000 packages in real projects needs 20 million units.
var maxWork int64 = 200_000_000

// process parses, checks, and analyzes one package. It returns true if the facts
// are from an earlier run. A package that does not compile, or that gotcha cannot
// analyze, is not an error: its node has the error.
func (r *run) process(n *pkgNode) (cached bool, err error) {
	for _, dep := range n.deps {
		if dep.pkgErr != nil {
			n.pkgErr = dep.pkgErr
			return false, nil
		}
	}
	if len(n.pkg.CompiledGoFiles) == 0 {
		return false, nil
	}
	hasTypes := n.tpkg != nil // from the first analysis; see decide
	if hasTypes && (!n.isRoot || n.cached) {
		return true, nil
	}

	analyzers := r.suite.Analyzers
	if !n.isRoot {
		analyzers = r.suite.DepAnalyzers
	}
	if n.defect != nil { // the second analysis needs only the types
		analyzers = nil
	}
	isAgain := n.isRoot && !n.cached && n.Reach != nil // see decide
	if isAgain && n.needed && !hasTypes {
		n.ownFacts, isAgain = r.cache.facts(n)
	}
	if isAgain {
		analyzers = []*analysis.Analyzer{reach.Analyzer} // the findings and the facts of the first analysis stay
	}
	if !isAgain && r.cache != nil {
		defer func() { n.content.factsData = nil }() // only storeTypes uses it
		var full bool
		if cached, full = r.cache.load(n, r.fset, &r.exportMu); full {
			return true, nil
		}
		// On a cold-cache miss for a dependency, serialize on (cacheDir, factCacheKey)
		// so concurrent runs in the same process do not analyze the same stdlib/dep
		// package simultaneously.
		if !n.isRoot && n.factCacheKey != "" && !r.cache.hasEdited(n) {
			unlock := r.cache.lockKey(n.factCacheKey)
			defer unlock()
			if cached, full = r.cache.load(n, r.fset, &r.exportMu); full {
				return true, nil
			}
		}
		if cached { // the last call found the facts: another process can remove them between the calls
			analyzers = nil
		}
	}

	checked, err := r.check(n, cached, len(analyzers) > 0)
	if err != nil {
		// An error of the type checker looks for its position in the file set only
		// when it makes its text, and the file set can lose the files before that.
		n.pkgErr = errors.New(err.Error())
		return false, nil
	}
	if n.needed && !hasTypes {
		n.files = checked.files // the importers use the positions of the declarations
	} else {
		defer removeFiles(r.fset, checked.files)
	}
	if r.cache != nil {
		n.changed = !checked.current || !r.cache.verifyUnparsed(n.pkg) || n.defect != nil
		if r.loaded != nil {
			n.changed = n.changed || r.loaded.depChanged[n]
		} else {
			for _, dep := range n.deps {
				n.changed = n.changed || dep.changed
			}
		}
	}
	if n.needed && !hasTypes {
		// The copy drops the scopes of the function bodies and the unexported
		// declarations, so the memory of the original can go away.
		n.tpkg = compactPackage(checked.types)
	}
	if len(analyzers) == 0 {
		if cached && n.needed && r.cache != nil {
			r.cache.storeTypes(n, r.fset)
		}
		return cached, nil
	}

	var imported map[*types.Package]*pkgFacts
	if r.loaded != nil {
		imported, n.without = r.loaded.dependencies(n)
	} else {
		imported = make(map[*types.Package]*pkgFacts, len(n.transDeps))
		n.without = nil
		for _, dep := range n.transDeps {
			if dep.defect != nil {
				n.without = append(n.without, dep.pkg.PkgPath)
			}
			if dep.tpkg != nil && dep.ownFacts != nil {
				imported[dep.tpkg] = dep.ownFacts
			}
		}
	}
	facts := newFactSet(checked.types, imported)
	if !n.isRoot {
		analyzers = r.filterDepAnalyzers(analyzers, checked, facts)
	}
	if len(analyzers) > 0 {
		var ignores report.IgnoreSet
		if n.isRoot {
			ignores.AddFiles(r.fset, checked.syntax.files)
		}
		var known []claim.Finding
		if isAgain {
			known = n.Findings
		}
		var result pkgResult
		endWork := engine.LimitWork(checked.types, maxWork)
		err := guard(func() error {
			results, err := r.runAnalyzers(n, analyzers, checked, facts)
			if err == nil && n.isRoot {
				result = r.collect(results, &ignores, known, checked.hashes)
				if n.pkg.Module != nil {
					reach.MarkOwnMethods(result.Findings, checked.types, n.pkg.Module.Path)
				}
			}
			return err
		})
		if limit := endWork(); limit != nil {
			err = limit // each other error can be an effect of the limit
		}
		if err != nil {
			n.defect = fmt.Errorf("internal error of gotcha in the package %s: %w", n.pkg.ID, err)
			n.changed, n.pkgResult = true, pkgResult{}
			return false, nil
		}
		if isAgain {
			n.Reach = result.Reach
			r.cache.storeResult(n)
			return false, nil
		}
		if n.isRoot {
			n.pkgResult = result
		}
		if (n.needed || r.cache != nil) && !hasTypes {
			n.ownFacts = facts.exportOwn()
		}
	}
	err = r.cache.store(n, r.fset)
	if !n.needed && !hasTypes {
		n.ownFacts = nil // only the cache used them
	}
	return false, err
}

// collect returns the parts of the results that the report needs, without those
// that a comment in the source ignores. known has the findings of an earlier
// analysis of the package. The new fixes get the hashes of the files that they edit.
func (r *run) collect(results []any, ignores *report.IgnoreSet, known []claim.Finding, hashes map[string]string) pkgResult {
	out := pkgResult{Findings: slices.Clone(known)}
	for _, res := range results {
		for _, f := range r.suite.Findings(res) {
			for _, fix := range f.Fixes {
				for i := range fix.Edits {
					fix.Edits[i].FileHash = hashes[fix.Edits[i].File]
				}
			}
			out.Findings = append(out.Findings, f)
		}
		out.Matrices = append(out.Matrices, r.suite.Matrices(res)...)
		if summary, ok := res.(*reach.Summary); ok {
			summary.Ignore(ignores.Matches)
			out.Reach = summary
		}
	}
	out.Findings = slices.DeleteFunc(out.Findings, func(f claim.Finding) bool { return ignores.Matches(f.File, f.Line, f.Rule) })
	if out.Reach != nil {
		r.suite.Examine(out.Findings, out.Reach, r.asked)
	}
	return out
}
