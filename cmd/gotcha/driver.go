package main

import (
	"bytes"
	"context"
	"encoding/gob"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/gcexportdata"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/types/objectpath"

	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/provenance"
)

// defaultWorkers returns the default number of concurrent package workers.
// Bounding concurrency keeps peak heap size low on large dependency graphs
// while still saturating multiple cores.
func defaultWorkers() int {
	return max(1, min(runtime.GOMAXPROCS(0), 4))
}

var (
	gobRegMu       sync.Mutex
	gobRegFactType = make(map[reflect.Type]bool)
)

// registerAnalyzerFacts registers all fact types reachable from analyzers
// with encoding/gob.
func registerAnalyzerFacts(analyzers []*analysis.Analyzer) {
	gobRegMu.Lock()
	defer gobRegMu.Unlock()

	seen := make(map[*analysis.Analyzer]bool)
	var visit func(a *analysis.Analyzer)
	visit = func(a *analysis.Analyzer) {
		if seen[a] {
			return
		}
		seen[a] = true
		for _, f := range a.FactTypes {
			t := reflect.TypeOf(f)
			if !gobRegFactType[t] {
				gob.Register(f)
				gobRegFactType[t] = true
			}
		}
		for _, req := range a.Requires {
			visit(req)
		}
	}
	for _, a := range analyzers {
		visit(a)
	}
}

// factSet is a per-package set of analysis.Facts, modeled after
// golang.org/x/tools/internal/facts.Set.
type factSet struct {
	pkg *types.Package
	mu  sync.Mutex
	m   map[factKey]analysis.Fact
}

type factKey struct {
	pkg *types.Package
	obj types.Object // nil for package facts
	t   reflect.Type
}

type gobFact struct {
	PkgPath string
	Object  objectpath.Path
	Fact    analysis.Fact
}

func newFactSet(pkg *types.Package) *factSet {
	return &factSet{
		pkg: pkg,
		m:   make(map[factKey]analysis.Fact),
	}
}

func (s *factSet) importObjectFact(obj types.Object, ptr analysis.Fact) bool {
	if obj == nil {
		panic("nil object")
	}
	k := factKey{pkg: obj.Pkg(), obj: obj, t: reflect.TypeOf(ptr)}
	s.mu.Lock()
	v, ok := s.m[k]
	s.mu.Unlock()
	if ok {
		reflect.ValueOf(ptr).Elem().Set(reflect.ValueOf(v).Elem())
		return true
	}
	return false
}

func (s *factSet) exportObjectFact(obj types.Object, fact analysis.Fact) {
	if obj.Pkg() != s.pkg {
		panic(fmt.Sprintf("in package %s: ExportObjectFact(%s, %T): object belongs to another package", s.pkg, obj, fact))
	}
	k := factKey{pkg: obj.Pkg(), obj: obj, t: reflect.TypeOf(fact)}
	s.mu.Lock()
	s.m[k] = fact
	s.mu.Unlock()
}

func (s *factSet) allObjectFacts(filter map[reflect.Type]bool) []analysis.ObjectFact {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []analysis.ObjectFact
	for k, v := range s.m {
		if k.obj != nil && filter[k.t] {
			out = append(out, analysis.ObjectFact{Object: k.obj, Fact: v})
		}
	}
	return out
}

func (s *factSet) importPackageFact(pkg *types.Package, ptr analysis.Fact) bool {
	if pkg == nil {
		panic("nil package")
	}
	k := factKey{pkg: pkg, t: reflect.TypeOf(ptr)}
	s.mu.Lock()
	v, ok := s.m[k]
	s.mu.Unlock()
	if ok {
		reflect.ValueOf(ptr).Elem().Set(reflect.ValueOf(v).Elem())
		return true
	}
	return false
}

func (s *factSet) exportPackageFact(fact analysis.Fact) {
	k := factKey{pkg: s.pkg, t: reflect.TypeOf(fact)}
	s.mu.Lock()
	s.m[k] = fact
	s.mu.Unlock()
}

func (s *factSet) allPackageFacts(filter map[reflect.Type]bool) []analysis.PackageFact {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []analysis.PackageFact
	for k, v := range s.m {
		if k.obj == nil && filter[k.t] {
			out = append(out, analysis.PackageFact{Package: k.pkg, Fact: v})
		}
	}
	return out
}

// decodeOwnInto decodes gob-encoded own-facts for a single imported package
// factPkg into s.
func (s *factSet) decodeOwnInto(factPkg *types.Package, data []byte) error {
	if len(data) == 0 || factPkg == nil {
		return nil
	}
	var gfacts []gobFact
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&gfacts); err != nil {
		return fmt.Errorf("decoding facts for %s: %w", factPkg.Path(), err)
	}
	for _, gf := range gfacts {
		k := factKey{pkg: factPkg, t: reflect.TypeOf(gf.Fact)}
		if gf.Object != "" {
			obj, err := objectpath.Object(factPkg, gf.Object)
			if err != nil {
				continue
			}
			k.obj = obj
		}
		s.m[k] = gf.Fact
	}
	return nil
}

// encodeOwn serializes only the facts exported by s.pkg itself (never
// re-encoding imported facts, which avoids O(N^2) objectpath encoding
// across large dependency graphs).
func (s *factSet) encodeOwn() ([]byte, error) {
	encoder := new(objectpath.Encoder)
	var gfacts []gobFact

	s.mu.Lock()
	for k, fact := range s.m {
		if k.pkg != s.pkg {
			continue
		}
		var objPath objectpath.Path
		if k.obj != nil {
			p, err := encoder.For(k.obj)
			if err != nil {
				continue
			}
			objPath = p
		}
		gfacts = append(gfacts, gobFact{
			PkgPath: k.pkg.Path(),
			Object:  objPath,
			Fact:    fact,
		})
	}
	s.mu.Unlock()

	if len(gfacts) == 0 {
		return nil, nil
	}

	slices.SortFunc(gfacts, func(x, y gobFact) int {
		if c := strings.Compare(string(x.Object), string(y.Object)); c != 0 {
			return c
		}
		return strings.Compare(reflect.TypeOf(x.Fact).String(), reflect.TypeOf(y.Fact).String())
	})

	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(gfacts); err != nil {
		return nil, fmt.Errorf("encoding facts for %s: %w", s.pkg.Path(), err)
	}
	return buf.Bytes(), nil
}

// pkgNode represents one package in the bottom-up analysis DAG.
type pkgNode struct {
	pkg        *packages.Package
	isRoot     bool
	deps       []*pkgNode
	rdeps      []*pkgNode
	remDeps    atomic.Int32
	remConsume atomic.Int32

	// Precomputed cache keys (empty if caching disabled or uncacheable).
	rootCacheKey string
	factCacheKey string

	// Compact outputs: ownFacts holds only this package's own gob-encoded
	// facts (tiny, no pointers). exportData is only populated when
	// pkg.ExportFile is empty and cleared as soon as remConsume hits 0.
	ownFacts   []byte
	exportData []byte

	// Root-only outputs.
	findings []report.Finding
	matrices []report.LockMatrixReport
	pkgErr   error // compile/typecheck error for this package
}

// analyzerPlan holds the deduplicated analyzer DAGs for root vs dependency
// packages.
type analyzerPlan struct {
	rootAnalyzers []*analysis.Analyzer
	depAnalyzers  []*analysis.Analyzer
	factFilters   map[*analysis.Analyzer]map[reflect.Type]bool
}

func buildAnalyzerPlan(roots, deps []*analysis.Analyzer) *analyzerPlan {
	registerAnalyzerFacts(roots)
	registerAnalyzerFacts(deps)

	filters := make(map[*analysis.Analyzer]map[reflect.Type]bool)
	seen := make(map[*analysis.Analyzer]bool)
	var collectFilters func(a *analysis.Analyzer)
	collectFilters = func(a *analysis.Analyzer) {
		if seen[a] {
			return
		}
		seen[a] = true
		if len(a.FactTypes) > 0 {
			m := make(map[reflect.Type]bool, len(a.FactTypes))
			for _, f := range a.FactTypes {
				m[reflect.TypeOf(f)] = true
			}
			filters[a] = m
		}
		for _, req := range a.Requires {
			collectFilters(req)
		}
	}
	for _, a := range roots {
		collectFilters(a)
	}
	for _, a := range deps {
		collectFilters(a)
	}

	return &analyzerPlan{
		rootAnalyzers: roots,
		depAnalyzers:  deps,
		factFilters:   filters,
	}
}

type streamResult struct {
	findings map[*packages.Package][]report.Finding
	matrices map[*packages.Package][]report.LockMatrixReport
	// typeErrors maps root packages that failed parsing/typechecking to their error.
	typeErrors map[*packages.Package]error
}

// analyzeStreaming runs the suite bottom-up over the package DAG of roots
// with bounded concurrency, immediately evicting AST, type info, SSA, VTA,
// and analyzer results after each package finishes.
func analyzeStreaming(s *suite.Suite, roots []*packages.Package, cache *diskCache, workers int) (*streamResult, error) {
	if err := analysis.Validate(s.Analyzers); err != nil {
		return nil, err
	}
	if len(s.DepAnalyzers) > 0 {
		if err := analysis.Validate(s.DepAnalyzers); err != nil {
			return nil, err
		}
	}
	if workers < 1 {
		workers = defaultWorkers()
	}

	plan := buildAnalyzerPlan(s.Analyzers, s.DepAnalyzers)

	// Build the package DAG reachable from roots (excluding unsafe).
	nodes := make(map[*packages.Package]*pkgNode)
	var allNodes []*pkgNode
	var getNode func(p *packages.Package) *pkgNode
	getNode = func(p *packages.Package) *pkgNode {
		if p == nil || p.PkgPath == "unsafe" {
			return nil
		}
		if n, ok := nodes[p]; ok {
			return n
		}
		n := &pkgNode{pkg: p}
		nodes[p] = n
		allNodes = append(allNodes, n)
		depSeen := make(map[*packages.Package]bool, len(p.Imports))
		for _, imp := range p.Imports {
			if imp == nil || imp.PkgPath == "unsafe" || depSeen[imp] {
				continue
			}
			depSeen[imp] = true
			dn := getNode(imp)
			if dn != nil {
				n.deps = append(n.deps, dn)
				dn.rdeps = append(dn.rdeps, n)
			}
		}
		return n
	}

	for _, r := range roots {
		n := getNode(r)
		if n != nil {
			n.isRoot = true
		}
	}

	if len(allNodes) == 0 {
		return &streamResult{
			findings:   make(map[*packages.Package][]report.Finding),
			matrices:   make(map[*packages.Package][]report.LockMatrixReport),
			typeErrors: make(map[*packages.Package]error),
		}, nil
	}

	// Precompute cache keys single-threaded before launching workers so
	// diskCache's in-memory hash maps need no locking.
	if cache != nil {
		for _, n := range allNodes {
			if fk, ok := cache.factKey(n.pkg); ok {
				n.factCacheKey = fk
			}
			if n.isRoot {
				if rk, ok := cache.pkgKey(n.pkg); ok {
					n.rootCacheKey = rk
				}
			}
		}
	}

	ready := make(chan *pkgNode, len(allNodes))
	for _, n := range allNodes {
		n.remDeps.Store(int32(len(n.deps)))
		n.remConsume.Store(int32(len(n.rdeps)))
		if len(n.deps) == 0 {
			ready <- n
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		remaining atomic.Int64
		errOnce   sync.Once
		firstErr  error
	)
	remaining.Store(int64(len(allNodes)))

	setErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancel()
		})
	}

	numWorkers := min(workers, len(allNodes))
	var wg sync.WaitGroup
	for range numWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case node, ok := <-ready:
					if !ok {
						return
					}
					if err := processNode(s, plan, node, cache); err != nil {
						setErr(err)
						return
					}
					// Release direct dependencies' in-memory exportData once
					// all of their consumers have finished.
					for _, dep := range node.deps {
						if dep.remConsume.Add(-1) == 0 {
							dep.exportData = nil
						}
					}
					// Schedule reverse dependencies whose inputs are all ready.
					for _, rdep := range node.rdeps {
						if rdep.remDeps.Add(-1) == 0 {
							ready <- rdep
						}
					}
					if remaining.Add(-1) == 0 {
						close(ready)
					}
				}
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}

	res := &streamResult{
		findings:   make(map[*packages.Package][]report.Finding, len(roots)),
		matrices:   make(map[*packages.Package][]report.LockMatrixReport, len(roots)),
		typeErrors: make(map[*packages.Package]error),
	}
	for _, r := range roots {
		if n := nodes[r]; n != nil {
			if n.pkgErr != nil {
				res.typeErrors[r] = n.pkgErr
			} else {
				res.findings[r] = n.findings
				res.matrices[r] = n.matrices
			}
		}
	}
	return res, nil
}

func processNode(s *suite.Suite, plan *analyzerPlan, node *pkgNode, cache *diskCache) error {
	needForRdeps := len(node.rdeps) > 0
	needExportFallback := needForRdeps && node.pkg.ExportFile == ""

	// Check if any direct dependency failed to type-check.
	for _, dep := range node.deps {
		if dep.pkgErr != nil {
			node.pkgErr = dep.pkgErr
			return nil
		}
	}

	// Fast path: check disk cache before parsing or type-checking.
	if cache != nil && !needExportFallback {
		if node.isRoot {
			if node.rootCacheKey != "" {
				if entry, ok := cache.get(node.rootCacheKey); ok {
					if !needForRdeps {
						node.findings = entry.Findings
						node.matrices = entry.Matrices
						return nil
					}
					if node.factCacheKey != "" {
						if fb, fok := cache.getFacts(node.factCacheKey); fok {
							node.findings = entry.Findings
							node.matrices = entry.Matrices
							node.ownFacts = fb
							return nil
						}
					}
				}
			}
		} else if node.factCacheKey != "" {
			if fb, ok := cache.getFacts(node.factCacheKey); ok {
				node.ownFacts = fb
				return nil
			}
		}
	}

	// Empty package (no Go files to analyze).
	if len(node.pkg.CompiledGoFiles) == 0 {
		return nil
	}

	// If this is a non-root package and no analyzers export facts,
	// we only need to type-check if reverse deps need its exportData.
	analyzers := plan.rootAnalyzers
	if !node.isRoot {
		analyzers = plan.depAnalyzers
		if len(analyzers) == 0 && !needExportFallback {
			return nil
		}
	}

	// 1. Parse source files into a fresh, package-local FileSet.
	fset := token.NewFileSet()
	files := make([]*ast.File, 0, len(node.pkg.CompiledGoFiles))
	for _, filename := range node.pkg.CompiledGoFiles {
		f, err := parser.ParseFile(fset, filename, nil, parser.ParseComments)
		if err != nil {
			node.pkgErr = err
			return nil
		}
		files = append(files, f)
	}

	// 2. Type-check against direct imports' export data.
	depByPkg := make(map[*packages.Package]*pkgNode, len(node.deps))
	for _, dn := range node.deps {
		depByPkg[dn.pkg] = dn
	}

	imports := make(map[string]*types.Package)
	importer := importerFunc(func(importPath string) (*types.Package, error) {
		if importPath == "unsafe" {
			return types.Unsafe, nil
		}
		depPkg := node.pkg.Imports[importPath]
		canonicalPath := importPath
		if depPkg != nil {
			canonicalPath = depPkg.PkgPath
		}
		if tp, ok := imports[canonicalPath]; ok && tp.Complete() {
			return tp, nil
		}
		if depPkg == nil {
			return nil, fmt.Errorf("cannot resolve import %q in %s", importPath, node.pkg.ID)
		}
		if depPkg.ExportFile != "" {
			f, err := os.Open(depPkg.ExportFile)
			if err != nil {
				return nil, fmt.Errorf("open export file for %s: %w", canonicalPath, err)
			}
			defer f.Close()
			r, err := gcexportdata.NewReader(f)
			if err != nil {
				return nil, fmt.Errorf("read export header for %s: %w", canonicalPath, err)
			}
			return gcexportdata.Read(r, fset, imports, canonicalPath)
		}
		if dn := depByPkg[depPkg]; dn != nil && len(dn.exportData) > 0 {
			return gcexportdata.Read(bytes.NewReader(dn.exportData), fset, imports, canonicalPath)
		}
		return nil, fmt.Errorf("no export data for %s (imported by %s)", canonicalPath, node.pkg.ID)
	})

	sizes := node.pkg.TypesSizes
	if sizes == nil {
		sizes = types.SizesFor("gc", build.Default.GOARCH)
	}
	var goVersion string
	if node.pkg.Module != nil && node.pkg.Module.GoVersion != "" {
		v := node.pkg.Module.GoVersion
		if !strings.HasPrefix(v, "go") {
			v = "go" + v
		}
		goVersion = v
	}

	tc := &types.Config{
		Importer:  importer,
		Sizes:     sizes,
		GoVersion: goVersion,
	}
	info := &types.Info{
		Types:        make(map[ast.Expr]types.TypeAndValue),
		Defs:         make(map[*ast.Ident]types.Object),
		Uses:         make(map[*ast.Ident]types.Object),
		Implicits:    make(map[ast.Node]types.Object),
		Instances:    make(map[*ast.Ident]types.Instance),
		Scopes:       make(map[ast.Node]*types.Scope),
		Selections:   make(map[*ast.SelectorExpr]*types.Selection),
		FileVersions: make(map[*ast.File]string),
	}

	tpkg, err := tc.Check(node.pkg.PkgPath, fset, files, info)
	if err != nil {
		node.pkgErr = err
		return nil
	}

	if needExportFallback {
		var buf bytes.Buffer
		if err := gcexportdata.Write(&buf, fset, tpkg); err != nil {
			return fmt.Errorf("write export data for %s: %w", node.pkg.ID, err)
		}
		node.exportData = buf.Bytes()
	}

	if len(analyzers) == 0 {
		return nil
	}

	// 3. Decode own-facts for every imported package present in imports
	// (both direct imports and indirect packages referenced in their APIs).
	// Note: unlike checker.Analyze, package facts from indirect dependencies
	// not referenced in export data are not inherited; this matches
	// unitchecker semantics and is sound for all current package facts
	// (NoWait, AtomicFields), which describe the exporting package's own
	// functions and fields.
	// Walking node's own transitive deps guarantees every looked-up node
	// has already completed (data-race free) and picks the exact package
	// variant (e.g. non-test vs test variant) that node depends on.
	transDepByPath := make(map[string]*pkgNode, len(imports))
	var collectDeps func(n *pkgNode)
	collectDeps = func(n *pkgNode) {
		for _, dn := range n.deps {
			if _, seen := transDepByPath[dn.pkg.PkgPath]; seen {
				continue
			}
			transDepByPath[dn.pkg.PkgPath] = dn
			collectDeps(dn)
		}
	}
	collectDeps(node)

	fsetFacts := newFactSet(tpkg)
	for pkgPath, factPkg := range imports {
		if dn := transDepByPath[pkgPath]; dn != nil && len(dn.ownFacts) > 0 {
			if err := fsetFacts.decodeOwnInto(factPkg, dn.ownFacts); err != nil {
				return err
			}
		}
	}

	// Fast-skip SSA construction and provenance analysis on dependency
	// packages when only provenance facts are needed and the package
	// cannot export any UnsafeSummary fact.
	if !node.isRoot && len(analyzers) == 1 && analyzers[0] == provenance.FactsOnlyAnalyzer {
		objFacts := fsetFacts.allObjectFacts(plan.factFilters[provenance.FactsOnlyAnalyzer])
		if !provenance.MayExportFacts(tpkg, info, objFacts) {
			if cache != nil && node.factCacheKey != "" && cache.verifyUnchanged(node.pkg) {
				cache.putFacts(node.factCacheKey, nil)
			}
			return nil
		}
	}

	// 4. Execute the analyzer DAG for this single package.
	module := &analysis.Module{}
	if mod := node.pkg.Module; mod != nil {
		module = &analysis.Module{
			Path:      mod.Path,
			Version:   mod.Version,
			GoVersion: mod.GoVersion,
		}
	}

	type localAction struct {
		done   bool
		result any
		err    error
	}
	localActions := make(map[*analysis.Analyzer]*localAction)
	var execLocal func(a *analysis.Analyzer) *localAction
	execLocal = func(a *analysis.Analyzer) *localAction {
		if act, ok := localActions[a]; ok && act.done {
			return act
		}
		act := &localAction{done: true}
		localActions[a] = act

		inputs := make(map[*analysis.Analyzer]any, len(a.Requires))
		for _, req := range a.Requires {
			reqAct := execLocal(req)
			if reqAct.err != nil {
				act.err = reqAct.err
				return act
			}
			inputs[req] = reqAct.result
		}

		filter := plan.factFilters[a]
		pass := &analysis.Pass{
			Analyzer:     a,
			Fset:         fset,
			Files:        files,
			OtherFiles:   node.pkg.OtherFiles,
			IgnoredFiles: node.pkg.IgnoredFiles,
			Pkg:          tpkg,
			TypesInfo:    info,
			TypesSizes:   sizes,
			Module:       module,
			ResultOf:     inputs,
			Report:       func(analysis.Diagnostic) {},
			ReadFile:     os.ReadFile,
			ImportObjectFact: func(obj types.Object, fact analysis.Fact) bool {
				return fsetFacts.importObjectFact(obj, fact)
			},
			ExportObjectFact: func(obj types.Object, fact analysis.Fact) {
				fsetFacts.exportObjectFact(obj, fact)
			},
			AllObjectFacts: func() []analysis.ObjectFact {
				return fsetFacts.allObjectFacts(filter)
			},
			ImportPackageFact: func(p *types.Package, fact analysis.Fact) bool {
				return fsetFacts.importPackageFact(p, fact)
			},
			ExportPackageFact: func(fact analysis.Fact) {
				fsetFacts.exportPackageFact(fact)
			},
			AllPackageFacts: func() []analysis.PackageFact {
				return fsetFacts.allPackageFacts(filter)
			},
		}

		res, err := a.Run(pass)
		if err != nil {
			act.err = fmt.Errorf("%s@%s: %w", a.Name, node.pkg.ID, err)
			return act
		}
		act.result = res
		return act
	}

	for _, a := range analyzers {
		act := execLocal(a)
		if act.err != nil {
			return act.err
		}
	}

	// 5. Extract root findings/matrices and apply inline ignores before
	// fset and files go out of scope.
	if node.isRoot {
		var findings []report.Finding
		var matrices []report.LockMatrixReport
		for _, a := range analyzers {
			res := localActions[a].result
			findings = append(findings, s.Findings(res)...)
			matrices = append(matrices, s.Matrices(res)...)
		}
		ignores := &report.IgnoreSet{}
		ignores.AddFiles(fset, files)
		findings, _ = ignores.Filter(findings)
		node.findings = findings
		node.matrices = matrices
	}

	// 6. Encode this package's own facts for downstream importers and/or
	// the disk cache.
	if needForRdeps || (cache != nil && node.factCacheKey != "") {
		encoded, err := fsetFacts.encodeOwn()
		if err != nil {
			return err
		}
		if needForRdeps {
			node.ownFacts = encoded
		}
		if cache != nil && node.factCacheKey != "" {
			// Verify source files did not change during analysis.
			if cache.verifyUnchanged(node.pkg) {
				cache.putFacts(node.factCacheKey, encoded)
				if node.isRoot && node.rootCacheKey != "" {
					cache.put(node.rootCacheKey, pkgCacheEntry{
						Findings: node.findings,
						Matrices: node.matrices,
					})
				}
			}
		}
	} else if cache != nil && node.isRoot && node.rootCacheKey != "" {
		if cache.verifyUnchanged(node.pkg) {
			cache.put(node.rootCacheKey, pkgCacheEntry{
				Findings: node.findings,
				Matrices: node.matrices,
			})
		}
	}

	return nil
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }
