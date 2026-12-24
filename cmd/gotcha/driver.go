package main

import (
	"bytes"
	"container/heap"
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

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/reach"
	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/suite"
	"github.com/ryanfowler/gotcha/internal/unsafeaudit/provenance"
)

// defaultWorkers returns the default number of concurrent package workers.
// It utilizes all available CPUs (respecting GOMAXPROCS).
func defaultWorkers() int {
	return max(1, runtime.GOMAXPROCS(0))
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

func copyFact(dst, src analysis.Fact) {
	switch d := dst.(type) {
	case *facts.LockSummary:
		*d = *src.(*facts.LockSummary)
	case *facts.UnsafeSummary:
		*d = *src.(*facts.UnsafeSummary)
	case *facts.UnsafePkgFlags:
		*d = *src.(*facts.UnsafePkgFlags)
	case *facts.RaceSummary:
		*d = *src.(*facts.RaceSummary)
	case *facts.NoWait:
		*d = *src.(*facts.NoWait)
	case *facts.AtomicFields:
		*d = *src.(*facts.AtomicFields)
	case *engine.NoReturn:
		*d = *src.(*engine.NoReturn)
	default:
		reflect.ValueOf(dst).Elem().Set(reflect.ValueOf(src).Elem())
	}
}

type objFactEntry struct {
	path objectpath.Path
	name string // types.Object.Name(), empty when decoded from disk cache
	typ  reflect.Type
	fact analysis.Fact
}

type pkgFactEntry struct {
	typ  reflect.Type
	fact analysis.Fact
}

// pkgFacts holds the immutable own-facts exported by one package.
// It is shared read-only across all downstream packages without gob
// encoding/decoding or eager objectpath resolution.
//
// Contract: analyzers must treat imported facts (including any slices or maps
// inside them) as strictly read-only after export, because copyFact performs a
// shallow struct copy and multiple downstream packages share the underlying
// fact values concurrently.
type pkgFacts struct {
	pkgFacts []pkgFactEntry
	// objFacts is sorted by (compareType, name) when hasNames is true,
	// or by compareType when decoded from the disk cache (hasNames == false).
	objFacts []objFactEntry
	hasNames bool
}

func compareType(a, b reflect.Type) int {
	if a == b {
		return 0
	}
	if c := strings.Compare(a.String(), b.String()); c != 0 {
		return c
	}
	// Tie-break distinct types with identical String() (e.g. same package
	// basename in different import paths) by full package path.
	pa, pb := typePkgPath(a), typePkgPath(b)
	return strings.Compare(pa, pb)
}

func typePkgPath(t reflect.Type) string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.PkgPath()
}

func buildPkgFacts(pkgFactsList []pkgFactEntry, objFactsList []objFactEntry, withNames bool) *pkgFacts {
	if len(pkgFactsList) == 0 && len(objFactsList) == 0 {
		return nil
	}
	if len(objFactsList) > 1 {
		slices.SortFunc(objFactsList, func(a, b objFactEntry) int {
			if c := compareType(a.typ, b.typ); c != 0 {
				return c
			}
			if withNames {
				return strings.Compare(a.name, b.name)
			}
			return 0
		})
	}
	return &pkgFacts{
		pkgFacts: pkgFactsList,
		objFacts: objFactsList,
		hasNames: withNames,
	}
}

// objRangeByType returns the contiguous subslice of pf.objFacts whose typ == t.
func (pf *pkgFacts) objRangeByType(t reflect.Type) []objFactEntry {
	objs := pf.objFacts
	if len(objs) == 0 {
		return nil
	}
	lo, _ := slices.BinarySearchFunc(objs, t, func(e objFactEntry, target reflect.Type) int {
		return compareType(e.typ, target)
	})
	if lo >= len(objs) || objs[lo].typ != t {
		return nil
	}
	hi := lo + 1
	for hi < len(objs) && objs[hi].typ == t {
		hi++
	}
	return objs[lo:hi]
}

// objRangeByName returns the contiguous subslice of pf.objFacts whose
// typ == t and name == name. Requires pf.hasNames == true.
func (pf *pkgFacts) objRangeByName(t reflect.Type, name string) []objFactEntry {
	objs := pf.objFacts
	if len(objs) == 0 {
		return nil
	}
	lo, _ := slices.BinarySearchFunc(objs, name, func(e objFactEntry, target string) int {
		if c := compareType(e.typ, t); c != 0 {
			return c
		}
		return strings.Compare(e.name, target)
	})
	if lo >= len(objs) || objs[lo].typ != t || objs[lo].name != name {
		return nil
	}
	hi := lo + 1
	for hi < len(objs) && objs[hi].typ == t && objs[hi].name == name {
		hi++
	}
	return objs[lo:hi]
}

// encodeGob serializes pf into gob bytes for the on-disk fact cache.
func (pf *pkgFacts) encodeGob(pkgPath string) ([]byte, error) {
	if pf == nil || (len(pf.pkgFacts) == 0 && len(pf.objFacts) == 0) {
		return nil, nil
	}
	gfacts := make([]gobFact, 0, len(pf.pkgFacts)+len(pf.objFacts))
	for _, e := range pf.pkgFacts {
		gfacts = append(gfacts, gobFact{
			PkgPath: pkgPath,
			Fact:    e.fact,
		})
	}
	for _, e := range pf.objFacts {
		gfacts = append(gfacts, gobFact{
			PkgPath: pkgPath,
			Object:  e.path,
			Fact:    e.fact,
		})
	}
	slices.SortFunc(gfacts, func(x, y gobFact) int {
		if c := strings.Compare(string(x.Object), string(y.Object)); c != 0 {
			return c
		}
		return strings.Compare(reflect.TypeOf(x.Fact).String(), reflect.TypeOf(y.Fact).String())
	})
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(gfacts); err != nil {
		return nil, fmt.Errorf("encoding facts for %s: %w", pkgPath, err)
	}
	return buf.Bytes(), nil
}

// decodeGobFacts decodes gob-encoded own-facts from the disk cache once into
// an immutable pkgFacts.
func decodeGobFacts(pkgPath string, data []byte) (*pkgFacts, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var gfacts []gobFact
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&gfacts); err != nil {
		return nil, fmt.Errorf("decoding facts for %s: %w", pkgPath, err)
	}
	var pkgList []pkgFactEntry
	var objList []objFactEntry
	for _, gf := range gfacts {
		t := reflect.TypeOf(gf.Fact)
		if gf.Object == "" {
			pkgList = append(pkgList, pkgFactEntry{typ: t, fact: gf.Fact})
		} else {
			objList = append(objList, objFactEntry{path: gf.Object, typ: t, fact: gf.Fact})
		}
	}
	return buildPkgFacts(pkgList, objList, false), nil
}

type objFactKey struct {
	obj types.Object
	t   reflect.Type
}

type resolvedPkgType struct {
	pkg *types.Package
	t   reflect.Type
}

type resolvedPkgName struct {
	pkg  *types.Package
	t    reflect.Type
	name string
}

// factSet is a per-package set of analysis.Facts, modeled after
// golang.org/x/tools/internal/facts.Set. Imported object facts are resolved
// lazily on demand so packages only pay objectpath.Object for objects they
// actually query.
//
// factSet is safe for concurrent use by analyzers running in parallel
// within a single package.
type factSet struct {
	mu          sync.Mutex
	pkg         *types.Package
	ownObj      map[objFactKey]analysis.Fact
	ownPkg      map[reflect.Type]analysis.Fact
	imported    map[*types.Package]*pkgFacts
	resolvedObj map[objFactKey]analysis.Fact
	resolvedKey map[resolvedPkgName]bool
	resolvedAll map[resolvedPkgType]bool
}

type gobFact struct {
	PkgPath string
	Object  objectpath.Path
	Fact    analysis.Fact
}

func newFactSet(pkg *types.Package, imported map[*types.Package]*pkgFacts) *factSet {
	return &factSet{
		pkg:      pkg,
		imported: imported,
	}
}

func (s *factSet) resolveEntries(factPkg *types.Package, entries []objFactEntry) {
	if len(entries) == 0 {
		return
	}
	if s.resolvedObj == nil {
		s.resolvedObj = make(map[objFactKey]analysis.Fact, len(entries))
	}
	for _, e := range entries {
		obj, err := objectpath.Object(factPkg, e.path)
		if err != nil {
			continue
		}
		s.resolvedObj[objFactKey{obj: obj, t: e.typ}] = e.fact
	}
}

func (s *factSet) importObjectFact(obj types.Object, ptr analysis.Fact) bool {
	if obj == nil {
		panic("nil object")
	}
	t := reflect.TypeOf(ptr)
	pkg := obj.Pkg()
	s.mu.Lock()
	defer s.mu.Unlock()
	if pkg == s.pkg {
		if v, ok := s.ownObj[objFactKey{obj: obj, t: t}]; ok {
			copyFact(ptr, v)
			return true
		}
		return false
	}
	pf := s.imported[pkg]
	if pf == nil || len(pf.objFacts) == 0 {
		return false
	}
	k := objFactKey{obj: obj, t: t}
	if v, ok := s.resolvedObj[k]; ok {
		copyFact(ptr, v)
		return true
	}
	pt := resolvedPkgType{pkg: pkg, t: t}
	if !s.resolvedAll[pt] {
		if pf.hasNames {
			entries := pf.objRangeByName(t, obj.Name())
			if len(entries) == 0 {
				return false
			}
			rk := resolvedPkgName{pkg: pkg, t: t, name: obj.Name()}
			if !s.resolvedKey[rk] {
				if s.resolvedKey == nil {
					s.resolvedKey = make(map[resolvedPkgName]bool)
				}
				s.resolvedKey[rk] = true
				s.resolveEntries(pkg, entries)
			}
		} else {
			if s.resolvedAll == nil {
				s.resolvedAll = make(map[resolvedPkgType]bool)
			}
			s.resolvedAll[pt] = true
			s.resolveEntries(pkg, pf.objRangeByType(t))
		}
		if v, ok := s.resolvedObj[k]; ok {
			copyFact(ptr, v)
			return true
		}
	}
	return false
}

func (s *factSet) exportObjectFact(obj types.Object, fact analysis.Fact) {
	if obj.Pkg() != s.pkg {
		panic(fmt.Sprintf("in package %s: ExportObjectFact(%s, %T): object belongs to another package", s.pkg, obj, fact))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownObj == nil {
		s.ownObj = make(map[objFactKey]analysis.Fact)
	}
	s.ownObj[objFactKey{obj: obj, t: reflect.TypeOf(fact)}] = fact
}

func (s *factSet) allObjectFacts(filter map[reflect.Type]bool) []analysis.ObjectFact {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []analysis.ObjectFact
	for k, v := range s.ownObj {
		if filter[k.t] {
			out = append(out, analysis.ObjectFact{Object: k.obj, Fact: v})
		}
	}
	if len(filter) == 0 {
		return out
	}
	for factPkg, pf := range s.imported {
		if pf == nil || len(pf.objFacts) == 0 {
			continue
		}
		for t := range filter {
			entries := pf.objRangeByType(t)
			if len(entries) == 0 {
				continue
			}
			pt := resolvedPkgType{pkg: factPkg, t: t}
			if !s.resolvedAll[pt] {
				if s.resolvedAll == nil {
					s.resolvedAll = make(map[resolvedPkgType]bool)
				}
				s.resolvedAll[pt] = true
				s.resolveEntries(factPkg, entries)
			}
		}
	}
	for k, v := range s.resolvedObj {
		if filter[k.t] {
			out = append(out, analysis.ObjectFact{Object: k.obj, Fact: v})
		}
	}
	return out
}

func (s *factSet) importPackageFact(pkg *types.Package, ptr analysis.Fact) bool {
	if pkg == nil {
		panic("nil package")
	}
	t := reflect.TypeOf(ptr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if pkg == s.pkg {
		if v, ok := s.ownPkg[t]; ok {
			copyFact(ptr, v)
			return true
		}
		return false
	}
	pf := s.imported[pkg]
	if pf == nil {
		return false
	}
	for _, e := range pf.pkgFacts {
		if e.typ == t {
			copyFact(ptr, e.fact)
			return true
		}
	}
	return false
}

func (s *factSet) exportPackageFact(fact analysis.Fact) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownPkg == nil {
		s.ownPkg = make(map[reflect.Type]analysis.Fact)
	}
	s.ownPkg[reflect.TypeOf(fact)] = fact
}

func (s *factSet) allPackageFacts(filter map[reflect.Type]bool) []analysis.PackageFact {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []analysis.PackageFact
	for t, v := range s.ownPkg {
		if filter[t] {
			out = append(out, analysis.PackageFact{Package: s.pkg, Fact: v})
		}
	}
	for factPkg, pf := range s.imported {
		if pf == nil {
			continue
		}
		for _, e := range pf.pkgFacts {
			if filter[e.typ] {
				out = append(out, analysis.PackageFact{Package: factPkg, Fact: e.fact})
			}
		}
	}
	return out
}

// exportOwn builds an immutable pkgFacts containing only the facts exported by
// s.pkg itself (never re-encoding imported facts, which avoids O(N^2)
// objectpath encoding across large dependency graphs).
func (s *factSet) exportOwn() *pkgFacts {
	if len(s.ownObj) == 0 && len(s.ownPkg) == 0 {
		return nil
	}
	var pkgList []pkgFactEntry
	if len(s.ownPkg) > 0 {
		pkgList = make([]pkgFactEntry, 0, len(s.ownPkg))
		for t, fact := range s.ownPkg {
			pkgList = append(pkgList, pkgFactEntry{typ: t, fact: fact})
		}
	}
	var objList []objFactEntry
	if len(s.ownObj) > 0 {
		encoder := new(objectpath.Encoder)
		objList = make([]objFactEntry, 0, len(s.ownObj))
		for k, fact := range s.ownObj {
			p, err := encoder.For(k.obj)
			if err != nil {
				continue
			}
			objList = append(objList, objFactEntry{
				path: p,
				name: k.obj.Name(),
				typ:  k.t,
				fact: fact,
			})
		}
	}
	return buildPkgFacts(pkgList, objList, true)
}

// pkgNode represents one package in the bottom-up analysis DAG.
type pkgNode struct {
	pkg             *packages.Package
	isRoot          bool
	deps            []*pkgNode
	rdeps           []*pkgNode
	transDeps       []*pkgNode // transitive dependencies; cleared once node finishes
	height          int        // longest path to a sink/root; used for critical-path scheduling
	sourceBytes     int64      // total bytes of CompiledGoFiles; used for memory-weighted scheduling
	remDeps         atomic.Int32
	remConsume      atomic.Int32
	remTransConsume atomic.Int32

	// Precomputed cache keys (empty if caching disabled or uncacheable).
	rootCacheKey string
	factCacheKey string

	// Shared read-only outputs for downstream importers, cleared as soon as
	// remTransConsume (or remConsume for exportData) hits 0.
	tpkg       *types.Package
	compact    bool // tpkg is a compact copy, without positions in the parsed files
	exportData []byte
	ownFacts   *pkgFacts

	// Root-only outputs.
	findings []report.Finding
	matrices []report.LockMatrixReport
	reach    *reach.Summary
	pkgErr   error // compile/typecheck error for this package
}

// analyzerPlan holds the deduplicated analyzer DAGs for root vs dependency
// packages, along with per-analyzer consumer counts so intermediate results
// can be released immediately after their last local consumer finishes.
type analyzerPlan struct {
	rootAnalyzers []*analysis.Analyzer
	depAnalyzers  []*analysis.Analyzer
	factFilters   map[*analysis.Analyzer]map[reflect.Type]bool
	rootConsumers map[*analysis.Analyzer]int
	depConsumers  map[*analysis.Analyzer]int
}

func countLocalConsumers(top []*analysis.Analyzer, keepTop bool) map[*analysis.Analyzer]int {
	counts := make(map[*analysis.Analyzer]int)
	seen := make(map[*analysis.Analyzer]bool)
	var visit func(a *analysis.Analyzer)
	visit = func(a *analysis.Analyzer) {
		if seen[a] {
			return
		}
		seen[a] = true
		for _, req := range a.Requires {
			counts[req]++
			visit(req)
		}
	}
	for _, a := range top {
		if keepTop {
			counts[a]++
		}
		visit(a)
	}
	return counts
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
		rootConsumers: countLocalConsumers(roots, true),
		depConsumers:  countLocalConsumers(deps, false),
	}
}

// nodeHeap orders ready pkgNodes by critical-path height descending, breaking
// ties by total source byte size then file count descending so bottleneck and
// large packages start early.
type nodeHeap []*pkgNode

func (h nodeHeap) Len() int { return len(h) }
func (h nodeHeap) Less(i, j int) bool {
	if h[i].height != h[j].height {
		return h[i].height > h[j].height
	}
	if h[i].sourceBytes != h[j].sourceBytes {
		return h[i].sourceBytes > h[j].sourceBytes
	}
	return len(h[i].pkg.CompiledGoFiles) > len(h[j].pkg.CompiledGoFiles)
}
func (h nodeHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *nodeHeap) Push(x any)   { *h = append(*h, x.(*pkgNode)) }
func (h *nodeHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

func pkgWeight(n *pkgNode, maxWeight int) int {
	nf := len(n.pkg.CompiledGoFiles)
	w := 1
	switch {
	case nf > 45:
		w = 4
	case nf > 20:
		w = 3
	case nf > 8:
		w = 2
	}
	switch {
	case n.sourceBytes > 2<<20:
		w = max(w, 4)
	case n.sourceBytes > 512<<10:
		w = max(w, 3)
	case n.sourceBytes > 128<<10:
		w = max(w, 2)
	}
	return min(w, maxWeight)
}

type readyQueue struct {
	mu        sync.Mutex
	cond      *sync.Cond
	h         nodeHeap
	closed    bool
	avail     int
	maxWeight int
	backfills int
}

func newReadyQueue(capHint, maxWeight int) *readyQueue {
	if maxWeight < 1 {
		maxWeight = 1
	}
	q := &readyQueue{
		h:         make(nodeHeap, 0, capHint),
		avail:     maxWeight,
		maxWeight: maxWeight,
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *readyQueue) push(n *pkgNode) {
	q.mu.Lock()
	if !q.closed {
		heap.Push(&q.h, n)
		q.cond.Broadcast()
	}
	q.mu.Unlock()
}

func (q *readyQueue) pop() (*pkgNode, int, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.closed {
		if len(q.h) == 0 {
			q.cond.Wait()
			continue
		}
		w := pkgWeight(q.h[0], q.maxWeight)
		if q.avail >= w {
			q.avail -= w
			q.backfills = 0
			return heap.Pop(&q.h).(*pkgNode), w, true
		}
		// Backfill a smaller ready package when budget is available so cores
		// do not sit idle behind a large head-of-line package, while bounding
		// consecutive backfills so the highest-priority package cannot starve.
		if q.avail > 0 && q.backfills < q.maxWeight/2 {
			bestIdx := -1
			for i := 1; i < len(q.h); i++ {
				if pkgWeight(q.h[i], q.maxWeight) <= q.avail {
					if bestIdx < 0 || q.h.Less(i, bestIdx) {
						bestIdx = i
					}
				}
			}
			if bestIdx >= 0 {
				n := heap.Remove(&q.h, bestIdx).(*pkgNode)
				bw := pkgWeight(n, q.maxWeight)
				q.avail -= bw
				q.backfills++
				return n, bw, true
			}
		}
		q.cond.Wait()
	}
	return nil, 0, false
}

func (q *readyQueue) release(w int) {
	q.mu.Lock()
	q.avail += w
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *readyQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

type streamResult struct {
	findings map[*packages.Package][]report.Finding
	matrices map[*packages.Package][]report.LockMatrixReport
	reach    []*reach.Summary // of the packages without errors
	// typeErrors maps root packages that failed parsing/typechecking to their error.
	typeErrors map[*packages.Package]error
}

// analyzeStreaming runs the suite bottom-up over the package DAG of roots
// with bounded concurrency, immediately evicting AST, type info, SSA, VTA,
// and analyzer results after each package finishes. If st is non-nil, it
// receives live package progress updates.
func analyzeStreaming(s *suite.Suite, roots []*packages.Package, cache *diskCache, workers int, st *status) (*streamResult, error) {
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

	// Compute transitive dependencies once per node and count transitive
	// consumers so tpkg and ownFacts can be released as soon as the last
	// package that transitively depends on a node finishes.
	transSeen := make(map[*pkgNode]int, len(allNodes))
	var markTrans func(root, cur *pkgNode, gen int)
	markTrans = func(root, cur *pkgNode, gen int) {
		for _, dn := range cur.deps {
			if transSeen[dn] == gen {
				continue
			}
			transSeen[dn] = gen
			root.transDeps = append(root.transDeps, dn)
			dn.remTransConsume.Add(1)
			markTrans(root, dn, gen)
		}
	}
	for i, n := range allNodes {
		markTrans(n, n, i+1)
	}

	// Share *types.Package instances (compacted via gcexportdata for larger
	// packages) and a single FileSet only when the disk cache is disabled (so
	// every package belongs to one consistent type universe and ExportFile
	// reads in cache mode never mix with shared packages or accumulate files
	// in a shared FileSet).
	shareTypes := cache == nil
	var sharedFset *token.FileSet
	if shareTypes {
		sharedFset = token.NewFileSet()
	}

	// Compute critical-path height (longest distance to any sink/root) so
	// workers schedule bottleneck dependencies and large packages first.
	var computeHeight func(n *pkgNode) int
	heightMemo := make(map[*pkgNode]int, len(allNodes))
	computeHeight = func(n *pkgNode) int {
		if h, ok := heightMemo[n]; ok {
			return h
		}
		h := 0
		for _, rdep := range n.rdeps {
			if rh := computeHeight(rdep) + 1; rh > h {
				h = rh
			}
		}
		heightMemo[n] = h
		n.height = h
		return h
	}
	for _, n := range allNodes {
		computeHeight(n)
		var totalBytes int64
		for _, f := range n.pkg.CompiledGoFiles {
			if st, err := os.Stat(f); err == nil {
				totalBytes += st.Size()
			}
		}
		n.sourceBytes = totalBytes
	}

	ready := newReadyQueue(len(allNodes), workers)
	for _, n := range allNodes {
		n.remDeps.Store(int32(len(n.deps)))
		n.remConsume.Store(int32(len(n.rdeps)))
		if len(n.deps) == 0 {
			ready.push(n)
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
	st.setProgress(len(allNodes), len(allNodes) > len(roots))

	setErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancel()
			ready.close()
		})
	}

	numWorkers := min(workers, len(allNodes))
	var wg sync.WaitGroup
	for range numWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				node, w, ok := ready.pop()
				if !ok {
					return
				}
				if ctx.Err() != nil {
					ready.release(w)
					return
				}
				cached, err := processNode(s, plan, sharedFset, node, cache, workers)
				if err != nil {
					setErr(err)
					ready.release(w)
					return
				}
				st.incDone(cached)
				// Release direct dependencies' fallback exportData once
				// all direct consumers have finished.
				for _, dep := range node.deps {
					if dep.remConsume.Add(-1) == 0 {
						dep.exportData = nil
					}
				}
				// Release transitive dependencies' shared tpkg and ownFacts
				// once all of their transitive consumers have finished.
				for _, dep := range node.transDeps {
					if dep.remTransConsume.Add(-1) == 0 {
						dep.tpkg = nil
						dep.ownFacts = nil
					}
				}
				node.transDeps = nil
				// Schedule reverse dependencies whose inputs are all ready.
				for _, rdep := range node.rdeps {
					if rdep.remDeps.Add(-1) == 0 {
						ready.push(rdep)
					}
				}
				ready.release(w)
				if remaining.Add(-1) == 0 {
					ready.close()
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
				if n.reach != nil {
					res.reach = append(res.reach, n.reach)
				}
			}
		}
	}
	return res, nil
}

func processNode(s *suite.Suite, plan *analyzerPlan, sharedFset *token.FileSet, node *pkgNode, cache *diskCache, workers int) (bool, error) {
	shareTypes := sharedFset != nil
	transDeps := node.transDeps
	needForRdeps := len(node.rdeps) > 0
	needExportFallback := needForRdeps && node.pkg.ExportFile == ""

	// Check if any direct dependency failed to type-check.
	for _, dep := range node.deps {
		if dep.pkgErr != nil {
			node.pkgErr = dep.pkgErr
			return false, nil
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
						node.reach = entry.Reach
						return true, nil
					}
					if node.factCacheKey != "" {
						if fb, fok := cache.getFacts(node.factCacheKey); fok {
							if pf, err := decodeGobFacts(node.pkg.PkgPath, fb); err == nil {
								node.findings = entry.Findings
								node.matrices = entry.Matrices
								node.reach = entry.Reach
								node.ownFacts = pf
								return true, nil
							}
						}
					}
				}
			}
		} else if node.factCacheKey != "" {
			if fb, ok := cache.getFacts(node.factCacheKey); ok {
				if pf, err := decodeGobFacts(node.pkg.PkgPath, fb); err == nil {
					node.ownFacts = pf
					return true, nil
				}
			}
		}
	}

	// Empty package (no Go files to analyze).
	if len(node.pkg.CompiledGoFiles) == 0 {
		return false, nil
	}

	// If this is a non-root package and no analyzers export facts,
	// we only need to type-check if reverse deps need its type info.
	analyzers := plan.rootAnalyzers
	if !node.isRoot {
		analyzers = plan.depAnalyzers
		if len(analyzers) == 0 && !needExportFallback {
			return false, nil
		}
	}

	// 1. Parse source files. Non-root dependency packages never emit
	// diagnostics or check //gotcha:ignore comments, so they skip comment
	// parsing.
	fset := sharedFset
	if fset == nil {
		fset = token.NewFileSet()
	}
	parseMode := parser.SkipObjectResolution
	if node.isRoot {
		parseMode |= parser.ParseComments
	}
	nFiles := len(node.pkg.CompiledGoFiles)
	files := make([]*ast.File, nFiles)
	if workers > 1 && nFiles >= 8 {
		parseWorkers := min(workers, nFiles/2)
		var nextIdx atomic.Int64
		errs := make([]error, nFiles)
		var pwg sync.WaitGroup
		pwg.Add(parseWorkers)
		for range parseWorkers {
			go func() {
				defer pwg.Done()
				for {
					i := int(nextIdx.Add(1) - 1)
					if i >= nFiles {
						return
					}
					f, err := parser.ParseFile(fset, node.pkg.CompiledGoFiles[i], nil, parseMode)
					files[i] = f
					errs[i] = err
				}
			}()
		}
		pwg.Wait()
		for _, err := range errs {
			if err != nil {
				node.pkgErr = err
				return false, nil
			}
		}
	} else {
		for i, filename := range node.pkg.CompiledGoFiles {
			f, err := parser.ParseFile(fset, filename, nil, parseMode)
			if err != nil {
				node.pkgErr = err
				return false, nil
			}
			files[i] = f
		}
	}

	// The shared FileSet lives until the end of the run. Remove the files of
	// this package after its analysis, unless other code needs their positions:
	// a small package that importers share directly, or an error.
	if shareTypes {
		tokenFiles := make([]*token.File, nFiles)
		for i, f := range files {
			tokenFiles[i] = fset.File(f.FileStart)
		}
		defer func() {
			if node.pkgErr != nil || needForRdeps && !node.compact {
				return
			}
			for _, f := range tokenFiles {
				fset.RemoveFile(f)
			}
		}()
	}

	// 2. Type-check against direct imports. When shareTypes is enabled
	// (cache off), dependencies of at least compactTypesMinBytes do one
	// compact gcexportdata round-trip and smaller ones share their checked
	// *types.Package directly across all importers so export data is not
	// re-decoded per importer. In cache mode, dependencies are loaded from
	// ExportFile (or fallback exportData) into a local FileSet.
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
			if shareTypes {
				if dn := depByPkg[depPkg]; dn != nil && dn.tpkg != nil {
					return dn.tpkg, nil
				}
			}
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
	var info *types.Info
	if len(analyzers) > 0 {
		info = newTypesInfo(fset, files)
		if node.isRoot {
			info.Scopes = make(map[ast.Node]*types.Scope)
		}
	}

	tpkg, err := tc.Check(node.pkg.PkgPath, fset, files, info)
	if err != nil {
		node.pkgErr = err
		return false, nil
	}

	if needForRdeps {
		if shareTypes {
			// compactTypesMinBytes is the minimum source size for round-tripping
			// a shared *types.Package through gcexportdata. Larger packages are
			// compacted to drop function-body scopes and unexported declarations;
			// smaller packages are shared directly, trading retained scopes and
			// unexported declarations for avoiding re-exporting large imported
			// type graphs.
			const compactTypesMinBytes = 32 << 10
			if node.sourceBytes >= compactTypesMinBytes {
				var buf bytes.Buffer
				if err := gcexportdata.Write(&buf, fset, tpkg); err != nil {
					return false, fmt.Errorf("write export data for %s: %w", node.pkg.ID, err)
				}
				compactImports := make(map[string]*types.Package, len(transDeps))
				for _, dn := range transDeps {
					if dn.tpkg != nil {
						compactImports[dn.pkg.PkgPath] = dn.tpkg
					}
				}
				compactPkg, err := gcexportdata.Read(&buf, fset, compactImports, node.pkg.PkgPath)
				if err != nil {
					return false, fmt.Errorf("read compact export data for %s: %w", node.pkg.ID, err)
				}
				node.tpkg = compactPkg
				node.compact = true
			} else {
				node.tpkg = tpkg
			}
		} else if needExportFallback {
			var buf bytes.Buffer
			if err := gcexportdata.Write(&buf, fset, tpkg); err != nil {
				return false, fmt.Errorf("write export data for %s: %w", node.pkg.ID, err)
			}
			node.exportData = buf.Bytes()
		}
	}

	if len(analyzers) == 0 {
		return false, nil
	}

	// 3. Attach own-facts for every imported package (both shared in-memory
	// *types.Package instances from transDeps and any packages loaded via
	// gcexportdata.Read into imports).
	importedFacts := make(map[*types.Package]*pkgFacts, len(transDeps)+len(imports))
	if shareTypes {
		for _, dn := range transDeps {
			if dn.tpkg != nil && dn.ownFacts != nil {
				importedFacts[dn.tpkg] = dn.ownFacts
			}
		}
	}
	if len(imports) > 0 {
		transDepByPath := make(map[string]*pkgNode, len(transDeps))
		for _, dn := range transDeps {
			transDepByPath[dn.pkg.PkgPath] = dn
		}
		for pkgPath, factPkg := range imports {
			if _, ok := importedFacts[factPkg]; ok {
				continue
			}
			if dn := transDepByPath[pkgPath]; dn != nil && dn.ownFacts != nil {
				importedFacts[factPkg] = dn.ownFacts
			}
		}
	}
	fsetFacts := newFactSet(tpkg, importedFacts)

	// Fast-skip SSA construction and provenance analysis on dependency
	// packages when only provenance facts are needed and the package
	// cannot export any UnsafeSummary fact.
	if !node.isRoot && len(analyzers) == 1 && analyzers[0] == provenance.FactsOnlyAnalyzer {
		pkgFacts := fsetFacts.allPackageFacts(plan.factFilters[provenance.FactsOnlyAnalyzer])
		if !provenance.MayExportFacts(tpkg, info, pkgFacts) {
			if cache != nil && node.factCacheKey != "" && cache.verifyUnchanged(node.pkg) {
				cache.putFacts(node.factCacheKey, nil)
			}
			return false, nil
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

	consumerCounts := plan.rootConsumers
	if !node.isRoot {
		consumerCounts = plan.depConsumers
	}
	type localAction struct {
		once    sync.Once
		remUses atomic.Int32
		result  any
		err     error
	}
	// Pre-populate localActions before spawning goroutines so the map is
	// strictly read-only during concurrent local analyzer execution.
	localActions := make(map[*analysis.Analyzer]*localAction, len(consumerCounts)+len(analyzers))
	var addLocal func(a *analysis.Analyzer)
	addLocal = func(a *analysis.Analyzer) {
		if _, ok := localActions[a]; ok {
			return
		}
		act := &localAction{}
		act.remUses.Store(int32(consumerCounts[a]))
		localActions[a] = act
		for _, req := range a.Requires {
			addLocal(req)
		}
	}
	for _, a := range analyzers {
		addLocal(a)
	}

	// On non-root dependencies, only gotchanoreturn, gotchassa, and
	// gotchaprovenance inspect AST files or types.Info. Track their remaining
	// count so we can release files and info as soon as they finish, before
	// lockset/VTA/races finish running.
	type astRef struct {
		files []*ast.File
		info  *types.Info
	}
	var astHolder atomic.Pointer[astRef]
	var remASTUses atomic.Int32
	needsAST := func(a *analysis.Analyzer) bool {
		if node.isRoot {
			return true
		}
		switch a.Name {
		case "gotchanoreturn", "gotchassa", "gotchaprovenance":
			return true
		default:
			return false
		}
	}
	astHolder.Store(&astRef{files: files, info: info})
	if !node.isRoot {
		var astConsumers int32
		for a := range localActions {
			if needsAST(a) {
				astConsumers++
			}
		}
		remASTUses.Store(astConsumers)
		// Drop stack references so astHolder owns the only reference on deps.
		files = nil
		info = nil
		if astConsumers == 0 {
			astHolder.Store(nil)
		}
	}

	var execLocal func(a *analysis.Analyzer) *localAction
	execAll := func(list []*analysis.Analyzer) []*localAction {
		acts := make([]*localAction, len(list))
		if len(list) > 1 && workers > 1 {
			var wg sync.WaitGroup
			wg.Add(len(list) - 1)
			for i := 1; i < len(list); i++ {
				go func() {
					defer wg.Done()
					acts[i] = execLocal(list[i])
				}()
			}
			acts[0] = execLocal(list[0])
			wg.Wait()
		} else {
			for i, a := range list {
				acts[i] = execLocal(a)
			}
		}
		return acts
	}
	execLocal = func(a *analysis.Analyzer) *localAction {
		act := localActions[a]
		act.once.Do(func() {
			inputs := make(map[*analysis.Analyzer]any, len(a.Requires))
			reqActs := execAll(a.Requires)
			for i, req := range a.Requires {
				if reqActs[i].err != nil {
					act.err = reqActs[i].err
					return
				}
				inputs[req] = reqActs[i].result
			}

			var passFiles []*ast.File
			var passInfo *types.Info
			wantAST := needsAST(a)
			if wantAST {
				if ref := astHolder.Load(); ref != nil {
					passFiles = ref.files
					passInfo = ref.info
				}
			}

			filter := plan.factFilters[a]
			pass := &analysis.Pass{
				Analyzer:     a,
				Fset:         fset,
				Files:        passFiles,
				OtherFiles:   node.pkg.OtherFiles,
				IgnoredFiles: node.pkg.IgnoredFiles,
				Pkg:          tpkg,
				TypesInfo:    passInfo,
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
			// Immediately release prerequisite results whose last local consumer
			// just finished (e.g. gotchanoreturn after gotchassa,
			// provenance after checks, lockset after locks+races).
			for _, req := range a.Requires {
				if reqAct := localActions[req]; reqAct != nil {
					if reqAct.remUses.Add(-1) <= 0 {
						reqAct.result = nil
					}
				}
			}
			if !node.isRoot && wantAST {
				if remASTUses.Add(-1) == 0 {
					astHolder.Store(nil)
				}
			}
			if err != nil {
				act.err = fmt.Errorf("%s@%s: %w", a.Name, node.pkg.ID, err)
				return
			}
			if act.remUses.Load() > 0 {
				act.result = res
			}
		})
		return act
	}

	for _, act := range execAll(analyzers) {
		if act.err != nil {
			return false, act.err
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
			if r, ok := res.(*reach.Summary); ok {
				node.reach = r
			}
		}
		if len(findings) > 0 || node.reach != nil {
			ignores := &report.IgnoreSet{}
			ignores.AddFiles(fset, files)
			findings, _ = ignores.Filter(findings)
			if node.reach != nil {
				node.reach.Ignore(ignores.Matches)
			}
		}
		node.findings = findings
		node.matrices = matrices
	}

	// 6. Export this package's own facts for downstream importers and/or
	// the disk cache.
	needCacheFacts := cache != nil && node.factCacheKey != ""
	if needForRdeps || needCacheFacts {
		pf := fsetFacts.exportOwn()
		if needForRdeps {
			node.ownFacts = pf
		}
		if needCacheFacts {
			// Verify source files did not change during analysis.
			if cache.verifyUnchanged(node.pkg) {
				encoded, err := pf.encodeGob(node.pkg.PkgPath)
				if err != nil {
					return false, err
				}
				cache.putFacts(node.factCacheKey, encoded)
				if node.isRoot && node.rootCacheKey != "" {
					cache.put(node.rootCacheKey, pkgCacheEntry{
						Findings: node.findings,
						Matrices: node.matrices,
						Reach:    node.reach,
					})
				}
			}
		}
	} else if cache != nil && node.isRoot && node.rootCacheKey != "" {
		if cache.verifyUnchanged(node.pkg) {
			cache.put(node.rootCacheKey, pkgCacheEntry{
				Findings: node.findings,
				Matrices: node.matrices,
				Reach:    node.reach,
			})
		}
	}

	return false, nil
}

// newTypesInfo returns the maps for the results of the type checker, without
// Scopes. The maps of a large package have millions of entries, and are
// expensive to grow. So they start with a size that fits the number of lines.
//
// In the packages of caddy, prometheus, and kubernetes, a line has on average 2
// entries in Types, 1.4 in Uses, 0.3 in Defs, and 0.2 in Selections. The sizes are a
// little smaller, because an unused part of a map is also expensive. The number of
// bytes is a worse measure: a file can contain a very long literal.
func newTypesInfo(fset *token.FileSet, files []*ast.File) *types.Info {
	lines := 0
	for _, f := range files {
		lines += fset.File(f.FileStart).LineCount()
	}
	return &types.Info{
		Types:        make(map[ast.Expr]types.TypeAndValue, lines*7/4),
		Defs:         make(map[*ast.Ident]types.Object, lines/4),
		Uses:         make(map[*ast.Ident]types.Object, lines*5/4),
		Implicits:    make(map[ast.Node]types.Object),
		Instances:    make(map[*ast.Ident]types.Instance),
		Selections:   make(map[*ast.SelectorExpr]*types.Selection, lines/6),
		FileVersions: make(map[*ast.File]string),
	}
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }
