package driver

import (
	"bytes"
	"context"
	"fmt"
	"go/token"
	"go/types"
	"sync/atomic"

	"golang.org/x/tools/go/gcexportdata"

	"github.com/ryanfowler/gotcha/internal/measure"
)

// loadedImports holds the shared types and facts loaded from the disk cache
// for one round of decide. It loads only the .types of the direct imports, which
// also have the types of the indirect ones that they use, but the .facts of all
// dependencies: an analyzer can ask for the package facts of each one.
type loadedImports struct {
	fset       *token.FileSet
	pkgs       map[string]*types.Package
	facts      map[*pkgNode]importedFacts
	depChanged map[*pkgNode]bool
}

// importedFacts has the facts of a dependency. A dependency that no loaded type
// uses has a package without declarations.
type importedFacts struct {
	tpkg  *types.Package
	facts *pkgFacts
}

// dependencies returns the facts of the dependencies of n, and the paths of the
// dependencies with a defect, which have no facts. The round can have facts of
// other packages, which n must not see.
func (l *loadedImports) dependencies(n *pkgNode) (imported map[*types.Package]*pkgFacts, without []string) {
	imported = make(map[*types.Package]*pkgFacts)
	seen := make(map[*pkgNode]bool)
	var add func(from *pkgNode)
	add = func(from *pkgNode) {
		for _, dep := range from.deps {
			if seen[dep] {
				continue
			}
			seen[dep] = true
			if dep.defect != nil {
				without = append(without, dep.pkg.PkgPath)
			}
			if f := l.facts[dep]; f.facts != nil {
				imported[f.tpkg] = f.facts
			}
			add(dep)
		}
	}
	add(n)
	return imported, without
}

func (l *loadedImports) importer(n *pkgNode) types.Importer {
	return importerFunc(func(path string) (*types.Package, error) {
		if path == "unsafe" {
			return types.Unsafe, nil
		}
		pkg := n.pkg.Imports[path]
		if pkg == nil {
			return nil, fmt.Errorf("cannot resolve import %q in %s", path, n.pkg.ID)
		}
		if tpkg := l.pkgs[pkg.PkgPath]; tpkg != nil {
			return tpkg, nil
		}
		return nil, fmt.Errorf("no types for %s (imported by %s)", pkg.PkgPath, n.pkg.ID)
	})
}

// loadImports loads the shared types and facts needed to re-analyze roots from
// the disk cache. It returns ok == false if any cache entry is missing, edited,
// corrupted, or if two variants of the same package path collide (as with
// --include-tests).
func (r *run) loadImports(ctx context.Context, roots []*pkgNode) (*loadedImports, bool, error) {
	inDirect := make(map[*pkgNode]bool)
	depChanged := make(map[*pkgNode]bool, len(roots))
	for _, n := range roots {
		for _, dep := range n.deps {
			if dep.pkgErr != nil {
				measure.Note("slow path: a direct dependency has an error", 1)
				return nil, false, nil
			}
			inDirect[dep] = true
			if dep.changed {
				depChanged[n] = true
			}
		}
	}

	ordered := make([]*pkgNode, 0, len(inDirect))
	depByPath := make(map[string]*pkgNode)
	seen := make(map[*pkgNode]bool)
	collision := false
	var visit func(d *pkgNode)
	visit = func(d *pkgNode) {
		if seen[d] || collision {
			return
		}
		seen[d] = true
		if prev := depByPath[d.pkg.PkgPath]; prev != nil && prev != d {
			collision = true
			return
		}
		depByPath[d.pkg.PkgPath] = d
		for _, sub := range d.deps {
			visit(sub)
		}
		if inDirect[d] {
			ordered = append(ordered, d)
		}
	}
	for _, n := range roots {
		for _, dep := range n.deps {
			visit(dep)
		}
	}
	if collision {
		measure.Note("slow path: two variants of one package", 1)
		return nil, false, nil
	}

	// Read raw .types payloads in parallel, then decode into one shared map in
	// topological order so every package (including indirect ones) has one identity.
	rawTypes := make([][]byte, len(ordered))
	var invalid, hasMissing atomic.Bool
	eachParallel(len(ordered), min(r.workers, len(ordered)), func(i int) {
		if ctx.Err() != nil || invalid.Load() {
			return
		}
		dep := ordered[i]
		if dep.factCacheKey == "" || r.cache.hasEdited(dep) {
			invalid.Store(true)
			return
		}
		if data, _, ok := r.cache.getTypes(dep.factCacheKey); ok {
			rawTypes[i] = data
		} else {
			hasMissing.Store(true)
		}
	})
	if ctx.Err() != nil {
		return nil, false, context.Cause(ctx)
	}
	if invalid.Load() {
		measure.Note("slow path: a dependency is edited or has no key", 1)
		return nil, false, nil
	}

	fset := token.NewFileSet()
	pkgs := make(map[string]*types.Package, len(ordered)+1)
	pkgs["unsafe"] = types.Unsafe
	if !hasMissing.Load() {
		for i, dep := range ordered {
			tpkg, err := gcexportdata.Read(bytes.NewReader(rawTypes[i]), fset, pkgs, dep.pkg.PkgPath)
			rawTypes[i] = nil
			if err != nil || tpkg == nil {
				measure.Note("slow path: the types of a dependency cannot be read", 1)
				return nil, false, nil
			}
		}
	} else if measure.Note("the types of some dependencies are missing", 1); !r.loadOrCheckTypes(ctx, roots, ordered, rawTypes, fset, pkgs) {
		return nil, false, context.Cause(ctx)
	}

	targets := make([]*pkgNode, 0, len(depByPath))
	for path, dep := range depByPath {
		if path != "unsafe" && dep.defect == nil {
			targets = append(targets, dep)
		}
	}
	loadedFacts := make([]*pkgFacts, len(targets))
	var missingFacts atomic.Bool
	eachParallel(len(targets), min(r.workers, len(targets)), func(i int) {
		if ctx.Err() != nil || missingFacts.Load() {
			return
		}
		pf, ok := r.cache.facts(targets[i])
		if !ok {
			missingFacts.Store(true)
			return
		}
		loadedFacts[i] = pf
	})
	if ctx.Err() != nil {
		return nil, false, context.Cause(ctx)
	}
	if missingFacts.Load() {
		measure.Note("slow path: the facts of a dependency are missing", 1)
		return nil, false, nil
	}
	facts := make(map[*pkgNode]importedFacts, len(targets))
	for i, dep := range targets {
		tpkg := pkgs[dep.pkg.PkgPath]
		if tpkg == nil {
			tpkg = types.NewPackage(dep.pkg.PkgPath, dep.pkg.Name)
		}
		facts[dep] = importedFacts{tpkg: tpkg, facts: loadedFacts[i]}
	}
	return &loadedImports{fset: fset, pkgs: pkgs, facts: facts, depChanged: depChanged}, true, nil
}

// loadOrCheckTypes populates pkgs when one or more direct dependencies of roots
// have no .types file on disk (for example after a content-key cache hit). It
// stops expanding at the first layer whose .types exist on disk, then loads or
// type-checks (typesOnly) only the needed packages in topological order so every
// package keeps a single identity in pkgs. It returns false if this is not
// possible, or if ctx is done.
func (r *run) loadOrCheckTypes(ctx context.Context, roots, ordered []*pkgNode, rawTypes [][]byte, fset *token.FileSet, pkgs map[string]*types.Package) bool {
	rawByNode := make(map[*pkgNode][]byte, len(ordered))
	needCheck := make(map[*pkgNode]bool)
	for i, dep := range ordered {
		if rawTypes[i] != nil {
			rawByNode[dep] = rawTypes[i]
		} else {
			needCheck[dep] = true
		}
	}
	var expand func(d *pkgNode) bool
	expand = func(d *pkgNode) bool {
		for _, sub := range d.deps {
			if sub.pkgErr != nil || sub.factCacheKey == "" || r.cache.hasEdited(sub) {
				return false
			}
			if rawByNode[sub] != nil || needCheck[sub] {
				continue
			}
			if data, _, ok := r.cache.getTypes(sub.factCacheKey); ok {
				rawByNode[sub] = data
				continue
			}
			needCheck[sub] = true
			if !expand(sub) {
				return false
			}
		}
		return true
	}
	for _, dep := range ordered {
		if needCheck[dep] && !expand(dep) {
			return false
		}
	}
	plan := make([]*pkgNode, 0, len(rawByNode)+len(needCheck))
	seen := make(map[*pkgNode]bool)
	var addPlan func(d *pkgNode)
	addPlan = func(d *pkgNode) {
		if seen[d] {
			return
		}
		seen[d] = true
		for _, sub := range d.deps {
			addPlan(sub)
		}
		if rawByNode[d] != nil || needCheck[d] {
			plan = append(plan, d)
		}
	}
	for _, n := range roots {
		for _, dep := range n.deps {
			addPlan(dep)
		}
	}
	subRun := &run{
		cache:   r.cache,
		workers: r.workers,
		fset:    fset,
		loaded:  &loadedImports{fset: fset, pkgs: pkgs},
	}
	for _, d := range plan {
		if ctx.Err() != nil {
			return false
		}
		if data := rawByNode[d]; data != nil {
			rawByNode[d] = nil
			tpkg, err := gcexportdata.Read(bytes.NewReader(data), fset, pkgs, d.pkg.PkgPath)
			if err != nil || tpkg == nil {
				return false
			}
			continue
		}
		if len(d.pkg.CompiledGoFiles) == 0 || pkgs[d.pkg.PkgPath] != nil {
			return false
		}
		checked, err := subRun.check(d, true, false)
		if err != nil || !checked.current || !r.cache.verifyUnparsed(d.pkg) {
			return false
		}
		pkgs[d.pkg.PkgPath] = compactPackage(checked.types)
	}
	return true
}
