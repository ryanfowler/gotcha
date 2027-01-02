package driver

import (
	"bytes"
	"context"
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"sync/atomic"

	"golang.org/x/tools/go/gcexportdata"
)

// loadedImports holds the shared types and facts loaded from the disk cache
// for one round of decide. It loads only the direct imports' .types (which
// carry transitive API types) and the .facts of packages referenced by them.
type loadedImports struct {
	fset       *token.FileSet
	pkgs       map[string]*types.Package
	imported   map[*types.Package]*pkgFacts
	depChanged map[*pkgNode]bool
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
		return nil, false, nil
	}

	// Read raw .types payloads in parallel, then decode into one shared map in
	// topological order so every package (including indirect ones) has one identity.
	rawTypes := make([][]byte, len(ordered))
	var missing atomic.Bool
	eachParallel(len(ordered), min(r.workers, len(ordered)), func(i int) {
		if ctx.Err() != nil || missing.Load() {
			return
		}
		dep := ordered[i]
		if dep.factCacheKey == "" || r.cache.hasEdited(dep) {
			missing.Store(true)
			return
		}
		data, ok := r.cache.getFramed(r.cache.typesPath(dep.factCacheKey), typesFileMagic)
		if !ok {
			missing.Store(true)
			return
		}
		rawTypes[i] = data
	})
	if ctx.Err() != nil {
		return nil, false, context.Cause(ctx)
	}
	if missing.Load() {
		return nil, false, nil
	}

	fset := token.NewFileSet()
	pkgs := make(map[string]*types.Package, len(ordered)+1)
	pkgs["unsafe"] = types.Unsafe
	for i, dep := range ordered {
		tpkg, err := gcexportdata.Read(bytes.NewReader(rawTypes[i]), fset, pkgs, dep.pkg.PkgPath)
		rawTypes[i] = nil
		if err != nil || tpkg == nil {
			return nil, false, nil
		}
	}

	// Load .facts in parallel only for packages referenced in pkgs.
	type factTarget struct {
		dep  *pkgNode
		tpkg *types.Package
	}
	targets := make([]factTarget, 0, len(pkgs))
	for _, path := range slices.Sorted(maps.Keys(pkgs)) {
		if path == "unsafe" {
			continue
		}
		dep := depByPath[path]
		if dep == nil || dep.defect != nil {
			continue
		}
		targets = append(targets, factTarget{dep: dep, tpkg: pkgs[path]})
	}
	loadedFacts := make([]*pkgFacts, len(targets))
	eachParallel(len(targets), min(r.workers, len(targets)), func(i int) {
		if ctx.Err() != nil || missing.Load() {
			return
		}
		pf, ok := r.cache.facts(targets[i].dep)
		if !ok {
			missing.Store(true)
			return
		}
		loadedFacts[i] = pf
	})
	if ctx.Err() != nil {
		return nil, false, context.Cause(ctx)
	}
	if missing.Load() {
		return nil, false, nil
	}
	imported := make(map[*types.Package]*pkgFacts, len(targets))
	for i, t := range targets {
		imported[t.tpkg] = loadedFacts[i]
	}
	return &loadedImports{fset: fset, pkgs: pkgs, imported: imported, depChanged: depChanged}, true, nil
}
