package driver

import (
	"bytes"
	"context"
	"fmt"
	"go/token"
	"go/types"
	"sync/atomic"

	"golang.org/x/tools/go/gcexportdata"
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

	targets := make([]*pkgNode, 0, len(depByPath))
	for path, dep := range depByPath {
		if path != "unsafe" && dep.defect == nil {
			targets = append(targets, dep)
		}
	}
	loadedFacts := make([]*pkgFacts, len(targets))
	eachParallel(len(targets), min(r.workers, len(targets)), func(i int) {
		if ctx.Err() != nil || missing.Load() {
			return
		}
		pf, ok := r.cache.facts(targets[i])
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
