package driver

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"strings"
	"sync/atomic"

	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/report"
)

// checkedPackage is a package after the type checker.
type checkedPackage struct {
	types  *types.Package
	sizes  types.Sizes
	syntax *syntax
	files  []*token.File
	hashes map[string]string // the report.ContentHash of each parsed file
	// current is true if the parsed files are those of the cache keys, or if
	// there is no cache.
	current bool
}

// removeFiles removes the files of a package from the file set, which lives until
// the end of the run.
func removeFiles(fset *token.FileSet, files []*token.File) {
	for _, f := range files {
		fset.RemoveFile(f)
	}
}

// syntax holds the largest data of a package: the syntax trees, and the results of
// the type checker for them. It frees them after the last analyzer that needs
// them, because the other analyzers can run for a long time.
type syntax struct {
	files []*ast.File
	info  *types.Info // nil if no analyzer runs
	users atomic.Int32
}

// release tells that one user is complete.
func (s *syntax) release() {
	if s.users.Add(-1) == 0 {
		s.files, s.info = nil, nil
	}
}

// check parses the files of a package and finds their types. The nodes of the
// imports must have their types. If typesOnly is true, it ignores the bodies of
// the functions. If withInfo is true, the result has the types of all expressions.
func (r *run) check(n *pkgNode, typesOnly, withInfo bool) (*checkedPackage, error) {
	files, hashes, err := r.parse(n, typesOnly)
	if err != nil {
		return nil, err
	}
	p := &checkedPackage{sizes: n.pkg.TypesSizes, syntax: &syntax{files: files}, hashes: hashes, current: true}
	for path, hash := range hashes {
		p.current = p.current && (r.cache == nil || r.cache.isCurrent(path, hash))
	}
	for _, f := range files {
		p.files = append(p.files, r.fset.File(f.FileStart))
	}
	if p.sizes == nil {
		p.sizes = types.SizesFor("gc", build.Default.GOARCH)
	}
	if withInfo {
		p.syntax.info = newTypesInfo(r.fset, files)
		if n.isRoot {
			p.syntax.info.Scopes = make(map[ast.Node]*types.Scope)
		}
	}
	imp := newImporter(n)
	if r.loaded != nil {
		imp = r.loaded.importer(n)
	}
	conf := &types.Config{
		Importer:         imp,
		Sizes:            p.sizes,
		IgnoreFuncBodies: typesOnly,
	}
	if m := n.pkg.Module; m != nil && m.GoVersion != "" {
		conf.GoVersion = "go" + strings.TrimPrefix(m.GoVersion, "go")
	}
	if p.types, err = conf.Check(n.pkg.PkgPath, r.fset, files, p.syntax.info); err != nil {
		return nil, err
	}
	return p, nil
}

// parse parses the files of a package. Only a root needs its comments, because the
// run reports nothing in a dependency. The hashes are those of checkedPackage.
func (r *run) parse(n *pkgNode, typesOnly bool) (files []*ast.File, hashes map[string]string, err error) {
	mode := parser.SkipObjectResolution
	if n.isRoot && !typesOnly {
		mode |= parser.ParseComments
	}
	paths := n.pkg.CompiledGoFiles
	files = make([]*ast.File, len(paths))
	errs := make([]error, len(paths))
	workers := 1 // for a small package, the packages in parallel are sufficient
	if len(paths) >= 8 {
		workers = min(r.workers, len(paths)/2)
	}
	data := make([][]byte, len(paths))
	sums := make([]string, len(paths))
	eachParallel(len(paths), workers, func(i int) {
		b, err := os.ReadFile(paths[i])
		if err != nil {
			errs[i] = err
			return
		}
		data[i], sums[i] = b, report.ContentHash(b)
	})
	for _, err := range errs {
		if err != nil {
			return nil, nil, err
		}
	}
	hashes = make(map[string]string, len(paths))
	for i, path := range paths {
		hashes[path] = sums[i]
	}

	// Reserve one range in r.fset, so that the positions follow the order of the paths and
	// not the order in which the parallel parses end. Rules compare positions of two files.
	total := 0
	for _, b := range data {
		total += len(b) + 1
	}
	slot := r.fset.AddFile("", -1, total)
	base := slot.Base()
	r.fset.RemoveFile(slot)
	bases := make([]int, len(paths))
	for i, b := range data {
		bases[i] = base
		base += len(b) + 1
	}

	tokFiles := make([]*token.File, len(paths))
	eachParallel(len(paths), workers, func(i int) {
		tmp := token.NewFileSet()
		if bases[i] > 1 {
			tmp.AddFile("", bases[i]-1, 0)
		}
		files[i], errs[i] = parser.ParseFile(tmp, paths[i], data[i], mode)
		data[i] = nil
		if files[i] != nil {
			tokFiles[i] = tmp.File(files[i].FileStart)
		}
	})
	for _, err := range errs {
		if err != nil {
			return nil, nil, err
		}
	}
	r.fset.AddExistingFiles(tokFiles...)
	return files, hashes, nil
}

// newImporter returns an importer that gives n the types of its imports. All
// importers of a package share one compact copy of it.
func newImporter(n *pkgNode) types.Importer {
	deps := make(map[*packages.Package]*pkgNode, len(n.deps))
	for _, dep := range n.deps {
		deps[dep.pkg] = dep
	}
	return importerFunc(func(path string) (*types.Package, error) {
		if path == "unsafe" {
			return types.Unsafe, nil
		}
		pkg := n.pkg.Imports[path]
		if pkg == nil {
			return nil, fmt.Errorf("cannot resolve import %q in %s", path, n.pkg.ID)
		}
		if dep := deps[pkg]; dep != nil && dep.tpkg != nil {
			return dep.tpkg, nil
		}
		return nil, fmt.Errorf("no types for %s (imported by %s)", pkg.PkgPath, n.pkg.ID)
	})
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
