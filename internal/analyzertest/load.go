package analyzertest

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"go/version"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/packages"
)

// fset holds the positions of all packages. The packages of all tests share
// the standard library, so they must also share the file set.
var fset = token.NewFileSet()

// unit is one package, with the result of each analyzer that ran on it.
//
// A unit of the standard library lives as long as the process. Its results do
// not depend on the test, because it cannot import a package of a test.
type unit struct {
	meta      *packages.Package // from the go command; it has no syntax or types
	std       bool
	goVersion string           // the language version of the files
	imports   map[string]*unit // by the import path in the source

	checkOnce sync.Once
	files     []*ast.File
	types     *types.Package
	info      *types.Info
	errs      []error // of this package only
	illTyped  bool    // this package or a dependency has an error

	// deps finds a unit from the package of an object. It has all the
	// dependencies, direct and indirect.
	deps map[*types.Package]*unit

	mu      sync.Mutex
	actions map[*analysis.Analyzer]*action
}

// std holds the units of the standard library, by package path.
var std = struct {
	sync.Mutex
	units map[string]*unit
}{units: make(map[string]*unit)}

// stdLoadMu serializes on-demand loading of missing standard library packages
// so parallel tests do not spawn redundant go list processes.
var stdLoadMu sync.Mutex

// toolchain describes the go command.
type toolchain struct {
	src     string      // the source directory of the standard library
	version string      // the language version, such as go1.26
	sizes   types.Sizes // type sizes for the target architecture
}

var goTool = sync.OnceValues(func() (toolchain, error) {
	out, err := exec.Command("go", "env", "GOROOT", "GOVERSION", "GOARCH").Output()
	if err != nil {
		return toolchain{}, fmt.Errorf("go env: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 3 {
		return toolchain{}, fmt.Errorf("go env: unexpected output %q", out)
	}
	return toolchain{
		src:     filepath.Join(lines[0], "src") + string(filepath.Separator),
		version: version.Lang(lines[1]),
		sizes:   types.SizesFor("gc", lines[2]),
	}, nil
})

// load returns the units for the patterns. As in analysistest, dir is the root
// of a module if it has a go.mod file, and a GOPATH if not.
func load(dir string, patterns []string) ([]*unit, error) {
	tool, err := goTool()
	if err != nil {
		return nil, err
	}
	if roots, ok := tryLoadFast(dir, patterns, tool); ok {
		return roots, nil
	}
	env := []string{"GOPATH=" + dir, "GO111MODULE=off", "GOWORK=off"}
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
		work := filepath.Join(dir, "go.work")
		if _, err := os.Stat(work); err != nil {
			work = "off"
		}
		env = []string{"GO111MODULE=on", "GOPROXY=off", "GOWORK=" + work}
	}
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports |
			packages.NeedDeps | packages.NeedTypesSizes | packages.NeedModule,
		Dir:   dir,
		Tests: true,
		Env:   append(os.Environ(), env...),
	}, patterns...)
	if err != nil {
		return nil, err
	}
	if len(pkgs) == 0 {
		return nil, errors.New("no packages matched")
	}

	std.Lock()
	defer std.Unlock()
	local := make(map[string]*unit)
	var roots []*unit
	for _, p := range pkgs {
		if p.Name == "" {
			return nil, fmt.Errorf("cannot load %q: %v", p.PkgPath, p.Errors)
		}
		roots = append(roots, addPackage(p, tool, local))
	}
	return roots, nil
}

// addPackage converts p and its transitive imports into units. Caller must hold std.Mutex.
func addPackage(p *packages.Package, tool toolchain, local map[string]*unit) *unit {
	// The test variant of a package has a different ID than its path.
	isStd := isStdPackage(p, tool)
	units := local
	if isStd {
		units = std.units
	}
	if u := units[p.ID]; u != nil {
		return u
	}
	u := &unit{meta: p, std: isStd, goVersion: tool.version, imports: make(map[string]*unit), actions: make(map[*analysis.Analyzer]*action)}
	if p.Module != nil && p.Module.GoVersion != "" {
		u.goVersion = "go" + p.Module.GoVersion
	}
	units[p.ID] = u
	for path, imp := range p.Imports {
		if imp == nil || imp.PkgPath == "unsafe" {
			continue
		}
		u.imports[path] = addPackage(imp, tool, local)
	}
	return u
}

func isStdPackage(p *packages.Package, tool toolchain) bool {
	return p.ID == p.PkgPath && len(p.GoFiles) > 0 && strings.HasPrefix(p.GoFiles[0], tool.src)
}

type localPkg struct {
	pkgPath string
	name    string
	goFiles []string
	imports []string
}

// tryLoadFast loads GOPATH test packages directly from disk without spawning
// `go list`, reusing cached standard library units (and loading any missing
// stdlib packages once via loadStd). It returns ok=false to fall back to
// packages.Load for modules, test variants, cgo, build-excluded files, syntax
// errors, or unknown imports.
func tryLoadFast(dir string, patterns []string, tool toolchain) ([]*unit, bool) {
	if tool.sizes == nil || len(patterns) == 0 {
		return nil, false
	}
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
		return nil, false
	}
	localRoot := filepath.Join(dir, "src")
	if _, err := os.Stat(filepath.Join(localRoot, "vendor")); err == nil {
		return nil, false
	}
	for _, pat := range patterns {
		if !isSimplePkgPath(pat) {
			return nil, false
		}
	}

	parsed := make(map[string]*localPkg)
	visiting := make(map[string]bool)
	needStd := make(map[string]bool)
	ctxt := build.Default

	var walk func(pkgPath string) bool
	walk = func(pkgPath string) bool {
		if parsed[pkgPath] != nil {
			return true
		}
		if visiting[pkgPath] {
			return false // import cycle
		}
		pkgDir := filepath.Join(localRoot, filepath.FromSlash(pkgPath))
		entries, err := os.ReadDir(pkgDir)
		if err != nil {
			return false
		}
		var goFiles []string
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() {
				if name == "vendor" {
					return false
				}
				continue
			}
			if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				continue
			}
			if strings.HasSuffix(name, "_test.go") {
				return false
			}
			if strings.HasSuffix(name, ".go") {
				match, err := ctxt.MatchFile(pkgDir, name)
				if err != nil || !match {
					return false
				}
				goFiles = append(goFiles, filepath.Join(pkgDir, name))
			} else if isOtherBuildFile(name) {
				return false
			}
		}
		if len(goFiles) == 0 {
			return false
		}

		visiting[pkgPath] = true
		defer delete(visiting, pkgPath)

		var pkgName string
		var imports []string
		seenImp := make(map[string]bool)
		parseFset := token.NewFileSet()
		for _, file := range goFiles {
			f, err := parser.ParseFile(parseFset, file, nil, parser.ImportsOnly)
			if err != nil || f.Name == nil {
				return false
			}
			if pkgName == "" {
				pkgName = f.Name.Name
			} else if f.Name.Name != pkgName {
				return false
			}
			for _, imp := range f.Imports {
				impPath, err := strconv.Unquote(imp.Path.Value)
				if err != nil || impPath == "C" {
					return false
				}
				if impPath == "unsafe" || seenImp[impPath] {
					continue
				}
				seenImp[impPath] = true
				imports = append(imports, impPath)
				if isSimplePkgPath(impPath) {
					if fi, err := os.Stat(filepath.Join(localRoot, filepath.FromSlash(impPath))); err == nil && fi.IsDir() {
						if !walk(impPath) {
							return false
						}
						continue
					}
				}
				needStd[impPath] = true
			}
		}
		parsed[pkgPath] = &localPkg{
			pkgPath: pkgPath,
			name:    pkgName,
			goFiles: goFiles,
			imports: imports,
		}
		return true
	}

	for _, pat := range patterns {
		if !walk(pat) {
			return nil, false
		}
	}

	if len(needStd) > 0 {
		if !loadStd(slices.Collect(maps.Keys(needStd)), tool) {
			return nil, false
		}
	}

	local := make(map[string]*unit, len(parsed))
	for pkgPath, lp := range parsed {
		meta := &packages.Package{
			ID:              pkgPath,
			Name:            lp.name,
			PkgPath:         pkgPath,
			GoFiles:         lp.goFiles,
			CompiledGoFiles: lp.goFiles,
			TypesSizes:      tool.sizes,
		}
		local[pkgPath] = &unit{
			meta:      meta,
			goVersion: tool.version,
			imports:   make(map[string]*unit, len(lp.imports)),
			actions:   make(map[*analysis.Analyzer]*action),
		}
	}

	std.Lock()
	defer std.Unlock()
	for pkgPath, lp := range parsed {
		u := local[pkgPath]
		for _, impPath := range lp.imports {
			if dep := local[impPath]; dep != nil {
				u.imports[impPath] = dep
			} else if dep := std.units[impPath]; dep != nil {
				u.imports[impPath] = dep
			} else {
				return nil, false
			}
		}
	}

	roots := make([]*unit, len(patterns))
	for i, pat := range patterns {
		roots[i] = local[pat]
	}
	return roots, true
}

// loadStd ensures all standard library packages in paths are loaded into std.units.
func loadStd(paths []string, tool toolchain) bool {
	// Fast check without acquiring stdLoadMu.
	std.Lock()
	var missing []string
	for _, p := range paths {
		if std.units[p] == nil {
			missing = append(missing, p)
		}
	}
	std.Unlock()
	if len(missing) == 0 {
		return true
	}

	stdLoadMu.Lock()
	defer stdLoadMu.Unlock()

	// Re-check after acquiring stdLoadMu.
	std.Lock()
	missing = missing[:0]
	for _, p := range paths {
		if std.units[p] == nil {
			missing = append(missing, p)
		}
	}
	std.Unlock()
	if len(missing) == 0 {
		return true
	}

	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports |
			packages.NeedDeps | packages.NeedTypesSizes | packages.NeedModule,
		Dir:   tool.src,
		Tests: false,
		Env:   append(os.Environ(), "GO111MODULE=off", "GOWORK=off"),
	}, missing...)
	if err != nil || len(pkgs) == 0 {
		return false
	}

	std.Lock()
	defer std.Unlock()
	local := make(map[string]*unit)
	for _, p := range pkgs {
		if p.Name == "" || !isStdPackage(p, tool) {
			return false
		}
		addPackage(p, tool, local)
	}
	for _, p := range missing {
		if std.units[p] == nil {
			return false
		}
	}
	return true
}

func isSimplePkgPath(p string) bool {
	if p == "" || strings.HasPrefix(p, ".") || strings.Contains(p, "...") || strings.Contains(p, "=") || filepath.IsAbs(p) {
		return false
	}
	return filepath.ToSlash(filepath.Clean(filepath.FromSlash(p))) == p
}

func isOtherBuildFile(name string) bool {
	switch filepath.Ext(name) {
	case ".c", ".h", ".s", ".S", ".syso", ".cc", ".cpp", ".cxx", ".m", ".mm", ".f", ".F", ".for", ".f90":
		return true
	}
	return false
}

// check parses the package and its dependencies, and finds their types.
func (u *unit) check() { u.checkOnce.Do(u.checkNow) }

func (u *unit) checkNow() {
	u.deps = make(map[*types.Package]*unit)
	each(maps.Values(u.imports), (*unit).check)
	for _, imp := range u.imports {
		u.deps[imp.types] = imp
		maps.Copy(u.deps, imp.deps)
		u.illTyped = u.illTyped || imp.illTyped
	}
	u.info = &types.Info{
		Types:        make(map[ast.Expr]types.TypeAndValue),
		Defs:         make(map[*ast.Ident]types.Object),
		Uses:         make(map[*ast.Ident]types.Object),
		Implicits:    make(map[ast.Node]types.Object),
		Instances:    make(map[*ast.Ident]types.Instance),
		Scopes:       make(map[ast.Node]*types.Scope),
		Selections:   make(map[*ast.SelectorExpr]*types.Selection),
		FileVersions: make(map[*ast.File]string),
	}
	if u.meta.PkgPath == "unsafe" {
		u.types = types.Unsafe
		return
	}

	for _, err := range u.meta.Errors {
		u.errs = append(u.errs, err)
	}
	mode := parser.AllErrors | parser.SkipObjectResolution
	if !u.std {
		mode |= parser.ParseComments // the standard library has no "want" comments
	}
	for _, name := range u.meta.CompiledGoFiles {
		f, err := parser.ParseFile(fset, name, nil, mode)
		if err != nil {
			u.errs = append(u.errs, err)
		}
		if f != nil {
			u.files = append(u.files, f)
		}
	}
	conf := types.Config{
		Sizes:     u.meta.TypesSizes,
		GoVersion: u.goVersion,
		Error:     func(err error) { u.errs = append(u.errs, err) },
		Importer: importerFunc(func(path string) (*types.Package, error) {
			if path == "unsafe" {
				return types.Unsafe, nil
			}
			if imp := u.imports[path]; imp != nil {
				return imp.types, nil
			}
			return nil, fmt.Errorf("no metadata for %s", path)
		}),
	}
	u.types, _ = conf.Check(u.meta.PkgPath, fset, u.files, u.info) // conf.Error has the errors
	u.illTyped = u.illTyped || len(u.errs) > 0
}

// allErrors returns the errors of the package and of its dependencies.
func (u *unit) allErrors() []error {
	errs := u.errs
	for _, dep := range u.deps {
		errs = append(errs[:len(errs):len(errs)], dep.errs...)
	}
	return errs
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }
