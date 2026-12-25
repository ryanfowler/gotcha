package analyzertest

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"go/version"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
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

// toolchain describes the go command.
type toolchain struct {
	src     string // the source directory of the standard library
	version string // the language version, such as go1.26
}

var goTool = sync.OnceValues(func() (toolchain, error) {
	out, err := exec.Command("go", "env", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return toolchain{}, fmt.Errorf("go env: %w", err)
	}
	root, goVersion, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return toolchain{
		src:     filepath.Join(root, "src") + string(filepath.Separator),
		version: version.Lang(goVersion),
	}, nil
})

// load returns the units for the patterns. As in analysistest, dir is the root
// of a module if it has a go.mod file, and a GOPATH if not.
func load(dir string, patterns []string) ([]*unit, error) {
	tool, err := goTool()
	if err != nil {
		return nil, err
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
	var add func(p *packages.Package) *unit
	add = func(p *packages.Package) *unit {
		// The test variant of a package has a different ID than its path.
		isStd := p.ID == p.PkgPath && len(p.GoFiles) > 0 && strings.HasPrefix(p.GoFiles[0], tool.src)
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
			u.imports[path] = add(imp)
		}
		return u
	}
	var roots []*unit
	for _, p := range pkgs {
		if p.Name == "" {
			return nil, fmt.Errorf("cannot load %q: %v", p.PkgPath, p.Errors)
		}
		roots = append(roots, add(p))
	}
	return roots, nil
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
