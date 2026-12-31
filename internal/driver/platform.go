package driver

import (
	"context"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/report"
)

// buildable tells whether a package, with all that it imports, compiles for a platform. It also tells whether the build has a defect.
type buildable int

const (
	never     buildable = iota // the type checker refuses it
	uncertain                  // the build needs C code, or a file that gotcha cannot read
	compiles
)

// platforms32 returns the 32-bit platforms that decide32 examines: those of the system of this build, or of Linux for a system without them.
func platforms32() []string {
	switch system := build.Default.GOOS; system {
	case "windows":
		return []string{"windows/386"}
	case "freebsd", "netbsd", "openbsd":
		return []string{system + "/386", system + "/arm"}
	}
	return []string{"linux/386", "linux/arm"}
}

// decide32 answers the assumption report.Assumes32Bit of the findings. A finding is proven if its file is in a build for a 32-bit
// platform, and the types of this build also give the field an offset that is not a multiple of 8. It is wrong if this is so for no
// platform: the package does not compile, or the field is aligned. To see this, decide32 loads the packages of these findings again, with
// the commands of analyzed that use them. It does nothing without such a finding, and a load that fails changes no finding.
func decide32(ctx context.Context, dir, tags string, jobs int, analyzed []*packages.Package, findings []report.Finding, progress Progress) []report.Finding {
	commands := make(map[string][]string)
	wrong := make([]bool, len(findings)) // no platform until now has the defect
	for i, platform := range platforms32() {
		open := make(map[string][]int) // package -> its findings without an answer
		for j, f := range findings {
			if slices.Contains(f.Assumptions, report.Assumes32Bit) && f.Confidence != report.ConfidenceUnsupported {
				if _, known := commands[f.Package]; !known {
					commands[f.Package] = commandsOf(f.Package, analyzed)
				}
				open[f.Package] = append(open[f.Package], j)
			}
		}
		if len(open) == 0 {
			break
		}
		progress.Stage("checking " + platform + " build")
		builds := buildsFor(ctx, platform, dir, tags, jobs, commands, slices.Sorted(maps.Keys(open)))
		for path, indexes := range open {
			for _, j := range indexes {
				f := &findings[j]
				defect := builds[path].hasDefect(f)
				wrong[j] = defect == never && (i == 0 || wrong[j])
				if defect == compiles {
					f.ShowPlatform(platform)
				}
			}
		}
	}
	kept := findings[:0]
	for j, f := range findings {
		if f.Field = nil; !wrong[j] {
			kept = append(kept, f)
		}
	}
	return kept
}

// commandsOf returns the commands of analyzed that use the package path, if only code of its module can use it. For a package that other
// modules can import, it returns nil.
func commandsOf(path string, analyzed []*packages.Package) []string {
	if !slices.Contains(strings.Split(path, "/"), "internal") {
		return nil
	}
	var commands []string
	for _, pkg := range analyzed {
		uses := false
		packages.Visit([]*packages.Package{pkg}, func(p *packages.Package) bool {
			uses = uses || p.PkgPath == path
			return !uses && pkg.Name == "main"
		}, nil)
		if uses && pkg.Name == "main" {
			commands = append(commands, pkg.PkgPath)
		}
	}
	return commands
}

// platformBuild is the build of a package for one platform.
type platformBuild struct {
	result buildable
	files  []string // the Go files of the package in this build
	types  *types.Package
	sizes  types.Sizes
}

// hasDefect tells whether the build has the defect of the finding: compiles if it does, and never if the field is aligned, or if there is no
// build. A file for one architecture can declare a type, and the length of an array can depend on the size of a pointer.
func (b platformBuild) hasDefect(f *report.Finding) buildable {
	if b.result != compiles {
		return b.result
	}
	offset, known := b.offsetOf(f.Field)
	switch {
	case !known || !slices.Contains(b.files, f.File):
		return uncertain
	case offset%8 == 0:
		return never
	}
	return compiles
}

// offsetOf returns the offset of the field in this build. known is false if the build does not show the field.
func (b platformBuild) offsetOf(field *report.StructField) (offset int64, known bool) {
	if field == nil {
		return 0, false
	}
	t := types.Type(types.Typ[types.Invalid])
	for _, pkg := range slices.Concat(b.types.Imports(), []*types.Package{b.types}) {
		if obj := pkg.Scope().Lookup(field.Type); pkg.Path() == field.Package && obj != nil {
			t = obj.Type()
		}
	}
	for _, name := range field.Path {
		x, ok := t.Underlying().(*types.Struct)
		if !ok {
			return 0, false
		}
		fields := slices.Collect(x.Fields())
		i := slices.IndexFunc(fields, func(v *types.Var) bool { return v.Name() == name })
		if i < 0 {
			return 0, false
		}
		offset += b.sizes.Offsetsof(fields)[i]
		t = fields[i].Type()
	}
	return offset, true
}

// buildsFor returns the builds of the packages for a platform such as "linux/386". A package has a build only if one of its commands also
// compiles, or if it has none.
func buildsFor(ctx context.Context, platform, dir, tags string, jobs int, commands map[string][]string, paths []string) map[string]platformBuild {
	builds := make(map[string]platformBuild)
	all := slices.Clone(paths)
	for _, path := range paths {
		all = append(all, commands[path]...)
	}
	for _, path := range all {
		builds[path] = platformBuild{result: uncertain}
	}
	system, arch, _ := strings.Cut(platform, "/")
	stdRoot := filepath.Join(build.Default.GOROOT, "src") + string(filepath.Separator)
	pkgs, err := packages.Load(&packages.Config{
		Context: ctx, Dir: dir, BuildFlags: tagFlags(tags),
		// Without a C compiler for the platform, the go command makes a build without C code.
		// GOPROXY=off prevents downloads of modules that only a different platform needs.
		Env:  append(goListEnv(), "GOOS="+system, "GOARCH="+arch, "CGO_ENABLED=0", "GOPROXY=off"),
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedDeps | packages.NeedModule,
	}, slices.Compact(slices.Sorted(slices.Values(all)))...)
	if err != nil {
		return builds
	}
	wantTypes := make(map[string]bool, len(paths))
	for _, path := range paths {
		wantTypes[path] = true
	}
	sizes := types.SizesFor("gc", arch)
	checked := checkPlatformPkgs(ctx, pkgs, stdRoot, sizes, max(1, jobs), wantTypes)
	for _, pkg := range pkgs {
		b := checked[pkg]
		builds[pkg.PkgPath] = platformBuild{b.result, pkg.GoFiles, b.tpkg, sizes}
	}
	for _, path := range paths {
		best := never
		for _, command := range commands[path] {
			best = max(best, builds[command].result)
		}
		if build := builds[path]; len(commands[path]) > 0 {
			build.result = min(build.result, best)
			builds[path] = build
		}
	}
	return builds
}

type checkedBuild struct {
	tpkg   *types.Package
	result buildable
}

// checkPlatformPkgs checks roots and all their imports in bottom-up order with at most
// jobs packages at the same time. It frees each syntax tree right after its type check.
func checkPlatformPkgs(ctx context.Context, roots []*packages.Package, stdRoot string, sizes types.Sizes, jobs int, wantTypes map[string]bool) map[*packages.Package]checkedBuild {
	type node struct {
		pkg     *packages.Package
		deps    []*node
		rdeps   []*node
		remDeps atomic.Int32
		checked checkedBuild
	}
	nodes := make(map[*packages.Package]*node)
	onStack := make(map[*packages.Package]bool)
	var all []*node
	var add func(p *packages.Package) *node
	add = func(p *packages.Package) *node {
		if n, ok := nodes[p]; ok {
			return n
		}
		n := &node{pkg: p}
		nodes[p] = n
		if p.PkgPath == "unsafe" {
			n.checked = checkedBuild{tpkg: types.Unsafe, result: compiles}
			return n
		}
		all = append(all, n)
		onStack[p] = true
		seen := make(map[*packages.Package]bool, len(p.Imports))
		for _, imp := range p.Imports {
			if imp != nil && imp.PkgPath != "unsafe" && !seen[imp] && !onStack[imp] {
				seen[imp] = true
				dn := add(imp)
				n.deps = append(n.deps, dn)
				dn.rdeps = append(dn.rdeps, n)
			}
		}
		delete(onStack, p)
		n.remDeps.Store(int32(len(n.deps)))
		return n
	}
	for _, p := range roots {
		add(p)
	}
	if len(all) == 0 {
		return nil
	}
	ready := make(chan *node, len(all))
	for _, n := range all {
		if len(n.deps) == 0 {
			ready <- n
		}
	}
	var remaining atomic.Int64
	remaining.Store(int64(len(all)))
	var wg sync.WaitGroup
	for range min(jobs, len(all)) {
		wg.Go(func() {
			for n := range ready {
				n.checked = checkPlatformOne(ctx, n.pkg, stdRoot, sizes, wantTypes[n.pkg.PkgPath], func(imp *packages.Package) checkedBuild {
					return nodes[imp].checked
				})
				for _, rdep := range n.rdeps {
					if rdep.remDeps.Add(-1) == 0 {
						ready <- rdep
					}
				}
				if remaining.Add(-1) == 0 {
					close(ready)
				}
			}
		})
	}
	wg.Wait()
	out := make(map[*packages.Package]checkedBuild, len(roots))
	for _, p := range roots {
		out[p] = nodes[p].checked
	}
	return out
}

// checkPlatformOne type-checks one package for a 32-bit platform. Packages of the
// standard library compile for all platforms and do not check their function bodies.
func checkPlatformOne(ctx context.Context, pkg *packages.Package, stdRoot string, sizes types.Sizes, keepFull bool, depOf func(*packages.Package) checkedBuild) checkedBuild {
	if ctx.Err() != nil {
		return checkedBuild{result: uncertain}
	}
	std := inStdlib(pkg, stdRoot)
	if len(pkg.Errors) > 0 {
		return checkedBuild{result: uncertain}
	}
	result := compiles
	for _, imp := range pkg.Imports {
		if imp == nil || imp.PkgPath == "unsafe" {
			continue
		}
		if !std {
			result = min(result, depOf(imp).result)
		}
	}
	if result != compiles {
		return checkedBuild{result: result}
	}
	fset := token.NewFileSet()
	files := make([]*ast.File, len(pkg.CompiledGoFiles))
	for i, name := range pkg.CompiledGoFiles {
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			return checkedBuild{result: uncertain}
		}
		files[i] = f
	}
	conf := &types.Config{
		Importer: importerFunc(func(path string) (*types.Package, error) {
			if path == "unsafe" {
				return types.Unsafe, nil
			}
			if imp := pkg.Imports[path]; imp != nil {
				if tpkg := depOf(imp).tpkg; tpkg != nil {
					return tpkg, nil
				}
			}
			return nil, fmt.Errorf("no types for %q", path)
		}),
		Sizes:            sizes,
		IgnoreFuncBodies: std,
	}
	if m := pkg.Module; m != nil && m.GoVersion != "" {
		conf.GoVersion = "go" + strings.TrimPrefix(m.GoVersion, "go")
	}
	tpkg, err := conf.Check(pkg.PkgPath, fset, files, nil)
	if err != nil {
		res := never
		if std {
			res = compiles
		} else if slices.ContainsFunc(pkg.IgnoredFiles, importsC) {
			res = uncertain
		}
		return checkedBuild{tpkg: tpkg, result: res}
	}
	if !keepFull {
		tpkg = compactPackage(tpkg)
	}
	return checkedBuild{tpkg: tpkg, result: compiles}
}

// inStdlib reports whether pkg is a package of the standard library under stdRoot.
func inStdlib(pkg *packages.Package, stdRoot string) bool {
	return stdRoot != "" && len(pkg.GoFiles) > 0 && strings.HasPrefix(filepath.Clean(pkg.GoFiles[0]), stdRoot)
}

func importsC(name string) bool {
	file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
	return err != nil || slices.ContainsFunc(file.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == `"C"` })
}
