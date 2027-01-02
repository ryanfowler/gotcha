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
	isOpen := func(f report.Finding) bool {
		return slices.Contains(f.Assumptions, report.Assumes32Bit) && f.Confidence != report.ConfidenceUnsupported
	}
	asked := make(map[string]bool) // the packages with such a finding
	for _, f := range findings {
		if isOpen(f) {
			asked[f.Package] = true
		}
	}
	commands := commandsOf(asked, analyzed)
	wrong := make([]bool, len(findings)) // no platform until now has the defect
	for i, platform := range platforms32() {
		open := make(map[string][]int) // package -> its findings without an answer
		wantTypes := make(map[string]bool)
		for j, f := range findings {
			if isOpen(f) {
				open[f.Package] = append(open[f.Package], j)
				wantTypes[f.Package] = true
				if f.Field != nil && f.Field.Package != "" {
					wantTypes[f.Field.Package] = true
				}
			}
		}
		if len(open) == 0 {
			break
		}
		progress.Stage("checking " + platform + " build")
		builds := buildsFor(ctx, platform, dir, tags, jobs, commands, slices.Sorted(maps.Keys(open)), wantTypes)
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

// commandsOf returns, for each of the packages that only code of its module can use, the commands of analyzed that use it. It has no entry
// for a package that other modules can import.
func commandsOf(paths map[string]bool, analyzed []*packages.Package) map[string][]string {
	internal := make(map[string]bool)
	for path := range paths {
		if slices.Contains(strings.Split(path, "/"), "internal") {
			internal[path] = true
		}
	}
	commands := make(map[string][]string)
	if len(internal) == 0 {
		return commands
	}
	for _, pkg := range analyzed {
		if pkg.Name == "main" {
			packages.Visit([]*packages.Package{pkg}, nil, func(p *packages.Package) {
				if internal[p.PkgPath] {
					commands[p.PkgPath] = append(commands[p.PkgPath], pkg.PkgPath)
				}
			})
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
func buildsFor(ctx context.Context, platform, dir, tags string, jobs int, commands map[string][]string, paths []string, wantTypes map[string]bool) map[string]platformBuild {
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
	sizes := types.SizesFor("gc", arch)
	checkPlatformPkgs(ctx, pkgs, stdRoot, sizes, max(1, jobs), wantTypes, builds)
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

type platformEntry struct {
	done   chan struct{}
	tpkg   *types.Package
	result buildable
}

// checkPlatformPkgs checks roots and all their imports in bottom-up order with at most
// jobs packages at the same time. It frees each syntax tree right after its type check.
func checkPlatformPkgs(ctx context.Context, roots []*packages.Package, stdRoot string, sizes types.Sizes, jobs int, wantTypes map[string]bool, builds map[string]platformBuild) {
	entries := make(map[*packages.Package]*platformEntry)
	sem := make(chan struct{}, jobs)
	var start func(p *packages.Package) *platformEntry
	start = func(p *packages.Package) *platformEntry {
		if e, ok := entries[p]; ok {
			return e
		}
		e := &platformEntry{done: make(chan struct{})}
		entries[p] = e
		if p.PkgPath == "unsafe" {
			e.tpkg, e.result = types.Unsafe, compiles
			close(e.done)
			return e
		}
		deps := make(map[*packages.Package]*platformEntry, len(p.Imports))
		for _, imp := range p.Imports {
			if imp != nil && imp.PkgPath != "unsafe" {
				deps[imp] = start(imp)
			}
		}
		go func() {
			defer close(e.done)
			for _, d := range deps {
				<-d.done
			}
			sem <- struct{}{}
			defer func() { <-sem }()
			e.tpkg, e.result = checkPlatformOne(ctx, p, stdRoot, sizes, wantTypes[p.PkgPath], deps)
		}()
		return e
	}
	for _, p := range roots {
		start(p)
	}
	for _, p := range roots {
		e := entries[p]
		<-e.done
		builds[p.PkgPath] = platformBuild{e.result, p.GoFiles, e.tpkg, sizes}
	}
}

// checkPlatformOne type-checks one package for a 32-bit platform. Packages of the
// standard library compile for all platforms and do not check their function bodies.
func checkPlatformOne(ctx context.Context, pkg *packages.Package, stdRoot string, sizes types.Sizes, keepFull bool, deps map[*packages.Package]*platformEntry) (*types.Package, buildable) {
	if ctx.Err() != nil {
		return nil, uncertain
	}
	std := inStdlib(pkg, stdRoot)
	result := compiles
	if !std || len(pkg.Errors) > 0 {
		for _, d := range deps {
			result = min(result, d.result)
		}
	}
	if result != compiles {
		return nil, result
	}
	if len(pkg.Errors) > 0 {
		return nil, uncertain
	}
	fset := token.NewFileSet()
	files := make([]*ast.File, len(pkg.CompiledGoFiles))
	for i, name := range pkg.CompiledGoFiles {
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, uncertain
		}
		files[i] = f
	}
	conf := &types.Config{
		Importer: importerFunc(func(path string) (*types.Package, error) {
			if path == "unsafe" {
				return types.Unsafe, nil
			}
			if imp := pkg.Imports[path]; imp != nil && deps[imp] != nil && deps[imp].tpkg != nil {
				return deps[imp].tpkg, nil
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
		if std {
			return tpkg, compiles
		}
		if slices.ContainsFunc(pkg.IgnoredFiles, importsC) {
			return tpkg, uncertain
		}
		return tpkg, never
	}
	if !keepFull {
		tpkg = compactPackage(tpkg)
	}
	return tpkg, compiles
}

// inStdlib reports whether pkg is a package of the standard library under stdRoot.
func inStdlib(pkg *packages.Package, stdRoot string) bool {
	return stdRoot != "" && len(pkg.GoFiles) > 0 && strings.HasPrefix(filepath.Clean(pkg.GoFiles[0]), stdRoot)
}

func importsC(name string) bool {
	file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
	return err != nil || slices.ContainsFunc(file.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == `"C"` })
}
