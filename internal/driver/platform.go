package driver

import (
	"context"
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
func decide32(ctx context.Context, dir, tags string, analyzed []*packages.Package, findings []report.Finding, progress Progress) []report.Finding {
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
		builds := buildsFor(ctx, platform, dir, tags, commands, slices.Sorted(maps.Keys(open)))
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
func buildsFor(ctx context.Context, platform, dir, tags string, commands map[string][]string, paths []string) map[string]platformBuild {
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
		Env: append(goListEnv(), "GOOS="+system, "GOARCH="+arch, "CGO_ENABLED=0", "GOPROXY=off"),
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedDeps |
			packages.NeedModule | packages.NeedTypes | packages.NeedSyntax,
		ParseFile: func(fset *token.FileSet, filename string, src []byte) (*ast.File, error) {
			return parseForTypes(fset, filename, src, stdRoot)
		},
	}, slices.Compact(slices.Sorted(slices.Values(all)))...)
	if err != nil {
		return builds
	}
	known := make(map[*packages.Package]buildable)
	for _, pkg := range pkgs {
		builds[pkg.PkgPath] = platformBuild{compilesAll(pkg, stdRoot, known), pkg.GoFiles, pkg.Types, types.SizesFor("gc", arch)}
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

// compilesAll examines pkg after all that it imports: an error there causes other errors here. Packages of the standard library compile
// for all platforms.
func compilesAll(pkg *packages.Package, stdRoot string, known map[*packages.Package]buildable) buildable {
	if result, ok := known[pkg]; ok {
		return result
	}
	if inStdlib(pkg, stdRoot) && !slices.ContainsFunc(pkg.Errors, func(err packages.Error) bool { return err.Kind != packages.TypeError }) {
		known[pkg] = compiles
		return compiles
	}
	result := compiles
	for _, imported := range pkg.Imports {
		result = min(result, compilesAll(imported, stdRoot, known))
	}
	if result == compiles && len(pkg.Errors) > 0 {
		result = never
		if slices.ContainsFunc(pkg.Errors, func(err packages.Error) bool { return err.Kind != packages.TypeError }) ||
			slices.ContainsFunc(pkg.IgnoredFiles, importsC) {
			result = uncertain
		}
	}
	known[pkg] = result
	return result
}

// inStdlib reports whether pkg is a package of the standard library under stdRoot.
func inStdlib(pkg *packages.Package, stdRoot string) bool {
	return stdRoot != "" && len(pkg.GoFiles) > 0 && strings.HasPrefix(filepath.Clean(pkg.GoFiles[0]), stdRoot)
}

// parseForTypes parses filename, and drops function bodies for files of the standard library.
func parseForTypes(fset *token.FileSet, filename string, src []byte, stdRoot string) (*ast.File, error) {
	file, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if file != nil && stdRoot != "" && strings.HasPrefix(filepath.Clean(filename), stdRoot) {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				fn.Body = nil
			}
		}
	}
	return file, err
}

func importsC(name string) bool {
	file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
	return err != nil || slices.ContainsFunc(file.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == `"C"` })
}
