package driver

import (
	"context"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/ryanfowler/gotcha/internal/report"
)

// buildable tells whether a package, with all that it imports, compiles for a platform.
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
// platform, and wrong if its package compiles for none of them. To see this, decide32 loads the packages of these findings again. It does
// nothing without such a finding, and a load that fails changes no finding.
func decide32(ctx context.Context, dir, tags string, findings []report.Finding) []report.Finding {
	wrong := make([]bool, len(findings)) // no platform until now can compile the package
	for i, platform := range platforms32() {
		open := make(map[string][]int) // package -> its findings without an answer
		for j, f := range findings {
			if slices.Contains(f.Assumptions, report.Assumes32Bit) && f.Confidence != report.ConfidenceUnsupported {
				open[f.Package] = append(open[f.Package], j)
			}
		}
		if len(open) == 0 {
			break
		}
		builds := buildsFor(ctx, platform, dir, tags, slices.Sorted(maps.Keys(open)))
		for path, indexes := range open {
			for _, j := range indexes {
				f := &findings[j]
				wrong[j] = builds[path].result == never && (i == 0 || wrong[j])
				if builds[path].result == compiles && slices.Contains(builds[path].files, f.File) {
					f.ShowPlatform(platform)
				}
			}
		}
	}
	kept := findings[:0]
	for j, f := range findings {
		if !wrong[j] {
			kept = append(kept, f)
		}
	}
	return kept
}

// platformBuild is the build of a package for one platform.
type platformBuild struct {
	result buildable
	files  []string // the Go files of the package in this build
}

// buildsFor returns the builds of the packages for a platform such as "linux/386".
func buildsFor(ctx context.Context, platform, dir, tags string, paths []string) map[string]platformBuild {
	builds := make(map[string]platformBuild)
	for _, path := range paths {
		builds[path] = platformBuild{result: uncertain}
	}
	system, arch, _ := strings.Cut(platform, "/")
	pkgs, err := packages.Load(&packages.Config{
		Context: ctx, Dir: dir, BuildFlags: tagFlags(tags), ParseFile: parseForTypes,
		// Without a C compiler for the platform, the go command makes a build without C code.
		Env: append(goListEnv(), "GOOS="+system, "GOARCH="+arch, "CGO_ENABLED=0"),
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedDeps |
			packages.NeedModule | packages.NeedTypes | packages.NeedSyntax,
	}, paths...)
	if err != nil {
		return builds
	}
	known := make(map[*packages.Package]buildable)
	for _, pkg := range pkgs {
		builds[pkg.PkgPath] = platformBuild{compilesAll(pkg, known), pkg.GoFiles}
	}
	return builds
}

// compilesAll examines pkg after all that it imports: an error there causes other errors here. Packages of the standard library compile
// for all platforms.
func compilesAll(pkg *packages.Package, known map[*packages.Package]buildable) buildable {
	if result, ok := known[pkg]; ok {
		return result
	}
	result := compiles
	for _, imported := range pkg.Imports {
		result = min(result, compilesAll(imported, known))
	}
	if result == compiles && len(pkg.Errors) > 0 && !inStdlib(pkg.GoFiles) {
		result = never
		if slices.ContainsFunc(pkg.Errors, func(err packages.Error) bool { return err.Kind != packages.TypeError }) ||
			slices.ContainsFunc(pkg.IgnoredFiles, importsC) {
			result = uncertain
		}
	}
	known[pkg] = result
	return result
}

func inStdlib(files []string) bool {
	return len(files) > 0 && strings.HasPrefix(files[0], filepath.Join(build.Default.GOROOT, "src")+string(filepath.Separator))
}

// parseForTypes parses a file. The bodies of the functions of the standard library have no effect on the result.
func parseForTypes(fset *token.FileSet, name string, src []byte) (*ast.File, error) {
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if file != nil && inStdlib([]string{name}) {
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
