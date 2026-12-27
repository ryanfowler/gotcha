package driver

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/tools/go/packages"
)

// loaded holds the packages that the patterns of a run name. They have no syntax
// and no types.
type loaded struct {
	all  []*packages.Package
	good []*packages.Package // those that have no errors, also not in dependencies
	bad  []string            // the identifiers of the others
}

// normalTags returns the same text for all lists that have the same build tags.
// As the go command does, it also permits spaces between the tags.
func normalTags(tags string) string {
	list := strings.FieldsFunc(tags, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	slices.Sort(list)
	return strings.Join(slices.Compact(list), ",")
}

// load asks the go command for the packages and their dependencies. The text tags
// is a result of normalTags.
func load(ctx context.Context, dir string, patterns []string, tests bool, tags string) (*loaded, error) {
	var flags []string
	if tags != "" { // an empty flag would hide the tags of GOFLAGS
		flags = []string{"-tags=" + tags}
	}
	mode := packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
		packages.NeedImports | packages.NeedDeps | packages.NeedModule | packages.NeedTypesSizes
	all, err := packages.Load(&packages.Config{Context: ctx, Dir: dir, Mode: mode, Env: goListEnv(), BuildFlags: flags, Tests: tests}, patterns...)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		hintDir := dir
		if hintDir == "" {
			hintDir = "."
		}
		return nil, fmt.Errorf("no packages match %s%s", strings.Join(patterns, " "), moduleHint(hintDir))
	}

	// With tests, the loader gives a package p two times: alone, and
	// as the variant "p [p.test]" that also has the test files of the
	// package. The variant has all the code of p, so p alone would
	// only repeat its findings.
	variants := make(map[string]bool)
	for _, pkg := range all {
		if id, _, ok := strings.Cut(pkg.ID, " ["); ok {
			variants[id] = true
		}
	}
	all = slices.DeleteFunc(all, func(pkg *packages.Package) bool { return variants[pkg.ID] })

	l := &loaded{all: all}
	known := make(map[*packages.Package]bool)
	for _, pkg := range all {
		if hasErrors(pkg, known) {
			l.bad = append(l.bad, pkg.ID)
		} else {
			l.good = append(l.good, pkg)
		}
	}
	return l, nil
}

// importsOfModule returns the paths of the packages of its own module that pkg imports.
func importsOfModule(pkg *packages.Package) []string {
	var paths []string
	for _, imported := range pkg.Imports {
		if pkg.Module != nil && imported.Module != nil && imported.Module.Path == pkg.Module.Path {
			paths = append(paths, imported.PkgPath)
		}
	}
	return paths
}

// hasErrors reports whether p or one of its dependencies has an error. The map
// known holds the results of earlier calls.
func hasErrors(p *packages.Package, known map[*packages.Package]bool) bool {
	if p == nil {
		return false
	}
	bad, ok := known[p]
	if ok {
		return bad
	}
	known[p] = false // for a cycle
	bad = p.IllTyped || len(p.Errors) > 0
	for _, imp := range p.Imports {
		bad = bad || hasErrors(imp, known)
	}
	known[p] = bad
	return bad
}

// goListEnv returns the environment of the command go list. This command runs
// for a short time, but it makes many objects. With the default setting, it uses
// a large part of its time to collect garbage.
func goListEnv() []string {
	env := os.Environ()
	if _, set := os.LookupEnv("GOGC"); !set {
		env = append(env, "GOGC=400")
	}
	return env
}

// moduleHint tells which modules are below dir, because a pattern such as
// "./..." does not match the packages of other modules. It returns "" if there
// are none.
func moduleHint(dir string) string {
	var modules []string
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return nil // a directory that is not readable has no modules to name
		}
		name := d.Name()
		if d.IsDir() && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "vendor" || name == "testdata" || name == "node_modules") {
			return filepath.SkipDir
		}
		if parent := filepath.Dir(path); name == "go.mod" && parent != dir {
			modules = append(modules, parent)
		}
		return nil
	})
	if len(modules) == 0 {
		return ""
	}
	const limit = 3
	names := strings.Join(modules[:min(len(modules), limit)], ", ")
	if n := len(modules) - limit; n > 0 {
		names += fmt.Sprintf(", and %d more", n)
	}
	return "\nThe pattern does not match packages of other modules. Run gotcha in the directory of each module: " + names
}

// loadErrors returns the first errors of the loaded packages and of
// their dependencies, one on each line.
func loadErrors(pkgs []*packages.Package) string {
	var msgs []string
	packages.Visit(pkgs, nil, func(pkg *packages.Package) {
		for _, e := range pkg.Errors {
			// An error without a position has the position "-".
			if e.Pos == "" || e.Pos == "-" {
				msgs = append(msgs, e.Msg)
			} else {
				msgs = append(msgs, e.Error())
			}
		}
	})
	const limit = 10
	if len(msgs) > limit {
		msgs = append(msgs[:limit], fmt.Sprintf("... and %d more errors", len(msgs)-limit))
	}
	return strings.Join(msgs, "\n")
}

// sourceRoot returns the directory of the source code of the packages.
// It is the directory of the main module. In a workspace, it is the
// nearest directory that contains all the main modules. Without a
// module, it is the working directory.
//
// The modules of dependencies do not count: the root must not change
// when the user also names a package of a dependency.
func sourceRoot(pkgs []*packages.Package, dir string) string {
	root := ""
	for _, pkg := range pkgs {
		if pkg.Module == nil || !pkg.Module.Main || pkg.Module.Dir == "" {
			continue
		}
		if root == "" {
			root = pkg.Module.Dir
		}
		// Two volumes have no common directory: the loop stops at the
		// top of the first one.
		for !within(root, pkg.Module.Dir) && filepath.Dir(root) != root {
			root = filepath.Dir(root)
		}
	}
	if root == "" {
		if dir != "" {
			root = dir
		} else {
			root, _ = os.Getwd()
		}
	}
	return root
}

// within reports whether the directory dir is root or is below it.
func within(root, dir string) bool {
	rel, err := filepath.Rel(root, dir)
	return err == nil && filepath.IsLocal(rel)
}
