package driver

import (
	"fmt"
	"iter"
	"os"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/packages"
)

// This file decides which files an analyzer can use. The key of the cache has the
// content of the sourceFiles and the names of the ignored files. An analyzer gets no
// other file, so a result cannot depend on a file that is not in the key.

// sourceFiles gives each file of pkg whose content an analyzer can use, one time: the
// Go files and the assembly files.
func sourceFiles(pkg *packages.Package) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, f := range pkg.GoFiles {
			if !yield(f) {
				return
			}
		}
		for _, f := range pkg.CompiledGoFiles {
			if !slices.Contains(pkg.GoFiles, f) && !yield(f) {
				return
			}
		}
		for _, f := range pkg.OtherFiles {
			if isAssembly(f) && !yield(f) {
				return
			}
		}
	}
}

func isAssembly(path string) bool { return strings.HasSuffix(path, ".s") }

// setFiles gives the files of pkg to the pass. Of the ignored files, the pass can use only the names.
func setFiles(pass *analysis.Pass, pkg *packages.Package) {
	for _, f := range pkg.OtherFiles {
		if isAssembly(f) {
			pass.OtherFiles = append(pass.OtherFiles, f)
		}
	}
	pass.IgnoredFiles = pkg.IgnoredFiles
	pass.ReadFile = func(path string) ([]byte, error) {
		for f := range sourceFiles(pkg) {
			if f == path {
				return os.ReadFile(path)
			}
		}
		return nil, fmt.Errorf("%s is not a source file of %s", path, pkg.ID)
	}
}
