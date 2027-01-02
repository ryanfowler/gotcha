package driver

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/tools/go/packages"
)

// This file keeps the list of the packages between two runs. The go command reads the start of each source file to make this
// list, which is slow for a large project, above all on a machine where opening a file is slow.
//
// A wrong list gives a wrong analysis without a warning. So the cache has with each list all that the go command read for it,
// and a run uses the list only if this is the same:
//
//   - The query, the settings of the go command, and the version of gotcha are in the key.
//   - In the directories that can change, the same files exist. See watchedDir and watch.
//   - Each of these files has the same text in the part that the go command uses, mostly up to the last import. See readWatched.
//   - The go command gives the same answer for the packages for which it uses more than these files. See ask.
//
// To see that a directory or a file is the same, a run only asks for its stamp. It reads only those with a new stamp.
// If there is a doubt, the run asks the go command for a new list.

const listFileMagic = "GTL1"

// listQuery tells which packages a run needs. The text tags is a result of normalTags.
type listQuery struct {
	dir      string
	patterns []string
	tests    bool
	tags     string
}

// load asks the go command.
func (q listQuery) load(ctx context.Context, mode packages.LoadMode) ([]*packages.Package, error) {
	return packages.Load(&packages.Config{
		Context: ctx, Dir: q.dir, Mode: mode, Env: goListEnv(), BuildFlags: tagFlags(q.tags), Tests: q.tests,
	}, q.patterns...)
}

const (
	listMode = packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
		packages.NeedImports | packages.NeedDeps | packages.NeedModule | packages.NeedTypesSizes
	// Without the imports, the go command reads only the packages themselves. With tests, it reads also their dependencies.
	askMode = packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles
)

// listPackages returns the packages that q names, with their dependencies. It is equal to q.load(ctx, listMode), but uses the
// list of an earlier run if nothing changed. cacheDir is the directory of the cache, or "". start is the start of the run.
func listPackages(ctx context.Context, q listQuery, cacheDir string, start time.Time) ([]*packages.Package, error) {
	p := newProject(ctx, q, cacheDir, start)
	if p == nil {
		return q.load(ctx, listMode)
	}
	if l := new(packageList); readGob(p.path, listFileMagic, l) && p.isCurrent(ctx, l) {
		return l.packages(), nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	p.start = time.Now()
	pkgs, err := q.load(ctx, listMode)
	if err == nil {
		if l := p.newList(pkgs); l != nil {
			writeGob(p.path, listFileMagic, l)
		}
	}
	return pkgs, err
}

// project is what a run knows about the packages of a query before it has their list.
type project struct {
	query listQuery
	path  string    // the file of the cache
	start time.Time // a change before this time is in the list
	env   map[string]string
	// The directories that the patterns name. The value is true if the pattern also names those below.
	named map[string]bool
}

// newProject returns nil if the list of the query is not for the cache.
func newProject(ctx context.Context, q listQuery, cacheDir string, start time.Time) *project {
	if cacheDir == "" {
		return nil
	}
	if driver := os.Getenv("GOPACKAGESDRIVER"); driver != "off" {
		if _, err := exec.LookPath("gopackagesdriver"); driver != "" || err == nil {
			return nil // a different program makes the list
		}
	}
	dir, err := filepath.Abs(q.dir)
	if err != nil {
		return nil
	}
	p := &project{query: q, start: start}
	if p.named = namedDirs(dir, q.patterns); p.named == nil {
		return nil
	}
	cmd := exec.CommandContext(ctx, "go", "env", "-json")
	cmd.Dir = q.dir
	out, err := cmd.Output()
	if err != nil || json.Unmarshal(out, &p.env) != nil {
		return nil
	}
	delete(p.env, "GOGCCFLAGS") // has the name of a temporary directory
	if mod := p.env["GOMOD"]; mod == "" || mod == os.DevNull || within(p.env["GOROOT"], mod) {
		return nil
	}
	// With -mod=mod, the go command can change go.mod. Each of the others names a file that can change.
	for _, flag := range []string{"-mod=mod", "-modfile", "-overlay", "-toolexec"} {
		if strings.Contains(p.env["GOFLAGS"], flag) {
			return nil
		}
	}
	program := binaryHash(cacheDir, start)
	if program == "" {
		return nil
	}
	key := []string{"packages", program, dir, q.tags, strconv.FormatBool(q.tests), strings.Join(q.patterns, "\n")}
	for _, name := range slices.Sorted(maps.Keys(p.env)) {
		key = append(key, name, p.env[name])
	}
	sum := hashParts(key)
	p.path = filepath.Join(cacheDir, sum[:2], sum+".list")
	return p
}

// namedDirs returns the value of project.named, or nil if a pattern is not the path of a directory.
func namedDirs(dir string, patterns []string) map[string]bool {
	if len(patterns) == 0 {
		patterns = []string{"."}
	}
	named := make(map[string]bool)
	for _, pattern := range patterns {
		pattern = filepath.ToSlash(pattern)
		first, _, _ := strings.Cut(pattern, "/")
		if first != "." && first != ".." && !filepath.IsAbs(pattern) || strings.Contains(pattern, "=") || strings.HasSuffix(pattern, ".go") {
			return nil
		}
		base, _, isTree := strings.Cut(pattern, "...")
		if isTree {
			base = base[:strings.LastIndex(base, "/")+1]
		}
		if base = filepath.FromSlash(base); !filepath.IsAbs(base) {
			base = filepath.Join(dir, base)
		}
		base = filepath.Clean(base)
		named[base] = named[base] || isTree
	}
	return named
}

// isLocal reports whether files in the directory can change. The go command itself does not look for changes in the others.
func (p *project) isLocal(dir string) bool {
	return !within(p.env["GOROOT"], dir) && !within(p.env["GOMODCACHE"], dir)
}

// packageList is the form of a list in the cache. Its fields are for package gob.
type packageList struct {
	Packages []listedPackage
	Roots    []int // the indexes of the packages that the query names, in their order
	Modules  []*packages.Module
	Arch     string // the architecture of packages.Package.TypesSizes

	Dirs  map[string]*watchedDir
	Files map[string]watchedFile // the files that matter in directories that do not
	// AskTests is true if the go command must also look at the tests to answer; see ask.
	AskTests bool
}

// listedPackage is a packages.Package. A file in the directory of the package has only its base name.
type listedPackage struct {
	ID, Name, PkgPath, Dir   string
	GoFiles, CompiledGoFiles []string
	SameCompiled             bool // CompiledGoFiles is equal to GoFiles, and is not here
	OtherFiles, IgnoredFiles []string
	Errors                   []packages.Error
	ImportPaths              []string
	Imports                  []int // the index of the package for each of ImportPaths
	Module                   int   // an index, or -1

	Ask bool // see ask
	// OwnErrors is false if the go command can find the errors of the package only when it also reads the imports. These errors
	// depend only on the watched files, and on the packages with other errors.
	OwnErrors bool
	// NoCgo is true if the go command did not run cgo for the package, because a package that it imports has an error.
	NoCgo bool
}

// watchedDir is a directory in which the go command looked for files.
type watchedDir struct {
	Stamp fileStamp
	// A directory of the module cache or of the standard library is Fixed. Only its stamp matters, and it has no Files.
	Fixed bool
	// IsTree is true if the go command also looked in the directories below.
	IsTree bool
	// IsLink is true if the directory is a symbolic link. A pattern such as "./..." does not follow it.
	IsLink bool
	// Package is the name of the package in the directory, or "" if there is none, or if it has errors.
	Package string
	Files   map[string]watchedFile // all the files that the go command uses; see isBuildFile
}

// watchedFile is a file that the go command read. Sum is the hash of the part that matters.
type watchedFile struct {
	Stamp fileStamp
	Sum   [sha256.Size]byte
	// Special is true if the go command uses other files for this Go file, because it has C code, or because it is a test with
	// go:embed. For other files with go:embed, the go command does not look for the embedded files if nobody asks for them.
	Special bool
	Missing bool // the file must not exist
	IsMade  bool // the go command made the file, and its name has the hash of the content: it must only exist
}

// isBuildFile reports whether the go command uses a file with this name in the directory of a package.
func isBuildFile(name string) bool {
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return false
	}
	switch filepath.Ext(name) {
	case ".go", ".c", ".cc", ".cpp", ".cxx", ".m", ".h", ".hh", ".hpp", ".hxx", ".f", ".F", ".for", ".f90", ".s", ".S", ".sx", ".swig", ".swigcxx", ".syso":
		return true
	}
	return name == "go.mod"
}

// headerOf returns the part of a Go file that the go command uses for the list: all until the end of the last import. ok is
// false if the syntax of this part is unusual or wrong.
func headerOf(src []byte) (header []byte, imports []string, ok bool) {
	var s scanner.Scanner
	file := token.NewFileSet().AddFile("", -1, len(src))
	s.Init(file, src, func(token.Position, string) {}, 0)
	end := 0
	next := func() (token.Token, string) {
		pos, tok, lit := s.Scan()
		if tok != token.SEMICOLON && tok != token.EOF {
			end = file.Offset(pos) + len(cmp.Or(lit, tok.String()))
		}
		return tok, lit
	}
	expect := func(want token.Token) bool { tok, _ := next(); return tok == want }
	if !expect(token.PACKAGE) || !expect(token.IDENT) || !expect(token.SEMICOLON) {
		return nil, nil, false
	}
	path := func(tok token.Token, lit string) bool {
		if tok == token.IDENT || tok == token.PERIOD {
			tok, lit = next()
		}
		text, err := strconv.Unquote(lit)
		imports = append(imports, text)
		return tok == token.STRING && err == nil && expect(token.SEMICOLON)
	}
	for s.ErrorCount == 0 {
		last := end
		tok, lit := next()
		if tok != token.IMPORT {
			// The go command reads one more letter to see that there is no import.
			return src[:last], imports, s.ErrorCount == 0 && !strings.HasPrefix(lit, "i")
		}
		tok, lit = next()
		if tok != token.LPAREN {
			if !path(tok, lit) {
				break
			}
			continue
		}
		for tok, lit = next(); tok != token.RPAREN; tok, lit = next() {
			if !path(tok, lit) {
				return nil, nil, false
			}
		}
		if !expect(token.SEMICOLON) {
			break
		}
	}
	return nil, nil, false
}

// testsOf returns the part of a test file that the go command uses for the list of a query with tests: the header, and what it
// needs for the main package of the test, which calls each test. ok is false if the syntax is wrong.
func testsOf(src, header []byte) (part []byte, ok bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, parser.SkipObjectResolution)
	if err != nil {
		return nil, false
	}
	part = slices.Clone(header)
	for _, decl := range file.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok || f.Recv != nil {
			continue
		}
		name := f.Name.Name
		if strings.HasPrefix(name, "Example") { // the main package also has the output that a comment in its body gives
			return src, true
		}
		if strings.HasPrefix(name, "Test") || strings.HasPrefix(name, "Benchmark") || strings.HasPrefix(name, "Fuzz") {
			part = append(part, src[fset.Position(f.Pos()).Offset:fset.Position(f.Type.End()).Offset]...)
		}
	}
	return part, true
}

// plainTest is the hash of each ordinary test file of a package, if the query is without tests. The go command then only
// examines whether the file belongs to the package.
func plainTest(name string) [sha256.Size]byte {
	return sha256.Sum256([]byte("test of package " + name))
}

// isPlainTest reports whether src is an ordinary test file, and returns the name of its package without "_test". A file with a
// build constraint is not ordinary, because the list has the names of the files that the build ignores.
func isPlainTest(path string, src []byte) (name string, ok bool) {
	// No system has this name, so a file for one system does not match.
	noSystem := build.Context{GOOS: "none", GOARCH: "none", Compiler: "none", OpenFile: func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(src)), nil
	}}
	if match, err := noSystem.MatchFile(filepath.Split(path)); err != nil || !match {
		return "", false
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, parser.ImportsOnly|parser.SkipObjectResolution)
	if err != nil {
		return "", false
	}
	before := src[:fset.Position(file.Package).Offset]
	line, _, _ := bytes.Cut(src[len(before):], []byte("\n"))
	if bytes.Contains(before, []byte("//go:")) || bytes.Contains(before, []byte("+build")) || string(bytes.TrimSpace(line)) != "package "+file.Name.Name {
		return "", false
	}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil || path == "C" || module.CheckImportPath(path) != nil {
			return "", false
		}
	}
	return strings.TrimSuffix(file.Name.Name, "_test"), true
}

// readWatched returns the file as it is now. tests tells whether the query is with tests.
func readWatched(path string, tests bool) (watchedFile, error) {
	if filepath.Ext(path) == ".syso" { // the go command does not read it
		info, err := os.Stat(path)
		if err != nil {
			return watchedFile{}, err
		}
		return watchedFile{Stamp: stampOf(info)}, nil
	}
	src, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return watchedFile{Missing: true}, nil
	} else if err != nil {
		return watchedFile{}, err
	}
	info, err := os.Stat(path) // after the content: then it also shows a change before that
	if err != nil {
		return watchedFile{}, err
	}
	w := watchedFile{Stamp: stampOf(info)}
	if filepath.Ext(path) == ".go" {
		part, imports, ok := headerOf(src)
		special := "C"
		if strings.HasSuffix(path, "_test.go") && ok {
			if name, isPlain := isPlainTest(path, src); isPlain && !tests {
				w.Sum = plainTest(name)
				return w, nil
			} else if tests {
				special = "embed"
				part, ok = testsOf(src, part)
			}
		}
		if ok {
			w.Sum, w.Special = sha256.Sum256(part), slices.Contains(imports, special)
			return w, nil
		}
		src = append(src, "wrong syntax"...) // never equal to a header
		w.Special = true
	}
	w.Sum = sha256.Sum256(src)
	return w, nil
}

// readNames returns the build files in a directory, and the directories in which a pattern such as "./..." looks.
func readNames(dir string) (files, dirs []string, err error) {
	entries, err := os.ReadDir(dir)
	for _, e := range entries {
		name, isDir := e.Name(), e.IsDir()
		if e.Type()&fs.ModeSymlink != 0 {
			info, err := os.Stat(filepath.Join(dir, name))
			if err == nil && info.IsDir() {
				continue // a pattern does not follow it
			}
		}
		if isDir {
			if !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "_") && name != "testdata" {
				dirs = append(dirs, name)
			}
		} else if isBuildFile(name) {
			files = append(files, name)
		}
	}
	return files, dirs, err
}

func isLink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&fs.ModeSymlink != 0
}

// watch adds the directories to the list, and for a tree also those below. It does not go into a different module, if this is
// not one of roots. It returns false if something changed after the time start, or if the system does not give good stamps.
func (l *packageList) watch(dirs map[string]bool, roots map[string]bool, tests bool, start time.Time) bool {
	for len(dirs) > 0 {
		var paths []string
		for path, isTree := range dirs {
			if old := l.Dirs[path]; old == nil || isTree && !old.IsTree {
				paths = append(paths, path)
			}
		}
		found, below := make([]*watchedDir, len(paths)), make([][]string, len(paths))
		eachParallel(len(paths), fileWorkers, func(i int) {
			files, subdirs, err := readNames(paths[i])
			info, statErr := os.Stat(paths[i])
			if err != nil || statErr != nil {
				return
			}
			d := &watchedDir{Stamp: stampOf(info), IsTree: dirs[paths[i]], IsLink: isLink(paths[i]), Files: make(map[string]watchedFile, len(files))}
			for _, name := range files {
				f, err := readWatched(filepath.Join(paths[i], name), tests)
				if err != nil || f.Missing || !f.Stamp.isGood(start) {
					return
				}
				d.Files[name] = f
			}
			if _, isModule := d.Files["go.mod"]; isModule && !roots[paths[i]] {
				d.IsTree = false
			}
			if d.Stamp.isGood(start) {
				found[i], below[i] = d, subdirs
			}
		})
		next := make(map[string]bool)
		for i, d := range found {
			if d == nil {
				return false
			}
			l.Dirs[paths[i]] = d
			if d.IsTree {
				for _, name := range below[i] {
					next[filepath.Join(paths[i], name)] = true
				}
			}
		}
		dirs = next
	}
	return true
}

// isGood reports whether the stamp shows each change after the time start.
func (s fileStamp) isGood(start time.Time) bool { return s.ChangeTime != 0 && s.isStable(start) }

// newList returns the list for the cache, or nil if a file changed at a time when the go command possibly read it.
func (p *project) newList(pkgs []*packages.Package) *packageList {
	l := &packageList{Arch: p.env["GOARCH"], Dirs: make(map[string]*watchedDir), Files: make(map[string]watchedFile)}
	modules, files, err := p.localModules()
	if err != nil {
		return nil
	}
	for _, path := range files {
		f, err := readWatched(path, false)
		if err != nil || !f.Missing && !f.Stamp.isGood(p.start) {
			return nil
		}
		l.Files[path] = f
	}

	var all []*packages.Package
	packages.Visit(pkgs, nil, func(pkg *packages.Package) { all = append(all, pkg) })
	dirs, roots := maps.Clone(p.named), make(map[string]bool)
	trees := make(map[string]bool)
	for dir, isTree := range p.named {
		roots[dir] = true
		if isTree {
			trees[dir] = true
		}
	}
	for _, m := range modules {
		dirs[m.dir] = dirs[m.dir] || false
		roots[m.dir] = true
	}
	seen := make(map[string]bool)
	for _, pkg := range all {
		if pkg.Dir != "" {
			if p.isLocal(pkg.Dir) {
				dirs[pkg.Dir] = dirs[pkg.Dir] || false
			} else if l.Dirs[pkg.Dir] == nil {
				info, err := os.Stat(pkg.Dir)
				if err != nil || stampOf(info).ChangeTime == 0 {
					return nil
				}
				l.Dirs[pkg.Dir] = &watchedDir{Stamp: stampOf(info), Fixed: true}
			}
		}
		if seen[pkg.PkgPath] || pkg.Module == nil && len(pkg.Errors) == 0 { // the standard library
			continue
		}
		seen[pkg.PkgPath] = true
		for _, m := range modules {
			m.watchPath(pkg.PkgPath, dirs, l.Files)
		}
	}
	// The trees have most of the other directories.
	tests := p.query.tests
	if !l.watch(trees, roots, tests, p.start) || !l.watch(dirs, roots, tests, p.start) || !l.add(pkgs, all, tests) {
		return nil
	}
	return l
}

// localModule is a module whose files can change: a main module, a directory that replaces a module, or a directory vendor,
// which has the path "".
type localModule struct{ path, dir string }

// watchPath adds the directories in which the module can have the package path, and the first of them that does not exist.
// If a package comes there, the import path gets a different package, or two.
func (m localModule) watchPath(path string, dirs map[string]bool, files map[string]watchedFile) {
	rest := path
	if m.path != "" {
		var ok bool
		if rest, ok = strings.CutPrefix(path, m.path); !ok || rest != "" && rest[0] != '/' {
			return
		}
	}
	dir := m.dir
	for name := range strings.SplitSeq(strings.Trim(rest, "/"), "/") {
		dir = filepath.Join(dir, name)
		if _, known := dirs[dir]; known {
			continue
		}
		if f, known := files[dir]; known && f.Missing {
			return
		}
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			files[dir] = watchedFile{Missing: err != nil}
			return
		}
		dirs[dir] = false
	}
}

// localModules returns the modules whose files can change, and the files that tell which modules there are.
func (p *project) localModules() (modules []localModule, files []string, err error) {
	replaced := func(from string, replace []*modfile.Replace) {
		for _, r := range replace {
			if r.New.Version == "" {
				dir := filepath.FromSlash(r.New.Path)
				if !filepath.IsAbs(dir) {
					dir = filepath.Join(from, dir)
				}
				modules = append(modules, localModule{r.Old.Path, filepath.Clean(dir)})
				files = append(files, filepath.Join(dir, "go.mod"))
			}
		}
	}
	vendor := func(dir string) {
		dir = filepath.Join(dir, "vendor")
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			modules = append(modules, localModule{"", dir})
			files = append(files, filepath.Join(dir, "modules.txt"))
		} else {
			files = append(files, dir) // also an empty directory changes the list
		}
	}
	mains := []string{filepath.Dir(p.env["GOMOD"])}
	if path := p.env["GOWORK"]; path != "" && path != "off" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		work, err := modfile.ParseWork(path, data, nil)
		if err != nil {
			return nil, nil, err
		}
		dir := filepath.Dir(path)
		files = append(files, path, path+".sum")
		vendor(dir)
		replaced(dir, work.Replace)
		mains = nil
		for _, use := range work.Use {
			main := filepath.FromSlash(use.Path)
			if !filepath.IsAbs(main) {
				main = filepath.Join(dir, main)
			}
			mains = append(mains, filepath.Clean(main))
		}
	}
	for _, dir := range mains {
		path := filepath.Join(dir, "go.mod")
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		mod, err := modfile.Parse(path, data, nil)
		if err != nil {
			return nil, nil, err
		}
		if mod.Module == nil {
			return nil, nil, fmt.Errorf("%s has no module", path)
		}
		files = append(files, path, filepath.Join(dir, "go.sum"))
		modules = append(modules, localModule{mod.Module.Mod.Path, dir})
		vendor(dir)
		replaced(dir, mod.Replace)
	}
	return modules, files, nil
}

// add adds the packages to the list. In all, a package comes after those that it imports. It returns false if the list cannot have them.
func (l *packageList) add(roots, all []*packages.Package, tests bool) bool {
	sizes := types.SizesFor("gc", l.Arch)
	index := make(map[*packages.Package]int, len(all))
	for i, pkg := range all {
		index[pkg] = i
	}
	modules := make(map[string]int)
	isBroken := make([]bool, len(all)) // the package, or one that it imports, has an error
	for _, pkg := range all {
		if !reflect.DeepEqual(pkg.TypesSizes, sizes) {
			return false
		}
		p := listedPackage{
			ID: pkg.ID, Name: pkg.Name, PkgPath: pkg.PkgPath, Dir: pkg.Dir, Errors: pkg.Errors, Module: -1,
			GoFiles: baseNames(pkg.Dir, pkg.GoFiles), OtherFiles: baseNames(pkg.Dir, pkg.OtherFiles), IgnoredFiles: baseNames(pkg.Dir, pkg.IgnoredFiles),
			SameCompiled: slices.Equal(pkg.GoFiles, pkg.CompiledGoFiles),
		}
		if !p.SameCompiled {
			p.CompiledGoFiles = baseNames(pkg.Dir, pkg.CompiledGoFiles)
		}
		for _, path := range slices.Sorted(maps.Keys(pkg.Imports)) {
			p.ImportPaths = append(p.ImportPaths, path)
			p.Imports = append(p.Imports, index[pkg.Imports[path]])
		}
		if pkg.Module != nil {
			text, err := json.Marshal(pkg.Module)
			if err != nil {
				return false
			}
			i, ok := modules[string(text)]
			if !ok {
				i = len(l.Modules)
				modules[string(text)] = i
				l.Modules = append(l.Modules, pkg.Module)
			}
			p.Module = i
		}
		l.mark(&p, tests)
		// The packages that p imports come before p.
		isBroken[len(l.Packages)] = len(p.Errors) > 0 || slices.ContainsFunc(p.Imports, func(i int) bool { return isBroken[i] })
		p.NoCgo = isBroken[len(l.Packages)] && !slices.ContainsFunc(p.CompiledGoFiles, filepath.IsAbs)
		l.Packages = append(l.Packages, p)
	}
	for _, p := range l.Packages {
		for _, name := range p.GoFiles {
			if filepath.IsAbs(name) && !p.Ask { // the main package of a test
				l.Files[name] = watchedFile{IsMade: true}
			}
		}
	}
	for _, pkg := range roots {
		l.Roots = append(l.Roots, index[pkg])
	}
	return true
}

// mark sets the fields for ask.
func (l *packageList) mark(p *listedPackage, tests bool) {
	dir := l.Dirs[p.Dir]
	special, specialTest := false, false
	if dir != nil {
		for name, f := range dir.Files {
			if strings.HasSuffix(name, "_test.go") {
				specialTest = specialTest || f.Special && tests
			} else {
				special = special || f.Special
			}
		}
	}
	if dir != nil && p.ID == p.PkgPath && len(p.Errors) == 0 && len(p.GoFiles) > 0 {
		dir.Package = p.Name
	}
	fromC := p.PkgPath != "unsafe" && slices.ContainsFunc(p.GoFiles, func(name string) bool { return !p.SameCompiled && !slices.Contains(p.CompiledGoFiles, name) })
	p.Ask = len(p.Errors) > 0 || fromC || special || specialTest
	p.OwnErrors = dir == nil || dir.Fixed || special || specialTest
	if specialTest || len(p.Errors) > 0 && p.ID != p.PkgPath || len(p.Errors) > 0 && strings.HasSuffix(p.ID, ".test") {
		l.AskTests = tests
	}
}

// baseNames returns the paths, but only the base name for a file of the directory.
func baseNames(dir string, paths []string) []string {
	return mapped(paths, func(path string) string {
		if name := filepath.Base(path); dir != "" && filepath.Join(dir, name) == path {
			return name
		}
		return path
	})
}

func fullPaths(dir string, names []string) []string {
	return mapped(names, func(name string) string {
		if filepath.IsAbs(name) {
			return name
		}
		return filepath.Join(dir, name)
	})
}

func mapped(list []string, f func(string) string) []string {
	if list == nil {
		return nil
	}
	result := make([]string, len(list))
	for i, s := range list {
		result[i] = f(s)
	}
	return result
}

// packages returns the packages that the query names.
func (l *packageList) packages() []*packages.Package {
	sizes := types.SizesFor("gc", l.Arch)
	all := make([]*packages.Package, len(l.Packages))
	for i := range all {
		all[i] = new(packages.Package)
	}
	for i, p := range l.Packages {
		pkg := all[i]
		*pkg = packages.Package{
			ID: p.ID, Name: p.Name, PkgPath: p.PkgPath, Dir: p.Dir, Errors: p.Errors, TypesSizes: sizes,
			GoFiles: fullPaths(p.Dir, p.GoFiles), OtherFiles: fullPaths(p.Dir, p.OtherFiles), IgnoredFiles: fullPaths(p.Dir, p.IgnoredFiles),
			Imports: make(map[string]*packages.Package, len(p.Imports)),
		}
		if pkg.CompiledGoFiles = slices.Clone(pkg.GoFiles); !p.SameCompiled {
			pkg.CompiledGoFiles = fullPaths(p.Dir, p.CompiledGoFiles)
		}
		for j, path := range p.ImportPaths {
			pkg.Imports[path] = all[p.Imports[j]]
		}
		if p.Module >= 0 {
			pkg.Module = l.Modules[p.Module]
		}
	}
	roots := make([]*packages.Package, len(l.Roots))
	for i, index := range l.Roots {
		roots[i] = all[index]
	}
	return roots
}

// isCurrent reports whether the go command would make the same list now.
func (p *project) isCurrent(ctx context.Context, l *packageList) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	same := make(chan bool, 1)
	go func() { same <- p.ask(ctx, l) }()
	isSame, refreshed := l.refresh(p.query.tests, p.start)
	if !isSame || !<-same {
		return false
	}
	if refreshed {
		writeGob(p.path, listFileMagic, l)
	}
	return true
}

// refresh reports whether all that the list watches is the same. If the stamp of a directory or of a file changed, but not
// what matters in it, refresh gives it the new stamp, and refreshed is true.
func (l *packageList) refresh(tests bool, start time.Time) (same, refreshed bool) {
	type item struct {
		dir  string
		name string // "" for the directory itself
	}
	var items []item
	for path, d := range l.Dirs {
		items = append(items, item{path, ""})
		for name := range d.Files {
			items = append(items, item{path, name})
		}
	}
	for path := range l.Files {
		items = append(items, item{"", path})
	}
	stamps := make([]fileStamp, len(items)) // the new stamps, if there are
	added := make([][]string, len(items))
	newTests := make([][]string, len(items)) // the names of new test files that do not matter
	gone := make([]bool, len(items))
	var changed atomic.Bool
	eachParallel(len(items), fileWorkers, func(i int) {
		if changed.Load() {
			return
		}
		at := items[i]
		info, err := os.Stat(filepath.Join(at.dir, at.name))
		if at.name == "" {
			d := l.Dirs[at.dir]
			switch {
			case err != nil:
				if d.Fixed || !d.IsTree || len(d.Files) > 0 {
					changed.Store(true)
				}
			case !d.Fixed && isLink(at.dir) != d.IsLink:
				changed.Store(true)
			case stampOf(info) == d.Stamp:
			case d.Fixed:
				changed.Store(true)
			default:
				files, dirs, err := readNames(at.dir)
				info, statErr := os.Stat(at.dir)
				if err != nil || statErr != nil {
					changed.Store(true)
					return
				}
				for _, name := range files {
					if _, ok := d.Files[name]; !ok {
						f, err := readWatched(filepath.Join(at.dir, name), tests)
						if err != nil || d.Package == "" || f.Sum != plainTest(d.Package) {
							changed.Store(true)
							return
						}
						newTests[i] = append(newTests[i], name)
					}
				}
				stamps[i] = stampOf(info)
				for _, name := range dirs {
					if path := filepath.Join(at.dir, name); d.IsTree && l.Dirs[path] == nil {
						added[i] = append(added[i], path)
					}
				}
			}
			return
		}
		old := l.Files[at.name]
		if at.dir != "" {
			d := l.Dirs[at.dir]
			old = d.Files[at.name]
			if errors.Is(err, fs.ErrNotExist) && d.Package != "" && old.Sum == plainTest(d.Package) {
				gone[i] = true
				return
			}
		}
		if (err != nil) != old.Missing {
			changed.Store(true)
		} else if old.IsMade {
			return
		} else if err == nil && stampOf(info) != old.Stamp {
			f, err := readWatched(filepath.Join(at.dir, at.name), tests)
			if err != nil || f.Missing || f.Sum != old.Sum {
				changed.Store(true)
			}
			stamps[i] = f.Stamp
		}
	})
	if changed.Load() {
		return false, false
	}

	// A new directory without files for the go command is not a change.
	fresh := &packageList{Dirs: make(map[string]*watchedDir)}
	dirs := make(map[string]bool)
	for _, paths := range added {
		for _, path := range paths {
			dirs[path] = true
		}
	}
	if !fresh.watch(dirs, nil, tests, start) {
		return false, false
	}
	for path, d := range fresh.Dirs {
		if len(d.Files) > 0 {
			return false, false
		}
		l.Dirs[path] = d
		refreshed = true
	}
	for i, at := range items {
		if gone[i] {
			delete(l.Dirs[at.dir].Files, at.name)
			refreshed = true
			continue
		}
		for _, name := range newTests[i] {
			// Without a stamp, the next run reads the file again.
			l.Dirs[at.dir].Files[name] = watchedFile{Sum: plainTest(l.Dirs[at.dir].Package)}
			refreshed = true
		}
		if !stamps[i].isGood(start) {
			continue // also if it did not change
		}
		refreshed = true
		if at.name == "" {
			l.Dirs[at.dir].Stamp = stamps[i]
		} else if at.dir == "" {
			f := l.Files[at.name]
			f.Stamp = stamps[i]
			l.Files[at.name] = f
		} else {
			f := l.Dirs[at.dir].Files[at.name]
			f.Stamp = stamps[i]
			l.Dirs[at.dir].Files[at.name] = f
		}
	}
	return true, refreshed
}

// ask asks the go command again about the packages for which it uses more than the watched files, and reports whether the
// answer is that of the list. An error can go away when the user installs a C library, or when a module becomes available.
// For a package with C code, the go command runs cgo with the C compiler, and gives the files that cgo made. A test with
// go:embed needs other files to exist.
func (p *project) ask(ctx context.Context, l *packageList) bool {
	q := listQuery{dir: p.query.dir, tests: l.AskTests, tags: p.query.tags}
	for _, pkg := range l.Packages {
		if pkg.Ask {
			path := pkg.PkgPath
			if _, test, ok := strings.Cut(pkg.ID, " ["); ok {
				path = strings.TrimSuffix(test, "]")
			}
			if p.query.tests {
				path = strings.TrimSuffix(path, ".test")
			}
			q.patterns = append(q.patterns, path)
		}
	}
	if len(q.patterns) == 0 {
		return true
	}
	slices.Sort(q.patterns)
	q.patterns = slices.Compact(q.patterns)
	pkgs, err := q.load(ctx, askMode)
	if err != nil {
		return false
	}
	answers := make(map[string]*packages.Package, len(pkgs))
	for _, pkg := range pkgs {
		answers[pkg.ID] = pkg
	}
	messages := func(errs []packages.Error) []string {
		var msgs []string
		for _, e := range errs {
			msgs = append(msgs, e.Msg) // the position is that of an import, which the question does not have
		}
		return msgs
	}
	for _, pkg := range l.Packages {
		if !pkg.Ask {
			continue
		}
		a := answers[pkg.ID]
		if a == nil && !l.AskTests && pkg.ID != pkg.PkgPath {
			a = answers[pkg.PkgPath] // the variant for a test, without an error
		}
		if a == nil {
			return false
		}
		files := pkg.CompiledGoFiles
		if pkg.SameCompiled {
			files = pkg.GoFiles
		}
		// The loader can add the file with the error. The question is without the imports, so cgo runs for it.
		ignoreFiles := len(pkg.Errors) > 0 || pkg.NoCgo
		if ignoreFiles {
			files = nil
		}
		sameErrors := slices.Equal(messages(a.Errors), messages(pkg.Errors)) || len(a.Errors) == 0 && !pkg.OwnErrors
		// A variant for a test has more files, but cgo makes the same ones for it.
		made := baseNames(pkg.Dir, a.CompiledGoFiles)
		isMissing := func(name string) bool { return filepath.IsAbs(name) && !slices.Contains(made, name) }
		if !sameErrors || a.ID == pkg.ID && !ignoreFiles && !slices.Equal(made, files) || slices.ContainsFunc(files, isMissing) {
			return false
		}
	}
	return true
}
