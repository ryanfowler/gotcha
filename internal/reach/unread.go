package reach

import (
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// Default limits for Unread.find. Above either limit, gotcha keeps the finding instead of scanning a very large tree.
const (
	defaultMaxUnreadFiles   = 4000
	defaultMaxUnreadEntries = 50000
)

// Unread finds the names in the files of the program that the analysis did not read: those of other systems, build tags, and modules, those
// with cgo or assembly, and those of packages with errors or that the user did not select. Code there can call each function whose name it has.
type Unread struct {
	Root       string            // the directory of the program
	Read       map[string]string // the package of each file that has a summary
	Tests      bool              // the calls in tests count
	MaxFiles   int               // limit of unread source files; 0 uses defaultMaxUnreadFiles
	MaxEntries int               // limit of walked directory entries; 0 uses defaultMaxUnreadEntries

	once      sync.Once
	found     map[string]bool // the names. One that is not exported has its package before it, because only this package can use it
	linked    map[string]bool // the names in files that can use a function without an import of its package
	imports   map[string]bool // the packages of the files, and those that they import
	exposing  map[string]bool // the names in files from which reflection can get a value; see exposes
	tooMany   bool
	filesRead int
	entries   int
}

// For returns u, but only the files of the packages in p are read. p does not have the packages with errors.
func (u *Unread) For(p *Program) *Unread {
	read := maps.Clone(u.Read)
	maps.DeleteFunc(read, func(_, pkg string) bool { return !p.pkgs[pkg] })
	if len(read) == len(u.Read) {
		return u // with the names that it already found
	}
	return &Unread{Root: u.Root, Read: read, Tests: u.Tests, MaxFiles: u.MaxFiles, MaxEntries: u.MaxEntries}
}

// names reports whether an unread file has the name of the function or the type id; see claim.FuncID.
func (u *Unread) names(id string) bool {
	if u == nil {
		return false
	}
	u.once.Do(u.find)
	name := lastName(id)
	return u.tooMany || u.linked[name] || u.found[name] || u.found[packageOfFunc(id)+"."+name]
}

// uses is names for a file that can also use the package of id, which p has. Without an import, the name is that of a different function, or
// of a method that the file calls through an interface.
func (u *Unread) uses(p *Program, id string) bool {
	if !u.names(id) {
		return false
	}
	name := lastName(id)
	return u.tooMany || u.linked[name] || !token.IsExported(name) || p.needsUnread(packageOfFunc(id))
}

// reflecting holds the packages of the standard library that call the methods of a value by name.
var reflecting = []string{"html/template", "net/rpc", "reflect", "text/template"}

// exposes is names for a file from which reflection can get a value: the file imports one of the packages in reflecting, or other modules can
// import its package.
func (u *Unread) exposes(id string) bool {
	return u.names(id) && (u.tooMany || u.exposing[lastName(id)] || u.exposing[packageOfFunc(id)+"."+lastName(id)])
}

// lastName returns the name of the function or the type id without its package, its receiver, and its type arguments.
func lastName(id string) string {
	if !strings.HasPrefix(id, "(") {
		id, _, _ = strings.Cut(id, "[") // the type arguments
	}
	return id[strings.LastIndex(id, ".")+1:]
}

func (u *Unread) find() {
	u.found, u.linked, u.imports, u.exposing = make(map[string]bool), make(map[string]bool), make(map[string]bool), make(map[string]bool)
	maxFiles, maxEntries := u.MaxFiles, u.MaxEntries
	if maxFiles <= 0 {
		maxFiles = defaultMaxUnreadFiles
	}
	if maxEntries <= 0 {
		maxEntries = defaultMaxUnreadEntries
	}
	packages := make(map[string]string) // by directory
	for path, pkg := range u.Read {
		packages[filepath.Dir(path)] = packageOfFunc(strings.TrimSuffix(pkg, "_test"))
	}
	var links, files []string
	visit := func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if u.entries++; u.entries > maxEntries {
			u.tooMany = true
			return fs.SkipAll
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			links = append(links, path)
		}
		if name := entry.Name(); entry.IsDir() && (name == ".git" || name == "vendor" || name == "node_modules") {
			return filepath.SkipDir
		}
		isTest := strings.HasSuffix(path, "_test.go") // a summary does not have the names in tests
		if ext := filepath.Ext(path); ext != ".go" && ext != ".s" || !isTest && u.Read[path] != "" || isTest && !u.Tests {
			return nil
		}
		if len(files) >= maxFiles {
			u.tooMany = true
			return fs.SkipAll
		}
		files = append(files, path)
		return nil
	}
	// The separator at the end makes WalkDir follow a link to a directory. gotcha does not follow a link that it finds behind a link.
	const separator = string(filepath.Separator)
	filepath.WalkDir(u.Root+separator, visit)
	for _, link := range links {
		if u.tooMany {
			break
		}
		filepath.WalkDir(link+separator, visit)
	}
	if u.tooMany {
		return
	}
	for _, path := range files {
		u.filesRead++
		data, _ := os.ReadFile(path)
		code := string(data)
		pkg := packages[filepath.Dir(path)] // "" if no file of the package has a summary
		u.imports[pkg] = true
		inModule, _ := filepath.Rel(u.Root, path)
		exposing := !slices.Contains(strings.Split(inModule, separator), "internal")
		if file, _ := parser.ParseFile(token.NewFileSet(), path, data, parser.ImportsOnly); file != nil {
			exposing = exposing && file.Name.Name != "main"
			for _, spec := range file.Imports {
				imported, _ := strconv.Unquote(spec.Path.Value)
				u.imports[imported] = true
				exposing = exposing || slices.Contains(reflecting, imported)
			}
		}
		names := u.found
		usesAll := !strings.HasSuffix(path, ".go") || strings.Contains(code, "//go:linkname") // also names of other packages
		if usesAll {
			names = u.linked
		}
		for word := range strings.FieldsFuncSeq(code, func(r rune) bool { return r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			if !usesAll && !token.IsExported(word) {
				if pkg == "" {
					continue
				}
				word = pkg + "." + word
			}
			names[word] = true
			if exposing {
				u.exposing[word] = true
			}
		}
	}
}
