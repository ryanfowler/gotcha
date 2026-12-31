package reach

import (
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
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
	if u.tooMany {
		return true
	}
	pkg := packageOfFunc(id)
	if !strings.HasPrefix(id, "(") {
		id, _, _ = strings.Cut(id, "[") // the type arguments
	}
	name := id[strings.LastIndex(id, ".")+1:]
	return u.found[name] || u.found[pkg+"."+name]
}

func (u *Unread) find() {
	u.found = make(map[string]bool)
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
		pkg := packages[filepath.Dir(path)]                                                   // "" if no file of the package has a summary
		usesAll := !strings.HasSuffix(path, ".go") || strings.Contains(code, "//go:linkname") // also names of other packages
		for word := range strings.FieldsFuncSeq(code, func(r rune) bool { return r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			if !usesAll && !token.IsExported(word) {
				if pkg == "" {
					continue
				}
				word = pkg + "." + word
			}
			u.found[word] = true
		}
	}
}
