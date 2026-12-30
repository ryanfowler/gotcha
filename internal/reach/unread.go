package reach

import (
	"bytes"
	"context"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// maxUnreadFiles limits how many unread files Unread walks in one module. Above this limit,
// gotcha keeps the finding instead of scanning a very large tree.
const maxUnreadFiles = 4000

var linknameTag = []byte("//go:linkname")

// Unread finds names in the files of the program that the analysis did not read: those of other systems, build tags, and modules, those
// with cgo or assembly, and those of packages that the user did not select. Code there can call each function whose name it has.
type Unread struct {
	Root  string            // the directory of the program
	Read  map[string]string // the package of each file that has a summary
	Tests bool              // the calls in tests count
	Ctx   context.Context   // stops the scan when cancelled; can be nil

	filesRead atomic.Int64
	pkgOnce   sync.Once
	packages  map[string]string // directory -> package path
	walkOnce  sync.Once
	files     []string
	overflow  bool
}

// FilesRead returns the number of unread files that Unread read.
func (u *Unread) FilesRead() int64 { return u.filesRead.Load() }

type unreadTarget struct {
	pkg      string
	name     string
	exported bool
}

func makeUnreadTarget(id string) unreadTarget {
	pkg := packageOfFunc(id)
	if !strings.HasPrefix(id, "(") {
		id, _, _ = strings.Cut(id, "[") // the type arguments
	}
	name := id[strings.LastIndex(id, ".")+1:]
	return unreadTarget{pkg: pkg, name: name, exported: token.IsExported(name)}
}

func (u *Unread) cancelled() bool { return u.Ctx != nil && u.Ctx.Err() != nil }

func (u *Unread) isUnreadFile(path string) bool {
	isTest := strings.HasSuffix(path, "_test.go") // a summary does not have the names in tests
	ext := filepath.Ext(path)
	return (ext == ".go" || ext == ".s") && (isTest && u.Tests || !isTest && u.Read[path] == "")
}

// hasAny reports whether any unread file contains one of targets, or whether the scan stopped
// early because of maxUnreadFiles or cancellation.
func (u *Unread) hasAny(targets []unreadTarget) bool {
	if u == nil || len(targets) == 0 {
		return false
	}
	if u.cancelled() {
		return true
	}
	u.pkgOnce.Do(func() {
		u.packages = make(map[string]string)
		for path, pkg := range u.Read {
			u.packages[filepath.Dir(path)] = packageOfFunc(strings.TrimSuffix(pkg, "_test"))
		}
	})
	words := make([][]byte, len(targets))
	for i, t := range targets {
		words[i] = []byte(t.name)
	}
	// Search near first: unread files in the directories of the target packages.
	checked := make(map[string]bool)
	for dir, pkg := range u.packages {
		want := false
		for _, t := range targets {
			if pkg == t.pkg {
				want = true
				break
			}
		}
		if !want {
			continue
		}
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			path := filepath.Join(dir, entry.Name())
			if entry.IsDir() || !u.isUnreadFile(path) {
				continue
			}
			checked[path] = true
			if u.fileMatches(path, pkg, targets, words) {
				return true
			}
		}
	}
	u.walkOnce.Do(u.collectFiles)
	if u.overflow || u.cancelled() || len(u.files) == 0 {
		return u.overflow || u.cancelled()
	}
	var next atomic.Int64
	var found atomic.Bool
	var wg sync.WaitGroup
	for range min(max(runtime.GOMAXPROCS(0), 1), 8, len(u.files)) {
		wg.Go(func() {
			for !found.Load() && !u.cancelled() {
				i := int(next.Add(1) - 1)
				if i >= len(u.files) {
					return
				}
				if path := u.files[i]; !checked[path] && u.fileMatches(path, u.packages[filepath.Dir(path)], targets, words) {
					found.Store(true)
					return
				}
			}
		})
	}
	wg.Wait()
	return found.Load() || u.cancelled()
}

func (u *Unread) collectFiles() {
	var links []string
	walk := func(root string) {
		cleanRoot := filepath.Clean(root)
		filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if u.cancelled() {
				u.overflow = true
				return fs.SkipAll
			}
			if err != nil {
				return nil
			}
			if entry.Type()&fs.ModeSymlink != 0 {
				links = append(links, path)
				return nil
			}
			if entry.IsDir() && filepath.Clean(path) != cleanRoot {
				name := entry.Name()
				if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "vendor" || name == "node_modules" || name == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !entry.IsDir() && u.isUnreadFile(path) {
				if len(u.files) >= maxUnreadFiles {
					u.overflow = true
					return fs.SkipAll
				}
				u.files = append(u.files, path)
			}
			return nil
		})
	}
	// The separator at the end makes WalkDir follow a link to a directory. gotcha does not follow a link that it finds behind a link.
	const separator = string(filepath.Separator)
	walk(u.Root + separator)
	for _, link := range links {
		if u.overflow {
			break
		}
		walk(link + separator)
	}
}

func (u *Unread) fileMatches(path, pkg string, targets []unreadTarget, words [][]byte) bool {
	u.filesRead.Add(1)
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	usesAll := !strings.HasSuffix(path, ".go") || bytes.Contains(data, linknameTag)
	for i, t := range targets {
		if (t.exported || usesAll || pkg == t.pkg) && hasWord(data, words[i]) {
			return true
		}
	}
	return false
}

// hasWord reports whether word appears in data as a complete identifier.
func hasWord(data, word []byte) bool {
	for i := 0; i < len(data); {
		at := bytes.Index(data[i:], word)
		if at < 0 {
			return false
		}
		start, end := i+at, i+at+len(word)
		if !isIdent(data, start, true) && !isIdent(data, end, false) {
			return true
		}
		i = start + 1
	}
	return false
}

func isIdent(data []byte, pos int, before bool) bool {
	var r rune
	if before {
		if pos == 0 {
			return false
		}
		r, _ = utf8.DecodeLastRune(data[:pos])
	} else {
		if pos >= len(data) {
			return false
		}
		r, _ = utf8.DecodeRune(data[pos:])
	}
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}
