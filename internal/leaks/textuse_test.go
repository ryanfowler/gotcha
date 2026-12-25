package leaks_test

import (
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestTextUseInSQL(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"store/store.go": `package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type Users interface {
	Find(name string) error
	Get(name string) error
}

type users struct{ db *sql.DB }

func New(db *sql.DB) Users { return &users{db} }

func (u *users) Find(name string) error {
	_, err := u.db.Query("SELECT id FROM users WHERE name = '" + name + "'")
	return err
}

func (u *users) Get(name string) error {
	_, err := u.db.Query("SELECT id FROM users WHERE name = ?", name)
	return err
}

type Mixed interface {
	Two(a, b, c string) error
}

type firstMixed struct{ db *sql.DB }

func (m firstMixed) Two(a, b, c string) error {
	_, err := m.db.Query("SELECT id FROM users WHERE c = '" + c + "' AND a = '" + a + "' AND b = ?", b)
	return err
}

type otherMixed struct{ db *sql.DB }

func (m *otherMixed) Two(a, b, c string) error {
	_, err := m.db.Query("SELECT id FROM users WHERE c = '" + c + "' AND b = '" + b + "' AND a = ?", a)
	return err
}

func FindWith(users Users, name string) error { return users.Find(name) }

type Store struct{ db *sql.DB }

// List is before order, which it needs.
func (s *Store) List(limit int, column string) error { return s.order(column) }

func (s *Store) order(column string) error {
	_, err := s.db.Query(fmt.Sprintf("SELECT id FROM users ORDER BY %s", column))
	return err
}

func (s *Store) Search(name string) error {
	query := "SELECT id FROM users"
	if name != "" {
		query += " WHERE name = '" + name + "'"
	}
	_, err := s.db.Query(query)
	return err
}

func (s *Store) Checked(column string) error {
	if column != "id" && column != "name" {
		return errors.New("unknown column")
	}
	return s.order(column)
}

func (s *Store) Number(id string) error {
	n, err := strconv.Atoi(id)
	if err != nil {
		return err
	}
	_, err = s.db.Query(fmt.Sprintf("SELECT name FROM users WHERE id = %d", n))
	return err
}

func (s *Store) Quoted(name string) error { return s.order(quote(name)) }

func quote(name string) string { return "'" + strings.ReplaceAll(name, "'", "''") + "'" }

func Delete[T any](db *sql.DB, id string, value T) error {
	_, err := db.Exec("DELETE FROM users WHERE id = " + id)
	return err
}
`,
		"p/p.go": `package p

import (
	"database/sql"
	"net/http"
	"regexp"

	"store"
)

func Bad(users store.Users, mixed store.Mixed, s *store.Store, db *sql.DB, r *http.Request) {
	users.Find(r.FormValue("name"))        // want "Find puts the text that FormValue gives into the statement at store.go:21"
	s.List(10, r.FormValue("order"))       // want "List puts the text that FormValue gives into the statement at store.go:56"
	s.Search("a" + r.FormValue("search"))  // want "Search puts the text that FormValue gives into the statement at store.go:65"
	store.Delete(db, r.FormValue("id"), 1) // want "Delete puts the text that FormValue gives into the statement at store.go:90"

	store.FindWith(users, r.FormValue("with")) // want "FindWith puts the text that FormValue gives"
	mixed.Two("a", "b", r.FormValue("c"))      // want "Two puts the text that FormValue gives"

	order := r.FormValue("column")
	if order == "" {
		order = "id"
	}
	s.List(10, order) // want "List puts the text that FormValue gives into the statement at store.go:56"
}

func Good(users store.Users, mixed store.Mixed, s *store.Store, r *http.Request) {
	users.Get(r.FormValue("name"))
	s.Checked(r.FormValue("checked"))
	s.Number(r.FormValue("number"))
	mixed.Two(r.FormValue("a"), r.FormValue("b"), "c")
	s.Quoted(r.FormValue("quoted"))
	s.List(10, "id")

	name := r.FormValue("safe")
	if !regexp.MustCompile("^[a-z]+$").MatchString(name) {
		return
	}
	s.Search(name)

	direction := r.FormValue("direction")
	if direction != "desc" {
		direction = "asc"
	}
	s.List(10, direction)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleRequestInSQL: true}})
	analyzertest.Run(t, dir, a, "p")
}

func TestTextUseInPath(t *testing.T) {
	t.Parallel()
	runTextUse(t, report.RuleRequestInPath, `package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

type Files struct{ dir string }

func (f *Files) Open(name string) (io.ReadCloser, error) { return os.Open(filepath.Join(f.dir, name)) }

func (f *Files) Remove(name string) error {
	if !filepath.IsLocal(name) {
		return errors.New("wrong name")
	}
	return os.Remove(filepath.Join(f.dir, name))
}

func (f *Files) Base(name string) error { return os.Remove(filepath.Join(f.dir, filepath.Base(name))) }

// Copy opens the file with the name, and compares the user.
func (f *Files) Copy(name, user string) error {
	if user != "root" {
		return errors.New("wrong user")
	}
	return os.Remove(filepath.Join(f.dir, name))
}

func (f *Files) Two(other, name string) error { return os.Remove(filepath.Join(f.dir, name)) }

func Any(path string) error { return os.Remove(path) }

func In(dir, name string) error { return os.Remove(filepath.Join(dir, name)) }
`, `package p

import (
	"net/http"
	"path/filepath"

	"store"
)

func Bad(files *store.Files, r *http.Request) {
	files.Open(r.FormValue("name"))                 // want "Open puts the text that FormValue gives into the path at store.go:12"
	files.Open(r.FormValue("report") + ".json")     // want "Open puts the text that FormValue gives into the path"
	(*store.Files).Two(files, "", r.FormValue("two")) // want "Two puts the text that FormValue gives into the path"
	store.In("/srv/files", r.FormValue("file"))     // want "In puts the text that FormValue gives into the path"
}

func Good(files *store.Files, r *http.Request) {
	files.Open("a.json")
	files.Remove(r.FormValue("a"))
	files.Base(r.FormValue("b"))
	(*store.Files).Two(files, r.FormValue("other"), "a.json")
	files.Open(filepath.Join("/", r.FormValue("root")))
	path := r.FormValue("path")
	store.In(path, path)
	user := r.FormValue("user")
	if files.Copy("a.json", user) == nil {
		files.Open(user)
	}
	store.Any(r.FormValue("c")) // the client can select each file, possibly on purpose
	store.In(r.FormValue("dir"), r.FormValue("d"))
	store.In(r.FormValue("dir2"), "a.json")
}
`)
}

func TestTextUseInCommand(t *testing.T) {
	t.Parallel()
	runTextUse(t, report.RuleRequestInCommand, `package run

import "os/exec"

func Shell(command string) error { return exec.Command("sh", "-c", command).Run() }

func Ping(host string) error { return Shell("ping -c 1 " + host) }

func Two(first, second string) {
	Shell(first)
	Shell(second)
}

func WithPrefix(prefix, command string) error { return Shell(prefix + " " + command) }

func Extract(dir, name string) error { return Shell("tar -C " + dir + " -xf " + name) }

func Direct(host string) error { return exec.Command("ping", "-c", "1", host).Run() }
`, `package p

import (
	"net/http"

	"run"
)

func Bad(r *http.Request) {
	run.Ping(r.FormValue("host"))                      // want "Ping puts the text that FormValue gives into the command for a shell at run.go:5"
	run.Two("ls", "cat "+r.FormValue("two"))           // want "Two puts the text that FormValue gives"
	run.Extract("/srv", r.FormValue("archive"))        // want "Extract puts the text that FormValue gives"
	run.Shell("tar xf " + r.FormValue("file"))         // want "Shell puts the text that FormValue gives into the command for a shell at run.go:5"
}

func Good(r *http.Request) {
	run.Direct(r.FormValue("a"))
	run.Shell(r.FormValue("b")) // a web shell
	run.Shell("cd /tmp && " + r.FormValue("c"))
	run.Shell("ls")
	run.Two("ls", r.FormValue("d"))
	run.WithPrefix("sudo", r.FormValue("e"))
	run.WithPrefix("cd /tmp &&", r.FormValue("f"))
}
`)
}

// runTextUse checks the package p, which uses a package with the code in library.
func runTextUse(t *testing.T, rule, library, code string) {
	t.Helper()
	first, _, _ := strings.Cut(library, "\n")
	name := strings.TrimPrefix(first, "package ")
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{name + "/" + name + ".go": library, "p/p.go": code})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{rule: true}}), "p")
}
