package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestSQLParameter(t *testing.T) {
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
	analyzertest.Run(t, dir, diagOnly(a), "p")
}
