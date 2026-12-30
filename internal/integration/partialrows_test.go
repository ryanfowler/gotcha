package integration

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
)

// partialRows has functions that lose the error of the connection. The comment tells the confidence of the finding.
const partialRows = `package demo

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"time"
)

type Store struct {
	db    *sql.DB
	names []string
	byID  map[int]string
	last  time.Time
	mark  func(string)
}

func (s *Store) rows() *sql.Rows {
	rows, err := s.db.Query("SELECT id, name, at FROM users")
	if err != nil {
		panic(err)
	}
	return rows
}

func (s *Store) List() (names []string) { // proven
	rows := s.rows()
	defer rows.Close()
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			names = append(names, name)
		}
	}
	return names
}

func (s *Store) Has(wanted string) bool { // proven
	rows := s.rows()
	defer rows.Close()
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil && name == wanted {
			return true
		}
	}
	return false
}

func (s *Store) ServeHTTP(w http.ResponseWriter, r *http.Request) { // proven
	rows := s.rows()
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var name string
		if rows.Scan(&name) != nil {
			http.Error(w, "scan failed", http.StatusInternalServerError)
			return
		}
		names = append(names, name)
	}
	reply(w, names)
}

func reply(w http.ResponseWriter, v any) { json.NewEncoder(w).Encode(v) }

func (s *Store) Reload() error { // proven
	rows := s.rows()
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		names = append(names, name)
	}
	s.names = names
	return nil
}

func (s *Store) Fill() error { // proven
	rows := s.rows()
	defer rows.Close()
	for rows.Next() {
		var id int
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		s.byID[id] = name
	}
	return nil
}

// The next call continues after the last row.
func (s *Store) Poll() error { // likely
	rows := s.rows()
	defer rows.Close()
	for rows.Next() {
		var name string
		var at time.Time
		if err := rows.Scan(&name, &at); err != nil {
			return err
		}
		s.mark(name)
		s.last = at
	}
	return nil
}

// The next call marks the other rows.
func (s *Store) MarkAll() { // likely
	rows := s.rows()
	defer rows.Close()
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			s.db.Exec("UPDATE users SET marked = 1 WHERE name = ?", name)
		}
	}
}

type options struct{ mode int }

// A run gets to the loop only if other code changes the mode at this time.
func (s *Store) ListInMode(o *options) (names []string) { // likely
	if o.mode == 1 {
		if o.mode == 2 {
			rows := s.rows()
			defer rows.Close()
			for rows.Next() {
				var name string
				if rows.Scan(&name) == nil {
					names = append(names, name)
				}
			}
		}
	}
	return names
}

func (s *Store) ListBoth() []string { return append(s.ListInMode(&options{1}), s.ListInMode(&options{2})...) }
`

// TestPartialRows checks when a part of the rows is surely a wrong result.
func TestPartialRows(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{"demo.go": partialRows})
	got := make(map[string]string)
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=unchecked-iteration-error", ".").Findings {
		got[f.Struct[strings.LastIndex(f.Struct, ".")+1:]] = f.Confidence
	}
	for line := range strings.Lines(partialRows) {
		decl, want, ok := strings.Cut(line, " // ")
		if !ok {
			continue
		}
		_, name, _ := strings.Cut(decl, ") ")
		name, _, _ = strings.Cut(name, "(")
		if got[name] != strings.TrimSpace(want) {
			t.Errorf("%s: the confidence is %q, want %q", name, got[name], strings.TrimSpace(want))
		}
	}
}
