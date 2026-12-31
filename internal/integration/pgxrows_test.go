package integration

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestRowsOfTransaction checks loops over the rows of a transaction. After a failure of Next, a Commit or Exec of the same transaction
// usually gives an error. The finding is then no proof if the code examines this error after the loop, also in a caller.
func TestRowsOfTransaction(t *testing.T) {
	t.Parallel()
	loop := func(name, inLoop, after string) string {
		return `
func ` + name + `(ctx context.Context, tx, other pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, "SELECT id FROM spaces")
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		` + inLoop + `
		ids = append(ids, id)
	}
	` + after + `
	return ids, nil
}
`
	}
	dir := clitest.WriteModule(t, map[string]string{
		"go.mod":     "module demo\n\ngo 1.24\n\nrequire github.com/jackc/pgx/v5 v5.0.0\n\nreplace github.com/jackc/pgx/v5 => ./pgx\n",
		"pgx/go.mod": "module github.com/jackc/pgx/v5\n\ngo 1.24\n",
		"pgx/pgx.go": `package pgx

import "context"

type Rows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close()
}

type Tx interface {
	Query(ctx context.Context, query string, args ...any) (Rows, error)
	Exec(ctx context.Context, query string, args ...any) (int, error)
	Commit(ctx context.Context) error
}
`,
		"demo.go": `package demo

import (
	"context"

	"github.com/jackc/pgx/v5"
)
` + loop("Commit", "", "if err := tx.Commit(ctx); err != nil { return nil, err }") +
			loop("Exec", "", `if _, err := tx.Exec(ctx, "DELETE FROM spaces WHERE id = ANY($1)", ids); err != nil { return nil, err }`) +
			loop("NoCommit", "", "") +
			loop("InLoop", `if _, err := tx.Exec(ctx, "DELETE FROM spaces WHERE id = $1", id); err != nil { return nil, err }`, "") +
			loop("Ignored", "", "tx.Commit(ctx)") +
			loop("Other", "", "if err := other.Commit(ctx); err != nil { return nil, err }") +
			loop("forCommit", "", "") + loop("forNothing", "", "") + `
func Caller(ctx context.Context, tx pgx.Tx) ([]string, error) {
	ids, err := forCommit(ctx, tx, nil)
	if err != nil {
		return nil, err
	}
	return ids, tx.Commit(ctx)
}

func Reader(ctx context.Context, tx pgx.Tx) ([]string, error) {
	return forNothing(ctx, tx, nil)
}
`,
		"sql.go": `package demo

import "database/sql"

func Deferred(db *sql.DB) (names []string, err error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() {
		if err == nil {
			err = tx.Commit()
		}
	}()
	return readNames(tx)
}

func readNames(tx *sql.Tx) ([]string, error) {
	rows, err := tx.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}

func ReadOnly(db *sql.DB) ([]string, error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}
`,
	})
	want := map[string]string{
		"Commit": report.ConfidenceLikely, "Exec": report.ConfidenceLikely,
		"NoCommit": report.ConfidenceProven, "InLoop": report.ConfidenceProven, "Ignored": report.ConfidenceProven, "Other": report.ConfidenceProven,
		"forCommit": report.ConfidenceLikely, "forNothing": report.ConfidenceProven,
		"readNames": report.ConfidenceLikely, "ReadOnly": report.ConfidenceProven,
	}
	for _, f := range clitest.JSONReportIn(t, dir, "--enable="+report.RuleIterationError, ".").Findings {
		if f.Confidence != want[f.Symbol] {
			t.Errorf("%s: %s %q, want %s", f.Symbol, f.Confidence, f.Assumptions, want[f.Symbol])
		}
		delete(want, f.Symbol)
	}
	if len(want) > 0 {
		t.Errorf("no finding for %v", want)
	}
}
