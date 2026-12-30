package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestAbortedTransaction checks loops over the rows of a pgx transaction. After an error of Next, Commit also gives an error.
func TestAbortedTransaction(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleIterationError, map[string]string{
		"github.com/jackc/pgx/v5/pgx.go": `package pgx

import "context"

type Row interface{ Scan(dest ...any) error }

type Rows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close()
}

type Tx interface {
	Query(ctx context.Context, query string, args ...any) (Rows, error)
	Exec(ctx context.Context, query string, args ...any) error
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}
`,
		"p/p.go": `package p

import (
	"context"

	"github.com/jackc/pgx/v5"
)

func Good(ctx context.Context, tx pgx.Tx, user string) ([]string, error) {
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, "SELECT id FROM spaces WHERE owner=$1", user)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) > 0 {
		if err := tx.Exec(ctx, "DELETE FROM spaces WHERE id = ANY($1)", ids); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return ids, nil
}

func GoodDirect(ctx context.Context, tx pgx.Tx, ids map[string]bool) error {
	rows, err := tx.Query(ctx, "SELECT id FROM spaces")
	if err != nil {
		return err
	}
	last := ""
	for rows.Next() {
		if err := rows.Scan(&last); err != nil {
			return err
		}
	}
	if err := tx.Exec(ctx, "DELETE FROM spaces WHERE id=$1", last); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func BadNoCommit(ctx context.Context, tx pgx.Tx) (ids []string, err error) {
	rows, err := tx.Query(ctx, "SELECT id FROM spaces")
	if err != nil {
		return nil, err
	}
	for rows.Next() { // want "Next also gives false"
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return ids, nil
	}
	return ids, tx.Commit(ctx)
}

func BadCommit(ctx context.Context, tx pgx.Tx) (n int, err error) {
	rows, err := tx.Query(ctx, "SELECT id FROM spaces")
	if err != nil {
		return 0, err
	}
	for rows.Next() { // want "Next also gives false"
		n++
	}
	tx.Commit(ctx)
	return n, nil
}

// BadScan continues after a value that does not fit. Next then gives false, and Commit succeeds.
func BadScan(ctx context.Context, tx pgx.Tx) (ids []string, err error) {
	rows, err := tx.Query(ctx, "SELECT id FROM spaces")
	if err != nil {
		return nil, err
	}
	for rows.Next() { // want "Next also gives false"
		var id string
		if err := rows.Scan(&id); err != nil {
			continue
		}
		ids = append(ids, id)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return ids, nil
}

func scan(row pgx.Row) (id string) { row.Scan(&id); return id }

func BadHelper(ctx context.Context, tx pgx.Tx) (ids []string, err error) {
	rows, err := tx.Query(ctx, "SELECT id FROM spaces")
	if err != nil {
		return nil, err
	}
	for rows.Next() { // want "Next also gives false"
		ids = append(ids, scan(rows))
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return ids, nil
}

// BadQuery does not examine the error of Query, which can be about an argument.
func BadQuery(ctx context.Context, tx pgx.Tx, arg any) (n int, err error) {
	rows, _ := tx.Query(ctx, "SELECT id FROM spaces WHERE id=$1", arg)
	for rows.Next() { // want "Next also gives false"
		n++
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return n, nil
}

func BadOther(ctx context.Context, tx, other pgx.Tx) (n int, err error) {
	rows, err := tx.Query(ctx, "SELECT id FROM spaces")
	if err != nil {
		return 0, err
	}
	for rows.Next() { // want "Next also gives false"
		n++
	}
	if err := other.Exec(ctx, "UPDATE users SET spaces=$1", n); err != nil {
		return 0, err
	}
	if err := other.Commit(ctx); err != nil {
		return 0, err
	}
	return n, nil
}
`,
	}, "p")
}
