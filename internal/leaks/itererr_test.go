package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestIterationError checks a loop over a result set without a check of its error.
func TestIterationError(t *testing.T) {
	runRule(t, report.RuleIterationError, `package p

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"io"
)

func Bad(db *sql.DB) ([]string, error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() { // want "Next also gives false if the read fails or its context ends"
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}

func scan(rows *sql.Rows) (name string) {
	if rows.Err() != nil {
		return ""
	}
	rows.Scan(&name)
	return name
}

// BadHelper examines the error only while the loop runs.
func BadHelper(db *sql.DB) (names []string) {
	rows, _ := db.Query("SELECT name FROM users")
	defer func() { rows.Close() }()
	for rows.Next() { // want "Next also gives false"
		names = append(names, scan(rows))
	}
	return names
}

type result struct{ *sql.Rows }

func query(db *sql.DB) *result {
	rows, _ := db.Query("SELECT name FROM users")
	return &result{rows}
}

func BadEmbedded(db *sql.DB) (n int) {
	rows := query(db)
	defer rows.Close()
	for rows.Next() { // want "Next also gives false"
		n++
	}
	return n
}

type cursor interface {
	Next(ctx context.Context) bool
	Decode(any) error
	Err() error
}

func BadCursor(ctx context.Context, find func() (cursor, error)) (n int) {
	c, err := find()
	if err != nil {
		return 0
	}
	for c.Next(ctx) { // want "Next also gives false"
		c.Decode(&n)
	}
	return n
}

func GoodCheck(db *sql.DB) (n int, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		n++
	}
	return n, rows.Err()
}

func GoodDeferred(db *sql.DB) (n int, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	defer func() {
		rows.Close()
		if err == nil {
			err = rows.Err()
		}
	}()
	for rows.Next() {
		n++
	}
	return n, nil
}

func finish(rows *sql.Rows) error {
	rows.Close()
	return rows.Err()
}

func GoodHelper(db *sql.DB) (n int, err error) {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		n++
	}
	return n, finish(rows)
}

// GoodCaller gives the error to its caller.
func GoodCaller(rows *sql.Rows) (n int) {
	for rows.Next() {
		n++
	}
	return n
}

func GoodReturned(db *sql.DB) (*sql.Rows, int) {
	rows, _ := db.Query("SELECT name FROM users")
	n := 0
	for rows.Next() {
		n++
	}
	return rows, n
}

// GoodFirst reads only one row.
func GoodFirst(db *sql.DB) (name string) {
	rows, _ := db.Query("SELECT name FROM users")
	defer rows.Close()
	if rows.Next() {
		rows.Scan(&name)
	}
	return name
}

func GoodScanner(r io.Reader) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		fmt.Println(s.Text())
	}
}
`)
}
