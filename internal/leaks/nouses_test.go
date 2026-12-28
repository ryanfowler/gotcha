package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// The package ssa has no list of the uses of a constant and of a package variable. Such a value must not end the checks of a package.

func TestRequestWithoutUses(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleHTTPBodyLeak, `package p

import (
	"context"
	"net/http"
)

func Nil(c *http.Client) error {
	resp, err := c.Do(nil)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func NilVariable(rt http.RoundTripper) error {
	var req *http.Request
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

var shared http.Request

func Shared(c *http.Client) error {
	resp, err := c.Do(&shared) // want "HTTP response body from .* is not closed"
	if err != nil {
		return err
	}
	println(resp.Header == nil)
	return nil
}

func Clone(ctx context.Context, c *http.Client) error {
	resp, err := c.Do(shared.WithContext(ctx))
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
`)
}

func TestReturnedErrorWithoutUses(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleIterationError, `package p

import "database/sql"

var ErrState error

func Bad(db *sql.DB) error {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return err
	}
	for rows.Next() { // want "Next also gives false"
		println("user")
	}
	state := ErrState
	if state != nil {
		return state
	}
	return state
}

func Good(db *sql.DB) error {
	rows, err := db.Query("SELECT name FROM users")
	if err != nil {
		return err
	}
	for rows.Next() {
		println("user")
	}
	state := ErrState
	if state != nil {
		return state
	}
	return rows.Err()
}
`)
}
