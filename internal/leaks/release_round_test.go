package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReleaseOfEarlierRound tests a deferred release in a loop, which does not release what a later round gets. The functions Good have a
// deferred release that also runs for the value of a later round.
func TestReleaseOfEarlierRound(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleResourceLeak, `package p

import (
	"context"
	"database/sql"
	"os"
)

func BadFile(names []string, last string) error {
	for _, name := range names {
		f, err := os.Open(name) // want "the file from Open is not closed"
		if err != nil {
			return err
		}
		if name == last {
			return nil
		}
		defer f.Close()
	}
	return nil
}

func BadLiteral(names []string, last string) error {
	for _, name := range names {
		f, err := os.Open(name) // want "the file from Open is not closed"
		if err != nil {
			return err
		}
		if name == last {
			return nil
		}
		defer func() { f.Close() }()
	}
	return nil
}

func BadMethodValue(names []string, last string) error {
	for _, name := range names {
		f, err := os.Open(name) // want "the file from Open is not closed"
		if err != nil {
			return err
		}
		if name == last {
			return nil
		}
		release := f.Close
		defer release()
	}
	return nil
}

func BadRows(db *sql.DB, queries []string, last string) error {
	for _, query := range queries {
		rows, err := db.Query(query) // want "the result set from Query is not closed"
		if err != nil {
			return err
		}
		if query == last {
			return nil
		}
		defer rows.Close()
	}
	return nil
}

func GoodFile(names []string, last string) error {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		if name == last {
			return nil
		}
	}
	return nil
}

func GoodClosedOnPath(names []string, last string) error {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		if name == last {
			f.Close()
			return nil
		}
		defer f.Close()
	}
	return nil
}

func GoodBefore(name string) error {
	var f *os.File
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	var err error
	f, err = os.Open(name)
	return err
}

// The literal of the first round closes the file that the variable has at the end.
func GoodSharedVariable(names []string, last string) error {
	var f *os.File
	var err error
	for i, name := range names {
		f, err = os.Open(name)
		if err != nil {
			return err
		}
		if i > 0 && name == last {
			return nil
		}
		defer func() { f.Close() }()
	}
	return nil
}

// The close of the database also closes the statements of the later rounds.
func GoodStatement(db *sql.DB, queries []string, last string) error {
	for i, query := range queries {
		s, err := db.Prepare(query)
		if err != nil {
			return err
		}
		if i > 0 && query == last {
			return nil
		}
		_, _ = s.Exec()
		defer db.Close()
	}
	return nil
}

// The end of the context also closes the result sets of the later rounds.
func GoodContext(db *sql.DB, queries []string, last string) error {
	ctx, cancel := context.WithCancel(context.Background())
	for i, query := range queries {
		rows, err := db.QueryContext(ctx, query)
		if err != nil {
			cancel()
			return err
		}
		if i > 0 && query == last {
			return nil
		}
		defer func() {
			rows.Close()
			cancel()
		}()
	}
	return nil
}
`)
}
