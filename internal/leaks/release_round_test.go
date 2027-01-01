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

// The first round of the inner loop always registers the close.
func GoodInnerLoop(names []string) error {
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		for i := 0; i < 2; i++ {
			if isLate(i) {
				return nil
			}
			defer f.Close()
		}
	}
	return nil
}

func isLate(i int) bool { return i > 0 }

type holder struct{ file *os.File }

func (h *holder) Close() { h.file.Close() }

// The deferred call gets the address of the shared variable, so it closes the last file.
func GoodSharedStruct(names []string) error {
	var h holder
	for i, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		h.file = f
		if i > 0 {
			return nil
		}
		defer h.Close()
	}
	return nil
}

func closeAt(f **os.File) { (*f).Close() }

func GoodSharedElement(names []string) error {
	var files [1]*os.File
	for i, name := range names {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		files[0] = f
		if i > 0 {
			return nil
		}
		defer closeAt(&files[0])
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
