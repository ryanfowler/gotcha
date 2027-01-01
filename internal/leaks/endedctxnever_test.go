package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestEndedContextInImpossibleCase checks a call in a case that runs only after the end of a context. The case of a context that never
// ends before the select statement does not run.
func TestEndedContextInImpossibleCase(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleEndedContext, `package p

import (
	"context"
	"database/sql"
)

func GoodBackground(db *sql.DB, jobs chan int) error {
	ctx := context.Background()
	select {
	case <-ctx.Done():
		return db.PingContext(ctx)
	case <-jobs:
		return nil
	}
}

func BadParent(ctx context.Context, db *sql.DB, jobs chan int) error {
	select {
	case <-ctx.Done():
		return db.PingContext(ctx) // want "with a context that ended"
	case <-jobs:
		return nil
	}
}

func GoodDeferred(db *sql.DB, jobs chan int) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	select {
	case <-ctx.Done():
		return db.PingContext(ctx)
	case <-jobs:
		return nil
	}
}

func BadCancelGiven(db *sql.DB, jobs chan int, start func(stop func())) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start(cancel)
	select {
	case <-ctx.Done():
		return db.PingContext(ctx) // want "with a context that ended"
	case <-jobs:
		return nil
	}
}
`)
}
