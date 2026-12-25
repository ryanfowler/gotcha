package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestChainedContext checks the loops that make a context from the context of the iteration before.
func TestChainedContext(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleChainedContext, `package p

import (
	"context"
	"time"
)

func run(ctx context.Context, job string) error { return ctx.Err() }

func BadTimeout(ctx context.Context, jobs []string) {
	var cancel context.CancelFunc
	for _, job := range jobs {
		ctx, cancel = context.WithTimeout(ctx, time.Second) // want "the cancel function at p.go:15 also ends"
		run(ctx, job)
		cancel()
	}
}

func BadDefer(ctx context.Context, jobs []string) {
	var cancel context.CancelFunc
	for _, job := range jobs {
		ctx, cancel = context.WithTimeout(ctx, time.Second) // want "the time limit of the first iteration also ends"
		defer cancel()
		run(ctx, job)
	}
}

func BadCancel(jobs []string) {
	ctx, cancel := context.WithCancel(context.Background())
	for _, job := range jobs {
		run(ctx, job)
		cancel()
		ctx, cancel = context.WithCancel(ctx) // want "the contexts of all later iterations"
	}
	cancel()
}

func BadCaptured(ctx context.Context, jobs []string) {
	for _, job := range jobs {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Second) // want "the time limit of the first iteration"
		defer cancel()
		func() { println(ctx.Err() != nil) }()
		run(ctx, job)
	}
}

func BadLiteral(ctx context.Context, jobs []string) {
	for _, job := range jobs {
		func() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Second) // want "also ends the contexts of all later iterations"
			defer cancel()
			run(ctx, job)
		}()
	}
}

func BadLiteralCancel(ctx context.Context, jobs []string) {
	for _, job := range jobs {
		func() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx) // want "also ends the contexts of all later iterations"
			defer cancel()
			run(ctx, job)
		}()
	}
}

// The rule goroutine-race reports these writes.
func OtherGoroutines(ctx context.Context, jobs []string) {
	for _, job := range jobs {
		go func() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Second)
			defer cancel()
			run(ctx, job)
		}()
	}
}

func retry(n int, try func() error) (err error) {
	for range n {
		if err = try(); err == nil {
			break
		}
	}
	return err
}

func BadRetry(ctx context.Context, job string) error {
	return retry(3, func() error {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Second) // want "also ends the contexts of all later iterations"
		defer cancel()
		run(ctx, job)
		return ctx.Err()
	})
}

func GoodLiteralOnce(ctx context.Context, job string) {
	func() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Second)
		defer cancel()
		run(ctx, job)
	}()
}

func GoodLiteralNew(parent context.Context, jobs []string) {
	for _, job := range jobs {
		ctx := parent
		func() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Second)
			defer cancel()
			run(ctx, job)
		}()
	}
}

func GoodLiteralReset(ctx, parent context.Context, jobs []string) {
	for _, job := range jobs {
		func() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Second)
			defer cancel()
			run(ctx, job)
		}()
		ctx = parent
	}
}

func BadMethod(ctx context.Context, ch <-chan int) error {
	var cancel context.CancelFunc
	for {
		ctx, cancel = context.WithTimeout(ctx, time.Second) // want "also ends the contexts of all later iterations"
		select {
		case <-ch:
			cancel()
		case <-ctx.Done():
			cancel()
			return ctx.Err()
		}
	}
}

func GoodNew(ctx context.Context, jobs []string) {
	for _, job := range jobs {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		run(ctx, job)
		cancel()
	}
}

func GoodParent(parent context.Context, jobs []string) {
	var ctx context.Context
	var cancel context.CancelFunc
	for _, job := range jobs {
		ctx, cancel = context.WithTimeout(parent, time.Second)
		run(ctx, job)
		cancel()
	}
}

func GoodLimits(ctx context.Context, limits []time.Duration) error {
	for _, limit := range limits {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	return run(ctx, "all")
}

func GoodOnce(ctx context.Context, jobs []string) {
	for _, job := range jobs {
		if job == "last" {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Second)
			run(ctx, job)
			cancel()
			return
		}
	}
}

func GoodNoCancel(ctx context.Context, jobs []string) {
	for _, job := range jobs {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		run(ctx, job)
	}
}
`)
}
