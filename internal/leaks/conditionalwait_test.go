package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestConditionalWait has goroutines that can return before they wait. Package prooftest runs more such programs.
func TestConditionalWait(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleGoroutineLeak, `package p

import (
	"context"
	"net/http"
	"os"
)

func Serve(ctx context.Context, server *http.Server) error {
	errs := make(chan error)
	go func() {
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errs <- err // want "blocks forever sending"
		}
	}()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		return server.Shutdown(context.Background())
	}
}

func DeferredSend(ctx context.Context) error {
	errs := make(chan error)
	go func() {
		if ctx.Err() != nil {
			return
		}
		defer func() { errs <- nil }() // want "blocks forever sending"
		println("work")
	}()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		return nil
	}
}

func EachError(ctx context.Context, names []string) error {
	errs := make(chan error)
	go func() {
		for _, name := range names {
			if err := os.Remove(name); err != nil {
				errs <- err // want "blocks forever sending"
			}
		}
	}()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		return nil
	}
}

func SafeBuffer(ctx context.Context, name string) error {
	errs := make(chan error, 1)
	go func() {
		if err := os.Remove(name); err != nil {
			errs <- err
			return
		}
		errs <- nil
	}()
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		return nil
	}
}

func SafeDone(name string) error {
	errs, done := make(chan error), make(chan bool)
	go func() {
		defer close(done)
		if err := os.Remove(name); err != nil {
			errs <- err
		}
	}()
	select {
	case err := <-errs:
		return err
	case <-done:
		return nil
	}
}

func SafeLastValue() {
	names := make(chan string)
	go func() {
		for name := range names {
			if name == "" {
				return
			}
			os.Remove(name)
		}
	}()
	names <- "a"
	names <- ""
}
`)
}
