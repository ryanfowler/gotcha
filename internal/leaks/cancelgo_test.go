package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCanceledGoroutine checks a goroutine whose function cancels its context at once.
func TestCanceledGoroutine(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleAfterCancel, `package p

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

type server struct {
	http  *http.Server
	queue chan int
}

func (s *server) stop(ctx context.Context) { s.http.Shutdown(ctx) } // want "the deferred call at p.go:22 then cancels the context"

func (s *server) BadStop() error {
	fmt.Println("stop")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	go func() {
		s.stop(ctx)
		os.Exit(0)
	}()
	return nil
}

func load(ctx context.Context, url string) {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil) // want "the deferred call at p.go:37 then cancels the context"
	http.DefaultClient.Do(req)
}

func BadLoad(urls []string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, url := range urls {
		go load(ctx, url)
	}
}

func ping(ctx context.Context) {
	req, _ := http.NewRequestWithContext(ctx, "GET", "/ping", nil) // want "then cancels the context"
	http.DefaultClient.Do(req)
}

func BadAfter(n int) {
	ctx, cancel := context.WithCancel(context.Background())
	for range n {
		go ping(ctx)
	}
	defer cancel()
}

func (s *server) GoodInside() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	go func() {
		defer cancel()
		s.http.Shutdown(ctx)
	}()
}

func (s *server) GoodWait() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.http.Shutdown(ctx)
	}()
	wg.Wait()
}

// GoodWatch stops the goroutine at its end.
func GoodWatch(run func(context.Context), gone chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-gone:
			cancel()
		case <-ctx.Done():
		}
	}()
	run(ctx)
}

func (s *server) BadAgain(ctx context.Context) {
	sub, cancel := context.WithCancel(ctx)
	defer cancel()
	s.http.Shutdown(sub) // want "the goroutine that starts at"
	go s.BadAgain(sub)
}

// GoodAgain starts itself again with the context of its caller.
func (s *server) GoodAgain(ctx context.Context) {
	sub, cancel := context.WithCancel(ctx)
	defer cancel()
	s.http.Shutdown(sub)
	go s.GoodAgain(ctx)
}

func (s *server) BadNestedDefer() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	go func() {
		defer func() {
			s.http.Shutdown(ctx) // want "the deferred call at"
		}()
		os.Exit(0)
	}()
	return nil
}
`)
}
