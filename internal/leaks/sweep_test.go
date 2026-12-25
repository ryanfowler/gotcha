package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestGoroutineLeakKnownError checks a return that a path takes only if a variable holds
// the error that the path set before.
func TestGoroutineLeakKnownError(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleGoroutineLeak, `package p

import (
	"errors"
	"sync"
	"time"
)

func Good(first, second *sync.WaitGroup, limit time.Duration, note func()) error {
	done := make(chan struct{}, 1)
	go func() {
		first.Wait()
		done <- struct{}{}
	}()
	var err error
	select {
	case <-done:
	case <-time.After(limit):
		err = errors.New("the first group did not stop")
	}
	note()
	if err != nil {
		return err
	}
	go func() {
		second.Wait()
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-time.After(limit):
		return errors.New("the second group did not stop")
	}
	return nil
}

func Bad(first, second *sync.WaitGroup, limit time.Duration, note func()) error {
	done := make(chan struct{}, 1)
	go func() {
		first.Wait()
		done <- struct{}{}
	}()
	var err error
	select {
	case <-done:
	case <-time.After(limit):
		err = errors.New("the first group did not stop")
	}
	note()
	go func() {
		second.Wait()
		done <- struct{}{} // want "blocks forever sending"
	}()
	select {
	case <-done:
	case <-time.After(limit):
		return err
	}
	return nil
}
`)
}

// TestHTTPBodyLeakLiteralTransport checks a transport that runs a function literal.
func TestHTTPBodyLeakLiteralTransport(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleHTTPBodyLeak, `package p

import "net/http"

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func Good(rt http.RoundTripper, wrap func(http.RoundTripper) http.RoundTripper, req *http.Request) (*http.Response, error) {
	var resp *http.Response
	var err error
	debug := wrap(roundTripper(func(*http.Request) (*http.Response, error) {
		resp, err = rt.RoundTrip(req)
		return &http.Response{StatusCode: resp.StatusCode}, err
	}))
	_, _ = debug.RoundTrip(&http.Request{URL: req.URL})
	return resp, err
}

func Bad(rt http.RoundTripper, wrap func(http.RoundTripper) http.RoundTripper, req *http.Request) {
	_, _ = wrap(rt).RoundTrip(req) // want "not closed"
}

func BadLiteral(rt http.RoundTripper, wrap func(http.RoundTripper) http.RoundTripper, req *http.Request) {
	debug := wrap(roundTripper(func(r *http.Request) (*http.Response, error) {
		return rt.RoundTrip(r)
	}))
	_, _ = debug.RoundTrip(req) // want "not closed"
}
`)
}
