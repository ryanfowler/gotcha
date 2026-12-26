package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestEndedContext(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleEndedContext, map[string]string{
		"golang.org/x/sync/errgroup/errgroup.go": `package errgroup

import "context"

type Group struct{ cancel func() }

func WithContext(ctx context.Context) (*Group, context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	return &Group{cancel}, ctx
}

func (g *Group) Go(f func() error) {}
func (g *Group) Wait() error       { g.cancel(); return nil }
`,
		"go.opentelemetry.io/otel/trace/trace.go": `package trace

import "context"

type Span interface{ End() }

type Tracer interface {
	Start(ctx context.Context, name string) (context.Context, Span)
}
`,
		"p/p.go": `package p

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"time"

	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/errgroup"
)

func traced(ctx context.Context, t trace.Tracer, st store) error {
	ctx, span := t.Start(ctx, "save")
	span.End()
	return st.Save(ctx, 1)
}

type server struct {
	ctx context.Context
	srv *http.Server
	out sink
	db  *sql.DB
}

type sink interface{ Flush(ctx context.Context) error }

type store interface {
	Save(ctx context.Context, n int) error
	WrapError(ctx context.Context, n int) error
}

func (s *server) serve(ctx context.Context) error {
	go s.srv.ListenAndServe()
	<-ctx.Done()
	return s.out.Flush(ctx) // want "the function calls Flush with a context that ended at p.go:39; the call fails at once"
}

func (s *server) serveField() error {
	<-s.ctx.Done()
	return s.out.Flush(s.ctx) // want "calls Flush with a context that ended"
}

func (s *server) newField() error {
	<-s.ctx.Done()
	s.ctx = context.Background()
	return s.out.Flush(s.ctx)
}

// waitMore gives the end of the context to a function that only waits a short time more.
func (s *server) waitMore(ctx context.Context, done chan bool) error {
	<-ctx.Done()
	return await(ctx, done)
}

func await(ctx context.Context, done chan bool) error {
	select {
	case <-done:
		return nil
	case <-ctx.Done():
	}
	select {
	case <-done:
		return nil
	case <-time.After(time.Second):
		return ctx.Err()
	}
}

func (s *server) derived(ctx context.Context) error {
	<-ctx.Done()
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return s.out.Flush(ctx) // want "calls Flush with a context that ended"
}

func (s *server) fresh(ctx context.Context) error {
	<-ctx.Done()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	return s.out.Flush(ctx)
}

func (s *server) inGoroutine(ctx context.Context) {
	go func() {
		<-ctx.Done()
		s.out.Flush(ctx) // want "calls Flush with a context that ended"
	}()
	s.srv.ListenAndServe()
}

func (s *server) variable() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	go func() {
		<-ctx.Done()
		stop()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		s.out.Flush(ctx)
	}()
	s.srv.ListenAndServe()
	stop()
	s.out.Flush(ctx) // want "calls Flush with a context that ended"
}

func (s *server) deferred(ctx context.Context) {
	defer s.out.Flush(ctx) // want "when it returns, the function calls Flush with a context that ended"
	go s.srv.ListenAndServe()
	<-ctx.Done()
}

func (s *server) deferredLiteral(ctx context.Context, start func() error) error {
	defer func() {
		if err := s.out.Flush(ctx); err != nil { // want "when it returns, the function calls Flush with a context that ended at p.go:125"
			slog.Error("shutdown", "err", err)
		}
	}()
	if err := start(); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func (s *server) deferredOther(ctx context.Context, done chan bool) {
	defer s.out.Flush(ctx)
	select {
	case <-ctx.Done():
	case <-done:
	}
}

func (s *server) loop(ctx context.Context, st store, in chan int) error {
	n := 0
	for {
		select {
		case <-ctx.Done():
			return st.Save(ctx, n) // want "calls Save with a context that ended"
		case x := <-in:
			n += x
			if err := st.Save(ctx, n); err != nil {
				return err
			}
		}
	}
}

func (s *server) poll(ctx context.Context, st store) error {
	for ctx.Err() == nil {
		if err := st.Save(ctx, 1); err != nil {
			return st.WrapError(ctx, 1)
		}
	}
	if err := ctx.Err(); err != nil {
		slog.ErrorContext(ctx, "end")
	}
	return st.Save(ctx, 2) // want "calls Save with a context that ended"
}

func (s *server) request(w http.ResponseWriter, r *http.Request, st store) {
	<-r.Context().Done()
	st.Save(r.Context(), 1) // want "calls Save with a context that ended"
}

func (s *server) group(ctx context.Context, st store) error {
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return st.Save(ctx, 1) })
	if err := g.Wait(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "x") // want "calls ExecContext with a context that ended"
	return err
}

func (s *server) groupOther(ctx context.Context, st store) error {
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { return st.Save(gctx, 1) })
	if err := g.Wait(); err != nil {
		return err
	}
	return st.Save(ctx, 2)
}

func (s *server) groups(ctx context.Context, st store) error {
	for range 3 {
		g, gctx := errgroup.WithContext(ctx)
		if err := st.Save(gctx, 0); err != nil {
			return err
		}
		g.Wait()
	}
	return nil
}

func (s *server) canceled(st store) error {
	ctx, cancel := context.WithCancel(context.Background())
	st.Save(ctx, 1)
	cancel()
	return s.finish(ctx, st) // want "calls finish with a context that ended"
}

// Correct: the server stops at once.
func (s *server) stopNow() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.out.Flush(ctx)
}

// Correct: the server stops at once.
func stopEach(servers []*server) {
	for _, s := range servers {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		s.out.Flush(ctx)
	}
}

// Correct: the function starts the end of the server, and does not wait for it.
func (s *server) stop(ctx context.Context) error {
	go s.srv.Close()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Second):
		return nil
	}
}

func (s *server) stopAtEnd(ctx context.Context) {
	<-ctx.Done()
	_ = s.stop(ctx)
}

// Correct: the deferred call is for the end of the input.
func (s *server) drain(ctx context.Context, st store, in chan int) {
	defer st.Save(ctx, 0)
	for range in {
		if ctx.Err() != nil {
			return
		}
	}
}

func dump(ctx context.Context) error {
	return exec.CommandContext(ctx, "dump").Run()
}

func dumpAtEnd(ctx context.Context) error {
	<-ctx.Done()
	return dump(ctx) // want "calls dump with a context that ended"
}

func runAtEnd(ctx context.Context) error {
	<-ctx.Done()
	return exec.CommandContext(ctx, "dump").Run() // want "calls CommandContext with a context that ended"
}

// Correct: probe looks if the context ended.
func probe(ctx context.Context, st store) error {
	if ctx.Err() == nil {
		return st.Save(ctx, 1)
	}
	return nil
}

func probeAtEnd(ctx context.Context, st store) error {
	<-ctx.Done()
	return probe(ctx, st)
}

type subscription interface {
	Next(ctx context.Context) (int, error)
}

// Correct: the loop waits until the subscription is closed.
func drainAll(ctx context.Context, sub subscription) {
	<-ctx.Done()
	var err error
	for err == nil {
		_, err = sub.Next(ctx)
	}
}

func (s *server) reset() { s.ctx = context.Background() }

func (s *server) resetField() error {
	<-s.ctx.Done()
	s.reset()
	return s.out.Flush(s.ctx)
}

type worker interface {
	Context() context.Context
	Reset()
}

func resetWorker(w worker, st store) error {
	<-w.Context().Done()
	w.Reset()
	return st.Save(w.Context(), 1)
}

func stopWorker(w worker, st store) error {
	<-w.Context().Done()
	return st.Save(w.Context(), 1) // want "calls Save with a context that ended"
}

func (s *server) literalWithArgument(ctx context.Context) {
	defer func(c context.Context) {
		s.out.Flush(c) // want "when it returns, the function calls Flush with a context that ended"
	}(ctx)
	<-ctx.Done()
}

func (s *server) finish(ctx context.Context, st store) error { return st.Save(ctx, 1) }

func (s *server) canceledUnused(st store) error {
	ctx, cancel := context.WithCancel(context.Background())
	st.Save(ctx, 1)
	cancel()
	return s.note(ctx)
}

func (s *server) note(ctx context.Context) error {
	slog.InfoContext(ctx, "note")
	return nil
}

func (s *server) maybeCanceled(st store, early bool) error {
	ctx, cancel := context.WithCancel(context.Background())
	if early {
		cancel()
	}
	defer cancel()
	return st.Save(ctx, 1)
}

func cancelBeforeWithCancel(parent context.Context, st store) {
	var ctx context.Context
	var cancel context.CancelFunc
	_ = func() { _ = cancel }
	for range 3 {
		cancel()
		ctx, cancel = context.WithCancel(parent)
		_ = st.Save(ctx, 1)
	}
}

type dbSink struct{ db *sql.DB }

func (s dbSink) Flush(ctx context.Context) error { return s.db.PingContext(ctx) }

type dbStore struct{ db *sql.DB }

func (s dbStore) Save(ctx context.Context, n int) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO n VALUES (?)", n)
	return err
}
func (dbStore) WrapError(ctx context.Context, n int) error { return ctx.Err() }

// The code does not show what an implementation does.
type unknownStore interface{ Keep(ctx context.Context, n int) error }

func unknown(ctx context.Context, st unknownStore) error {
	<-ctx.Done()
	return st.Keep(ctx, 1)
}

// eachTime makes a new context in each run of the function literal.
func eachTime(ctx context.Context, st store, t trace.Tracer, ticks <-chan int) {
	save := func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		ctx, span := t.Start(ctx, "save")
		defer span.End()
		_ = st.Save(ctx, 1)
	}
	for range ticks {
		save()
	}
	for range 3 {
		func() {
			if ctx.Err() != nil {
				defer println("ended")
			}
			ctx, cancel := context.WithTimeout(ctx, time.Second)
			_ = st.Save(ctx, 1)
			cancel()
		}()
	}
}

// ownEnd cancels the context after the last use.
func ownEnd(st store) {
	ctx, cancel := context.WithCancel(context.Background())
	func() {
		defer cancel()
		_ = st.Save(ctx, 1)
	}()
}

func endedOutside(st store) {
	ctx, cancel := context.WithCancel(context.Background())
	_ = st.Save(ctx, 1)
	cancel()
	func() {
		ctx, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		_ = st.Save(ctx, 1) // want "Save with a context that ended"
	}()
}
`}, "p")
}
