package leaks_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestShutdownDoneContext(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleShutdownWait, `package p

import (
	"context"
	"net/http"
	"os/signal"
	"syscall"
	"time"
)

type app struct {
	ctx context.Context
	srv *http.Server
}

func BadSame(ctx context.Context, srv *http.Server) {
	<-ctx.Done()
	srv.Shutdown(ctx) // want "the context of Shutdown is already done at p.go:17"
}

func BadChild(ctx context.Context, srv *http.Server) {
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		srv.Shutdown(c) // want "already done at p.go:23"
	}()
}

func BadSelect(ctx context.Context, srv *http.Server, errs chan error) error {
	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
		return srv.Shutdown(ctx) // want "already done"
	}
}

func BadCanceled(srv *http.Server, stop chan bool) {
	ctx, cancel := context.WithCancel(context.Background())
	<-stop
	cancel()
	srv.Shutdown(ctx) // want "already done"
}

// The code makes a context that is done, to stop the server immediately.
func GoodForced(srv *http.Server) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv.Shutdown(ctx)
}

// The defer keyword is not there.
func BadTimeout(srv *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	cancel()
	srv.Shutdown(ctx) // want "already done"
}

func BadSignal(srv *http.Server) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	go srv.ListenAndServe()
	<-ctx.Done()
	srv.Shutdown(ctx) // want "already done"
}

func (a *app) BadField() {
	<-a.ctx.Done()
	a.srv.Shutdown(a.ctx) // want "already done"
}

func (a *app) GoodFieldReplaced(next context.Context) {
	<-a.ctx.Done()
	a.ctx = next
	a.srv.Shutdown(a.ctx)
}

var global context.Context

func BadGlobal(srv *http.Server) {
	<-global.Done()
	srv.Shutdown(global) // want "already done"
}

func GoodArgument(ctx context.Context, srv *http.Server, register func(func())) {
	<-ctx.Done()
	register(func() { srv.Shutdown(ctx) })
}

type provider interface{ Shutdown(context.Context) error }

func BadDeferred(ctx context.Context, p provider) {
	defer p.Shutdown(ctx) // want "cannot wait for the active work"
	<-ctx.Done()
}

func BadDeferredLiteral(ctx context.Context, p provider) error {
	defer func() {
		if err := p.Shutdown(ctx); err != nil { // want "already done"
			println(err)
		}
	}()
	if p == nil {
		return nil
	}
	<-ctx.Done()
	return nil
}

type own struct{ srv *http.Server }

// Shutdown makes its own context.
type quiet interface{ Shutdown(context.Context) }

// GoodQuiet calls a method that cannot tell its caller about the end of the context.
func GoodQuiet(ctx context.Context, q quiet) {
	<-ctx.Done()
	q.Shutdown(ctx)
}

func (o *own) Shutdown(ctx context.Context) error {
	c, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return o.srv.Shutdown(c)
}

func GoodOwn(ctx context.Context, o *own) {
	<-ctx.Done()
	o.Shutdown(ctx)
}

func GoodDeferred(p provider, stop chan bool) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer p.Shutdown(ctx)
	<-stop
}

func GoodKept(ctx context.Context, p provider) func() {
	stop := func() { p.Shutdown(ctx) }
	<-ctx.Done()
	return stop
}

func GoodNew(ctx context.Context, srv *http.Server) {
	<-ctx.Done()
	c, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	srv.Shutdown(c)
}

func GoodWithoutCancel(ctx context.Context, srv *http.Server) {
	<-ctx.Done()
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	srv.Shutdown(c)
}

func GoodOtherCase(ctx context.Context, srv *http.Server, stop chan bool) {
	select {
	case <-stop:
	case <-ctx.Done():
	}
	srv.Shutdown(ctx)
}

func GoodReassigned(ctx context.Context, srv *http.Server) {
	<-ctx.Done()
	ctx = context.Background()
	srv.Shutdown(ctx)
}

func GoodStopSignal(srv *http.Server) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	<-ctx.Done()
	stop()
	c, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	srv.Shutdown(c)
}
`)
}

func TestShutdownInMain(t *testing.T) {
	t.Parallel()
	const imports = `package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
)

var (
	_ = errors.Is
	_ sync.WaitGroup
	_ = log.Println
)

func signals() chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	return ch
}

`
	for name, body := range map[string]string{
		"return": `func main() {
	srv := &http.Server{}
	go func() {
		<-signals()
		srv.Shutdown(context.Background()) // want "the program then ends at p.go"
	}()
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatal(err)
	}
}`,
		"exit": `func main() {
	srv := &http.Server{}
	go func() {
		<-signals()
		srv.Shutdown(context.Background()) // want "the program then ends at p.go"
	}()
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
	select {}
}`,
		"function": `func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	srv := &http.Server{}
	go func() {
		<-signals()
		srv.Shutdown(context.Background()) // want "the program then ends at p.go"
	}()
	return srv.ListenAndServe()
}`,
		"waits": `func main() {
	srv := &http.Server{}
	done := make(chan bool)
	go func() {
		<-signals()
		srv.Shutdown(context.Background())
		close(done)
	}()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Println(err)
		return
	}
	<-done
}`,
		"nil": `func main() {
	srv := &http.Server{}
	done := make(chan bool)
	go func() {
		<-signals()
		srv.Shutdown(context.Background())
		close(done)
	}()
	err := srv.ListenAndServe()
	if err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	if err == nil {
		return
	}
	<-done
}`,
		"deferred": `func main() {
	srv := &http.Server{}
	var wg sync.WaitGroup
	wg.Add(1)
	defer wg.Wait()
	go func() {
		defer wg.Done()
		<-signals()
		srv.Shutdown(context.Background())
	}()
	srv.ListenAndServe()
}`,
		"exit without deferred calls": `func main() {
	srv := &http.Server{}
	var wg sync.WaitGroup
	wg.Add(1)
	defer wg.Wait()
	go func() {
		defer wg.Done()
		<-signals()
		srv.Shutdown(context.Background()) // want "the program then ends at p.go"
	}()
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}`,
		"caller compares the error": `func main() {
	done := make(chan bool)
	if err := run(done); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-done
}

func run(done chan bool) error {
	srv := &http.Server{}
	go func() {
		<-signals()
		srv.Shutdown(context.Background())
		close(done)
	}()
	return srv.ListenAndServe()
}`,
		"recursive": `func main() { run(true) }

func run(again bool) {
	srv := &http.Server{}
	go func() {
		<-signals()
		srv.Shutdown(context.Background())
	}()
	srv.ListenAndServe()
	if again {
		run(false)
	}
}`,
		"caller waits": `func main() {
	var wg sync.WaitGroup
	run(&wg)
	finish(&wg)
}

func finish(wg *sync.WaitGroup) { wg.Wait() }

func run(wg *sync.WaitGroup) {
	srv := &http.Server{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-signals()
		srv.Shutdown(context.Background())
	}()
	srv.ListenAndServe()
}`,
		"goroutine serves": `func main() {
	srv := &http.Server{}
	go func() { srv.ListenAndServe() }()
	<-signals()
	srv.Shutdown(context.Background())
}`,
		"other server": `func main() {
	admin, srv := &http.Server{}, &http.Server{}
	go func() {
		<-signals()
		admin.Shutdown(context.Background())
	}()
	srv.ListenAndServe()
}`,
	} {
		t.Run(name, func(t *testing.T) { t.Parallel(); runRule(t, report.RuleShutdownWait, imports+body+"\n") })
	}
}

func TestShutdownThroughManyCalls(t *testing.T) {
	t.Parallel()
	const levels = 28
	program := func(shutdown, main string) string {
		var b strings.Builder
		fmt.Fprintf(&b, `package main

import (
	"context"
	"net/http"
	"os"
)

func run0(done chan bool) {
	srv := &http.Server{}
	go func() {
		<-done
		%s
		close(done)
	}()
	srv.ListenAndServe()
}

func main() {
	done := make(chan bool)
	run%d(done)
	%s
}
`, shutdown, levels, main)
		for i := 1; i <= levels; i++ {
			fmt.Fprintf(&b, `
func run%d(done chan bool) {
	if len(os.Args) > %d {
		run%d(done)
		return
	}
	println("level")
	run%d(done)
}
`, i, i, i-1, i-1)
		}
		return b.String()
	}
	runRule(t, report.RuleShutdownWait, program(`srv.Shutdown(context.Background()) // want "the program then ends at p.go"`, ""))
	runRule(t, report.RuleShutdownWait, program("srv.Shutdown(context.Background())", "<-done"))
}

func TestShutdownInRecursion(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleShutdownWait, `package main

import (
	"context"
	"net/http"
	"os"
)

func main() { exits(len(os.Args), make(chan bool)) }

func exits(steps int, stop chan bool) {
	if steps > 0 {
		exitsLater(steps-1, stop)
		os.Exit(1)
	}
	srv := &http.Server{}
	go func() {
		<-stop
		srv.Shutdown(context.Background()) // want "the program then ends at p.go"
	}()
	srv.ListenAndServe()
}

func exitsLater(steps int, stop chan bool) { exits(steps, stop) }

func waits(steps int, stop chan bool) {
	if steps > 0 {
		waitsLater(steps-1, stop)
		<-stop
		return
	}
	srv := &http.Server{}
	go func() {
		<-stop
		srv.Shutdown(context.Background())
		close(stop)
	}()
	srv.ListenAndServe()
}

func waitsLater(steps int, stop chan bool) { waits(steps, stop) }
`)
}
