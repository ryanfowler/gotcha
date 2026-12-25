package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestServeExit checks the code that ends the program when a server stops.
func TestServeExit(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleShutdownWait, `package p

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

func stop() <-chan os.Signal { return nil }

func BadGoroutine() {
	srv := &http.Server{}
	go func() {
		log.Fatal(srv.ListenAndServe()) // want "ListenAndServe returns http.ErrServerClosed when Shutdown at p.go:22 starts"
	}()
	<-stop()
	srv.Shutdown(context.Background())
}

func BadCheck(l net.Listener) {
	srv := http.Server{}
	go func() {
		if err := srv.Serve(l); err != nil {
			log.Printf("serve: %v", err)
			os.Exit(1) // want "Serve returns http.ErrServerClosed"
		}
	}()
	<-stop()
	srv.Shutdown(context.Background())
}

func BadPanic(cert string) {
	srv := &http.Server{}
	go func() {
		var err error
		if cert != "" {
			err = srv.ListenAndServeTLS(cert, cert)
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil {
			panic(err) // want "Serve(TLS)? returns http.ErrServerClosed"
		}
	}()
	<-stop()
	srv.Shutdown(context.Background())
}

type app struct {
	srv    *http.Server
	other  *http.Server
	closed bool
}

func (a *app) Start() {
	go a.run()
}

func (a *app) run() {
	err := a.srv.ListenAndServe()
	if err != nil {
		log.Fatalln(err) // want "ListenAndServe returns http.ErrServerClosed"
	}
}

func (a *app) Stop(ctx context.Context) error { return a.srv.Shutdown(ctx) }

func (a *app) GoodOther() {
	go func() { log.Fatal(a.other.ListenAndServe()) }()
}

func start(addr string) *http.Server {
	srv := &http.Server{Addr: addr}
	go func() {
		if err := srv.ListenAndServe(); err != nil {
			log.Fatal(err) // want "ListenAndServe returns http.ErrServerClosed"
		}
	}()
	return srv
}

func BadResult() {
	srv := start(":80")
	<-stop()
	srv.Shutdown(context.Background())
}

func serve(srv *http.Server) {
	log.Fatal(srv.ListenAndServe()) // want "ListenAndServe returns http.ErrServerClosed"
}

func BadParameter() {
	srv := &http.Server{}
	go serve(srv)
	<-stop()
	srv.Shutdown(context.Background())
}

type logger interface{ Fatalf(format string, args ...any) }

func BadLogger(log logger) {
	srv := &http.Server{}
	go func() {
		defer log.Fatalf("not here")
		if err := srv.ListenAndServe(); err != nil {
			log.Fatalf("serve: %v", err) // want "ListenAndServe returns http.ErrServerClosed"
		}
	}()
	<-stop()
	srv.Shutdown(context.Background())
}

// A deferred function can recover.
func GoodRecover() {
	srv := &http.Server{}
	go func() {
		defer func() { recover() }()
		if err := srv.ListenAndServe(); err != nil {
			panic(err)
		}
	}()
	<-stop()
	srv.Shutdown(context.Background())
}

func GoodClosed() {
	srv := &http.Server{}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	<-stop()
	srv.Shutdown(context.Background())
}

func GoodIs() {
	srv := &http.Server{}
	go func() {
		err := srv.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			return
		}
		log.Fatal(err)
	}()
	<-stop()
	srv.Shutdown(context.Background())
}

func GoodText() {
	srv := &http.Server{}
	go func() {
		err := srv.ListenAndServe()
		if err.Error() != "http: Server closed" {
			log.Fatal(err)
		}
	}()
	<-stop()
	srv.Shutdown(context.Background())
}

func (a *app) GoodFlag() {
	srv := &http.Server{}
	go func() {
		err := srv.ListenAndServe()
		if err != nil && !a.closed {
			log.Fatal(err)
		}
	}()
	<-stop()
	a.closed = true
	srv.Shutdown(context.Background())
}

func GoodWait(done chan bool) {
	srv := &http.Server{}
	go func() {
		err := srv.ListenAndServe()
		<-done
		log.Fatal(err)
	}()
	<-stop()
	srv.Shutdown(context.Background())
	close(done)
}

func GoodSelect(ctx context.Context) {
	srv := &http.Server{}
	go func() {
		err := srv.ListenAndServe()
		select {
		case <-ctx.Done():
		default:
			log.Fatal(err)
		}
	}()
	<-ctx.Done()
	srv.Shutdown(context.Background())
}

// Shutdown runs in the same goroutine, so the server does not run at this time.
func GoodDefer() {
	srv := &http.Server{}
	defer func() { srv.Shutdown(context.Background()) }()
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func GoodOtherServer() {
	srv, admin := &http.Server{}, &http.Server{}
	go func() { log.Fatal(admin.ListenAndServe()) }()
	<-stop()
	srv.Shutdown(context.Background())
}

func GoodClose() {
	srv := &http.Server{}
	go func() { log.Fatal(srv.ListenAndServe()) }()
	time.Sleep(time.Second)
	srv.Close()
}

func BadDeferFatal() {
	var wg sync.WaitGroup
	srv := &http.Server{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Fatal(srv.ListenAndServe()) // want "ListenAndServe returns http.ErrServerClosed"
	}()
	<-stop()
	srv.Shutdown(context.Background())
	wg.Wait()
}

func BadDeferExit() {
	var wg sync.WaitGroup
	srv := &http.Server{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := srv.ListenAndServe(); err != nil {
			os.Exit(1) // want "ListenAndServe returns http.ErrServerClosed"
		}
	}()
	<-stop()
	srv.Shutdown(context.Background())
	wg.Wait()
}

func GoodDeferRecoverLogPanic() {
	srv := &http.Server{}
	go func() {
		defer func() { recover() }()
		log.Panic(srv.ListenAndServe())
	}()
	<-stop()
	srv.Shutdown(context.Background())
}

func quit(err error) {
	if err != nil {
		log.Printf("serve: %v", err)
	}
	os.Exit(1)
}

func BadQuitHelper() {
	srv := &http.Server{}
	go func() {
		quit(srv.ListenAndServe()) // want "ListenAndServe returns http.ErrServerClosed"
	}()
	<-stop()
	srv.Shutdown(context.Background())
}
`)
}

// TestZerologLogFatal checks that zerolog fatal chains are recognized when a package
// imports only github.com/rs/zerolog/log and not github.com/rs/zerolog.
func TestZerologLogFatal(t *testing.T) {
	t.Parallel()
	zerologFiles := map[string]string{
		"github.com/rs/zerolog/zerolog.go": `package zerolog

type Event struct{}

func (e *Event) Err(error) *Event { return e }
func (e *Event) Msg(string)       {}
`,
		"github.com/rs/zerolog/log/log.go": `package log

import "github.com/rs/zerolog"

func Fatal() *zerolog.Event { return &zerolog.Event{} }
`,
	}

	t.Run("fatal-in-handler", func(t *testing.T) {
		t.Parallel()
		files := map[string]string{
			"github.com/rs/zerolog/zerolog.go": zerologFiles["github.com/rs/zerolog/zerolog.go"],
			"github.com/rs/zerolog/log/log.go": zerologFiles["github.com/rs/zerolog/log/log.go"],
			"p/p.go": `package p

import (
	"net/http"
	"os"

	"github.com/rs/zerolog/log"
)

func H(w http.ResponseWriter, r *http.Request) {
	f, err := os.Open("x")
	if err != nil {
		log.Fatal().Err(err).Msg("open") // want "the request handler H at p.go:10 leads to this call, which ends the process"
	}
	f.Close()
}
`,
		}
		dir, cleanup, err := analysistest.WriteFiles(files)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleFatalInHandler: true}})
		analyzertest.Run(t, dir, a, "p")
	})

	t.Run("shutdown-without-wait", func(t *testing.T) {
		t.Parallel()
		files := map[string]string{
			"github.com/rs/zerolog/zerolog.go": zerologFiles["github.com/rs/zerolog/zerolog.go"],
			"github.com/rs/zerolog/log/log.go": zerologFiles["github.com/rs/zerolog/log/log.go"],
			"p/p.go": `package p

import (
	"context"
	"net/http"
	"os"

	"github.com/rs/zerolog/log"
)

func stop() <-chan os.Signal { return nil }

func BadZerolog() {
	srv := &http.Server{}
	go func() {
		if err := srv.ListenAndServe(); err != nil {
			log.Fatal().Err(err).Msg("serve") // want "ListenAndServe returns http.ErrServerClosed"
		}
	}()
	<-stop()
	srv.Shutdown(context.Background())
}
`,
		}
		dir, cleanup, err := analysistest.WriteFiles(files)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleShutdownWait: true}})
		analyzertest.Run(t, dir, a, "p")
	})
}
