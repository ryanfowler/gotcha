package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestPublicProfiler checks the servers that also have the profiler.
func TestPublicProfiler(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"a/a.go": `package a

import (
	"fmt"
	"net/http"
	_ "net/http/pprof"
)

var port = 80

func handle(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, port) }

func Run() error {
	http.HandleFunc("/orders", handle)
	http.HandleFunc("/health", handle)
	return http.ListenAndServe(":8080", nil) // want "adds the profiler to it"
}
`,
		"b/b.go": `package b

import (
	"fmt"
	"net/http"
	_ "net/http/pprof"
)

var port = 80

func handle(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, port) }

func init() { http.HandleFunc("GET /orders", handle) }

func Run() {
	go http.ListenAndServe(fmt.Sprintf(":%d", port), http.DefaultServeMux) // want "adds the profiler to it"
}
`,
		"c/c.go": `package c

import (
	"fmt"
	"net/http"
	_ "net/http/pprof"
)

var port = 80

func handle(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, port) }

func Run() error {
	http.HandleFunc("/", handle)
	s := &http.Server{Addr: "[::]:8080"}
	return s.ListenAndServe() // want "adds the profiler to it"
}
`,
		"gooda/gooda.go": `package gooda

import (
	"fmt"
	"net/http"
	_ "net/http/pprof"
)

var port = 80

func handle(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, port) }

func Run() error {
	http.HandleFunc("/", handle)
	http.HandleFunc("/metrics", handle)
	http.HandleFunc("/healthz", handle)
	http.HandleFunc("/-/ready", handle)
	return http.ListenAndServe(":8080", nil)
}
`,
		"goodb/goodb.go": `package goodb

import (
	"fmt"
	"net/http"
	_ "net/http/pprof"
)

var port = 80

func handle(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, port) }

func Run(addr string) error {
	http.HandleFunc("/orders", handle)
	go http.ListenAndServe("localhost:8081", nil)
	go http.ListenAndServe(":6060", nil)
	local := 6060
	go http.ListenAndServe(fmt.Sprintf(":%d", local), nil)
	text := "6060"
	go http.ListenAndServe(":"+text, nil)
	return http.ListenAndServe(addr, nil)
}
`,
		"goodc/goodc.go": `package goodc

import (
	"fmt"
	"net/http"
	_ "net/http/pprof"
)

var port = 80

func handle(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, port) }

func Run() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/orders", handle)
	http.HandleFunc("/orders", handle)
	s := &http.Server{Addr: ":8081", Handler: mux}
	go s.ListenAndServe()
	return http.ListenAndServe(":8080", mux)
}
`,
		"goodd/goodd.go": `package goodd

import (
	"fmt"
	"net/http"
	"time"
)

var port = 80

func handle(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, port) }

func Run() error {
	time.Sleep(1)
	http.HandleFunc("/orders", handle)
	return http.ListenAndServe(":8080", nil)
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	analyzertest.Run(t, dir, leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RulePublicProfiler: true}}), "a", "b", "c", "gooda", "goodb", "goodc", "goodd")
}
