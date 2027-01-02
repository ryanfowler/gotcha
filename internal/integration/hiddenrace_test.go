package integration

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// confidenceOf returns the confidence of the only finding of the rule in the program, or "" without a finding.
func confidenceOf(t *testing.T, rule string, files map[string]string) string {
	t.Helper()
	found := ""
	for _, f := range clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable="+rule, "--confidence=unsupported", "./...").Findings {
		if found != "" {
			t.Errorf("more than one finding: %s:%d: %s", f.File, f.Line, f.Message)
		}
		found = f.Confidence
	}
	return found
}

// TestHandlerHolder tests that a lock around a call of an object that holds a handler is a lock around the handler only if the call gets a
// request.
func TestHandlerHolder(t *testing.T) {
	t.Parallel()
	const code = `package main

import (
	"net/http"
	"sync"
)

type server struct{ count int }

func (s *server) hit(w http.ResponseWriter, r *http.Request) { s.count++ }

type object struct{ count int }

func (o *object) ServeHTTP(w http.ResponseWriter, r *http.Request) { o.count++ }

func (o *object) Run() { go http.ListenAndServe(":8080", o) }

type plain struct{ count int }

func (p *plain) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.count++ }

func (p *plain) Name() string { return "plain" }

// Config holds a handler, and starts a server with it.
type Config struct{ Handler http.HandlerFunc }

func (c *Config) Run() { go http.ListenAndServe(":8080", c.Handler) }

// wrapper holds a handler, and calls it for each request.
type wrapper struct{ next http.HandlerFunc }

func (p *wrapper) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.next(w, r) }

// function is a handler with one more method.
type function http.HandlerFunc

func (f function) Run() { go http.ListenAndServe(":8080", http.HandlerFunc(f)) }

type Runner interface{ Run() }

type service interface {
	http.Handler
	Name() string
}

var mu sync.Mutex

// locked serves requests for h, one after the other.
func locked(h http.Handler) {
	http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		h.ServeHTTP(w, r)
	}))
}

func main() {
	BODY
}
`
	for name, tc := range map[string]struct{ body, want string }{
		"run":          {`var r Runner = &Config{Handler: (&server{}).hit}; mu.Lock(); r.Run(); mu.Unlock(); select {}`, report.ConfidenceLikely},
		"runUnlocked":  {`var r Runner = &Config{Handler: (&server{}).hit}; r.Run(); select {}`, report.ConfidenceLikely},
		"runDirect":    {`r := &Config{Handler: (&server{}).hit}; mu.Lock(); r.Run(); mu.Unlock(); select {}`, report.ConfidenceLikely},
		"runFunction":  {`var r Runner = function((&server{}).hit); mu.Lock(); r.Run(); mu.Unlock(); select {}`, report.ConfidenceProven},
		"runObject":    {`var r Runner = &object{}; mu.Lock(); r.Run(); mu.Unlock(); select {}`, report.ConfidenceProven},
		"lockedHolder": {`locked(&wrapper{next: (&server{}).hit})`, ""},
		"lockedFunc":   {`locked(http.HandlerFunc((&server{}).hit))`, ""},
		"lockedObject": {`locked(&plain{})`, ""},
		"lockedOther": {`var h service = &plain{}
	http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		println(h.Name())
		h.ServeHTTP(w, r)
	}))`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := confidenceOf(t, report.RuleRequestRace, map[string]string{"main.go": strings.Replace(code, "BODY", tc.body, 1)})
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
