package integration

import (
	"maps"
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

type worker struct{ count int }

func (o *worker) ServeHTTP(w http.ResponseWriter, r *http.Request) { o.Handle(w, r) }

func (o *worker) Handle(w http.ResponseWriter, r *http.Request) { o.count++ }

type caller interface {
	Handle(http.ResponseWriter, *http.Request)
}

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
		"lockedMethod": {`var h caller = &worker{}
	http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		h.Handle(w, r)
	}))`, ""},
		"unlockedMethod": {`var h caller = &worker{}
	http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mu.Unlock()
		h.Handle(w, r)
	}))`, report.ConfidenceLikely},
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

// TestGenericHandler tests a handler with a type parameter, which has no method value.
func TestGenericHandler(t *testing.T) {
	t.Parallel()
	const code = `package main

import (
	"net/http"
	"sync"
)

type base struct{ count int }

func (b *base) inc() { b.count++ }

type server[T any] struct {
	base
	v T
}

func (s *server[T]) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fn := func() { s.inc() }
	fn()
}

type promoted struct{ http.Handler }

type outer[T any] struct{ server[T] }

var mu sync.Mutex

func locked(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

func serve[T any](s *server[T]) { http.ListenAndServe(":8080", HANDLER) }

func main() { serve(&server[int]{}) }
`
	for handler, want := range map[string]string{
		"s":                            report.ConfidenceProven,
		"locked(s)":                    "",
		"locked(&outer[T]{*s})":        "",
		"locked(promoted{Handler: s})": "",
	} {
		t.Run(handler, func(t *testing.T) {
			t.Parallel()
			if got := confidenceOf(t, report.RuleRequestRace, map[string]string{"main.go": strings.Replace(code, "HANDLER", handler, 1)}); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// TestPackageWithDot tests that a file of a different build can call a function, whatever the path of the package is.
func TestPackageWithDot(t *testing.T) {
	t.Parallel()
	const code = `package pkg

import "net/http"

type server struct{ count int }

func (s *server) hit(w http.ResponseWriter, r *http.Request) { s.count++ }

func Other() {}

func (s *server) start() {
	http.HandleFunc("/", s.hit)
	http.ListenAndServe(":8080", nil)
}
`
	const use, tagged = "package main\n\nimport \"PATH\"\n\n", "//go:build special\n\n"
	for _, path := range []string{"internal/pkg", "internal/pkg.v2", "internal/a.b/pkg"} {
		for name, tc := range map[string]struct {
			start, call string // the function that starts the server, and its call in a file with a build tag
			inside      string // a file with a build tag in the package itself
			want        string
		}{
			"function":     {start: "func Start() { (&server{}).start() }", call: "pkg.Start()", want: report.ConfidenceProven},
			"method":       {start: "type T struct{}\n\nfunc (*T) Start() { (&server{}).start() }", call: "new(pkg.T).Start()", want: report.ConfidenceProven},
			"generic":      {start: "func Start[V any]() { (&server{}).start() }", call: "pkg.Start[int]()", want: report.ConfidenceProven},
			"genericType":  {start: "type T[V any] struct{}\n\nfunc (T[V]) Start() { (&server{}).start() }", call: "pkg.T[int]{}.Start()", want: report.ConfidenceProven},
			"literal":      {start: "func Start() { func() { (&server{}).start() }() }", call: "pkg.Start()", want: report.ConfidenceProven},
			"sameDir":      {start: "func start() { (&server{}).start() }", inside: "func init() { start() }", want: report.ConfidenceProven},
			"noCall":       {start: "func Start() { (&server{}).start() }", want: ""},
			"noCallInside": {start: "func start() { (&server{}).start() }", inside: "func init() { println() }", want: ""},
		} {
			t.Run(path+"/"+name, func(t *testing.T) {
				t.Parallel()
				main := strings.Replace(use, "PATH", "example.com/app/"+path, 1)
				files := map[string]string{
					"go.mod":         "module example.com/app\n\ngo 1.24\n",
					"main.go":        main + "func main() { pkg.Other() }\n",
					path + "/pkg.go": code + "\n" + tc.start + "\n",
				}
				if tc.call != "" {
					files["tagged.go"] = tagged + main + "func init() { " + tc.call + " }\n"
				}
				if tc.inside != "" {
					files[path+"/tagged.go"] = tagged + "package pkg\n\n" + tc.inside + "\n"
				}
				if got := confidenceOf(t, report.RuleRequestRace, maps.Clone(files)); got != tc.want {
					t.Errorf("got %q, want %q", got, tc.want)
				}
			})
		}
	}
}

// TestCloseBeforeExit tests a write in a function that closes a channel of the same object. Only one call is possible if each call closes it.
func TestCloseBeforeExit(t *testing.T) {
	t.Parallel()
	const code = `package main

import (
	"net/http"
	"os"
)

type server struct {
	count int
	done  chan bool
}

func (s *server) stop() {
	close(s.done)
	os.Exit(1)
}

func (s *server) hit(w http.ResponseWriter, r *http.Request) {
	BODY
}

var _ = os.Exit

func main() {
	s, mux := &server{done: make(chan bool)}, http.NewServeMux()
	mux.HandleFunc("/", s.hit)
	http.ListenAndServe(":8080", mux)
}
`
	for name, tc := range map[string]struct{ body, want string }{
		"exit":          {`for { s.count++; if r.Method == "POST" { close(s.done); os.Exit(1) } }`, report.ConfidenceProven},
		"panic":         {`for { s.count++; if r.Method == "POST" { close(s.done); panic("end") } }`, report.ConfidenceProven},
		"helper":        {`for { s.count++; if r.Method == "POST" { s.stop() } }`, report.ConfidenceProven},
		"deferred":      {`defer close(s.done); for { s.count++; if r.Method == "POST" { os.Exit(1) } }`, report.ConfidenceProven},
		"oneBranch":     {`s.count++; if r.Method == "POST" { close(s.done) }; for { if r.Method == "DELETE" { os.Exit(1) } }`, report.ConfidenceProven},
		"afterWait":     {`for r.Method == "POST" { s.count++ }; close(s.done); os.Exit(1)`, report.ConfidenceProven},
		"afterJoin":     {`if r.Method == "POST" { s.count++ } else { s.count += 2 }; close(s.done); for { if r.Method == "DELETE" { os.Exit(1) } }`, ""},
		"afterRange":    {`for range r.Header { s.count++ }; close(s.done); for { if r.Method == "DELETE" { os.Exit(1) } }`, ""},
		"afterCounter":  {`for i := 0; i < len(r.Method); i++ { s.count++ }; close(s.done); os.Exit(1)`, ""},
		"eachRound":     {`for { if r.Method == "POST" { s.count++ }; close(s.done) }`, ""},
		"returnWithout": {`s.count++; if r.Method == "POST" { close(s.done); return }`, report.ConfidenceProven},
		"first":         {`close(s.done); for { s.count++; if r.Method == "POST" { os.Exit(1) } }`, ""},
		"firstReturn":   {`s.count++; close(s.done)`, ""},
		"deferReturn":   {`defer close(s.done); s.count++`, ""},
		"eachReturn":    {`for { s.count++; if r.Method == "POST" { close(s.done); return } }`, ""},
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

// TestFieldSetBeforeUse tests which stores give a field a value before the first request.
func TestFieldSetBeforeUse(t *testing.T) {
	t.Parallel()
	const code = `package main

import (
	"net/http"
	"os"
)

type server struct{ cache map[string]string }

func (s *server) hit(w http.ResponseWriter, r *http.Request) {
	if s.cache == nil {
		s.cache = make(map[string]string)
	}
}

func (s *server) start() {
	http.HandleFunc("/", s.hit)
	http.ListenAndServe(":8080", nil)
}

func (s *server) read() error { return os.Chdir("/") }

func (s *server) close() {}

var preload = os.Getenv("PRELOAD") != ""

func open() *server {
	BODY
}

func main() {
	if s := open(); s != nil {
		s.start()
	}
}
`
	const likely = report.ConfidenceLikely
	for name, tc := range map[string]struct{ body, want string }{
		"never":     {`s := &server{}; s.start(); return nil`, likely},
		"condition": {`s := &server{}; if preload { s.cache = make(map[string]string) }; s.start(); return nil`, likely},
		"returned":  {`s := &server{}; if preload { s.cache = make(map[string]string) }; return s`, likely},
		"always":    {`s := &server{}; s.cache = make(map[string]string); s.start(); return nil`, ""},
		"branches":  {`s := &server{}; if preload { s.cache = make(map[string]string) } else { s.cache = map[string]string{"a": "b"} }; s.start(); return nil`, ""},
		"read":      {`s := &server{}; if err := s.read(); err != nil { return nil }; s.cache = make(map[string]string); return s`, ""},
		"closed":    {`s := &server{}; if err := s.read(); err != nil { s.close(); return nil }; s.cache = make(map[string]string); return s`, ""},
		// The next forms show why the last two stay silent: a constructor that can fail before its last store has the same form.
		"error":   {`s := &server{}; if preload { s.cache = map[string]string{"a": "b"} }; if err := s.read(); err != nil { return nil }; s.cache = make(map[string]string); return s`, ""},
		"later":   {`s := &server{}; if preload { s.cache = make(map[string]string) }; s.start(); if len(os.Args) > 1 { s.cache = make(map[string]string) }; return nil`, ""},
		"loop":    {`s := &server{}; for range 3 { if preload { s.cache = make(map[string]string) }; s.start() }; return nil`, ""},
		"between": {`s := &server{}; if preload { s.cache = map[string]string{"a": "b"} }; s.read(); s.cache = make(map[string]string); return s`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := confidenceOf(t, report.RuleLazyInitRace, map[string]string{"main.go": strings.Replace(code, "BODY", tc.body, 1)})
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestTwoLocksOfOneType tests that a lock order names the lock of the correct object if a function takes the same field of two objects.
func TestTwoLocksOfOneType(t *testing.T) {
	t.Parallel()
	const shared = `package shared

import "sync"

type Part struct{ Mu sync.Mutex }

type State struct {
	A, B *Part
	Top  sync.Mutex
}
`
	const touch = `package touch

import "example.com/app/shared"

func Touch(s *shared.State) {
	BODY
}
`
	const main = `package main

import (
	"net/http"

	"example.com/app/shared"
	"example.com/app/touch"
)

type server struct{ s *shared.State }

func (v *server) down(http.ResponseWriter, *http.Request) {
	v.s.Top.Lock()
	defer v.s.Top.Unlock()
	touch.Touch(v.s)
}

func (v *server) up(http.ResponseWriter, *http.Request) {
	v.s.B.Mu.Lock()
	defer v.s.B.Mu.Unlock()
	v.s.Top.Lock()
	v.s.Top.Unlock()
}

func main() {
	v := &server{&shared.State{A: &shared.Part{}, B: &shared.Part{}}}
	http.HandleFunc("/down", v.down)
	http.HandleFunc("/up", v.up)
	http.ListenAndServe(":8080", nil)
}
`
	const takeA, takeB = "s.A.Mu.Lock(); s.A.Mu.Unlock()\n", "s.B.Mu.Lock(); s.B.Mu.Unlock()\n"
	for name, tc := range map[string]struct {
		body string
		line int // the line in the body with the lock
	}{
		"first":  {takeB + takeA, 0},
		"second": {takeA + takeB, 1},
		"again":  {takeA + takeB + takeA + takeB, 1},
		"only":   {takeB, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{
				"go.mod": "module example.com/app\n\ngo 1.24\n", "main.go": main, "shared/shared.go": shared,
				"touch/touch.go": strings.Replace(touch, "BODY", tc.body, 1),
			})
			found := clitest.JSONReportIn(t, dir, "--enable="+report.RuleLockOrder, "./...").Findings
			if len(found) != 1 || found[0].Line != 6+tc.line {
				t.Errorf("got %+v, want one finding at line %d", found, 6+tc.line)
			}
		})
	}
}
