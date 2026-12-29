package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUnusedRegistration tests handlers that no run of the program gives to a server.
func TestUnusedRegistration(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{
		"main.go": `package main

import (
	"net/http"
	"os"
)

const debug = false

type server struct{ constant, argument, both, open, setting, on, off, listed, second int }

func (s *server) byConstant(w http.ResponseWriter, r *http.Request) { s.constant++ }
func (s *server) byArgument(w http.ResponseWriter, r *http.Request) { s.argument++ }
func (s *server) inBoth(w http.ResponseWriter, r *http.Request)     { s.both++ }
func (s *server) byOpen(w http.ResponseWriter, r *http.Request)     { s.open++ }
func (s *server) bySetting(w http.ResponseWriter, r *http.Request)  { s.setting++ }
func (s *server) turnOn(w http.ResponseWriter, r *http.Request)     { s.on++ }
func (s *server) turnOff(w http.ResponseWriter, r *http.Request)    { s.off++ }
func (s *server) inList(w http.ResponseWriter, r *http.Request)     { s.listed++ }
func (s *server) bySecond(w http.ResponseWriter, r *http.Request)   { s.second++ }

type object struct{ n int }

func (o *object) ServeHTTP(w http.ResponseWriter, r *http.Request) { o.n++ }

func (s *server) register(port int) {
	if port == 0 {
		return
	}
	http.HandleFunc("/argument", s.byArgument)
}

// one gets both values, in a loop.
func (s *server) one(on bool) {
	if on {
		http.HandleFunc("/on", s.turnOn)
	} else {
		http.HandleFunc("/off", s.turnOff)
	}
}

func (s *server) mode(m int) {
	switch m {
	case 1, 2:
		http.HandleFunc("/list", s.inList)
	}
}

// secondPort gets the port 0 from one call, and a different port from the other one.
func (s *server) secondPort(port int) {
	if port == 0 {
		return
	}
	http.HandleFunc("/second", s.bySecond)
}

func main() {
	s := &server{}
	if debug {
		http.HandleFunc("/constant", s.byConstant)
		http.Handle("/object", &object{})
		http.HandleFunc("/both", s.inBoth)
	}
	s.register(0)
	for _, on := range []bool{true, false} {
		s.one(on)
	}
	for _, m := range []int{1, 3} {
		s.mode(m)
	}
	s.secondPort(0)
	s.secondPort(80)
	http.HandleFunc("/both/", s.inBoth)
	http.HandleFunc("/open", s.byOpen)
	if os.Getenv("SETTING") != "" {
		http.HandleFunc("/setting", s.bySetting)
	}
	http.ListenAndServe(":80", nil)
}
`,
	})
	want := map[string]bool{"(*server).inBoth": true, "(*server).byOpen": true, "(*server).bySetting": true,
		"(*server).turnOn": true, "(*server).turnOff": true, "(*server).inList": true, "(*server).bySecond": true}
	// gotcha does not know that one of the calls of a function is enough for a condition about its parameter.
	likely := map[string]bool{"(*server).turnOn": true, "(*server).turnOff": true, "(*server).inList": true, "(*server).bySecond": true}
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=request-race", "./...").Findings {
		if !want[f.Symbol] || likely[f.Symbol] != (f.Confidence == report.ConfidenceLikely) {
			t.Errorf("%s is %s: %s", f.Symbol, f.Confidence, f.Assumptions)
		}
		delete(want, f.Symbol)
	}
	for symbol := range want {
		t.Errorf("no finding for %s", symbol)
	}
}

// TestPlaceOfRegistration tests the ways of a handler to a server. A run must get to the place that gives the handler to the server, and
// not only to the place that names the handler.
func TestPlaceOfRegistration(t *testing.T) {
	t.Parallel()
	forms := map[string]string{
		"early":    `h := http.HandlerFunc(s.get); if COND { http.Handle("/", h) }`,
		"object":   `var h http.Handler = s; if COND { http.Handle("/", h) }`,
		"wrapped":  `h := wrap(s.get); if COND { http.Handle("/", h) }`,
		"nested":   `if COND { http.Handle("/", wrap(s.auth(s.get))) }`,
		"inside":   `on := COND; http.Handle("/", only(on, s.get))`,
		"same":     `h := traced(s); if COND { http.Handle("/", h) }`,
		"chosen":   `var h http.HandlerFunc = s.idle; if COND { h = s.get }; http.Handle("/", h)`,
		"stripped": `h := http.StripPrefix("/a", http.HandlerFunc(s.get)); if COND { http.Handle("/", h) }`,
		"table":    `t := map[string]http.HandlerFunc{"/": s.get}; if COND { for p, h := range t { http.HandleFunc(p, h) } }`,
		"list":     `var t []route; t = append(t, route{"/", s.get}); if COND { for _, r := range t { http.HandleFunc(r.path, r.h) } }`,
		"field":    `o := &pair{s.get, s.idle}; o.add(COND)`,
		"captured": `h := http.HandlerFunc(s.get); add := func() { if COND { http.Handle("/", h) } }; add()`,
		"argument": `add(s.get, COND)`,
		"result":   `h := s.handler(); if COND { http.Handle("/", h) }`,
		"literal":  `h := s.literal(); if COND { http.Handle("/", h) }`,
		"both":     `s.both(); if COND { http.Handle("/", s.both()) }`,
		"results":  `h, err := s.checked(); if err == nil && COND { http.Handle("/", h) }`,
		"queue":    `var h queue.Handler = s; if COND { q := &queue.Server{Handler: h, Lines: bufio.NewScanner(os.Stdin)}; q.Run() }`,
	}
	functions := map[string]string{
		"result": `
func (s *server) handler() http.Handler { return http.HandlerFunc(s.get) }
`,
		"literal": `
func (s *server) literal() http.HandlerFunc { return func(w http.ResponseWriter, r *http.Request) { s.n++ } }
`,
		"both": `
func (s *server) both() http.Handler { return wrap(s.get) }
`,
		"results": `
func (s *server) checked() (http.Handler, error) {
	_, err := os.Stat("config")
	return http.HandlerFunc(s.get), err
}
`,
	}
	conditions := map[string]string{"off": "debug", "on": `os.Getenv("SETTING") != ""`, "unknown": "limit.Reached(len(os.Args))"}
	files := map[string]string{
		"limit/limit.go": `package limit

// Reached is false for each n, but the search does not know this.
func Reached(n int) bool {
	sum := 0
	for i := range n {
		sum += i * i
	}
	return sum < 0
}
`,
	}
	for form, code := range forms {
		for name, condition := range conditions {
			files[form+name+"/main.go"] = `package main

import (
	"bufio"
	"net/http"
	"os"

	"example.com/demo/limit"
	"example.com/demo/queue"
)

const debug = false

var (
	_ = limit.Reached
	_ queue.Server
	_ bufio.Scanner
	_ = os.Args
)

type server struct{ n int }

func (s *server) get(w http.ResponseWriter, r *http.Request)       { s.n++ }
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.n++ }
func (s *server) Handle(line string)                               { s.n++ }
func (s *server) idle(w http.ResponseWriter, r *http.Request)      {}

func wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { next(w, r) }
}

func (s *server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Token") == "" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func only(on bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if on {
			next(w, r)
		}
	}
}

func traced(next http.Handler) http.Handler { return next }

type route struct {
	path string
	h    http.HandlerFunc
}
` + functions[form] + `

type pair struct{ get, idle http.HandlerFunc }

func (p *pair) add(on bool) {
	http.HandleFunc("/idle", p.idle)
	if on {
		http.HandleFunc("/", p.get)
	}
}

func add(h http.HandlerFunc, on bool) {
	if on {
		http.HandleFunc("/", h)
	}
}

func main() {
	s := &server{}
	` + strings.ReplaceAll(code, "COND", condition) + `
	http.ListenAndServe(":80", nil)
}
`
		}
	}
	files["queue/queue.go"] = `package queue

import "bufio"

type Handler interface{ Handle(line string) }

type Server struct {
	Handler Handler
	Lines   *bufio.Scanner
}

func (s *Server) Run() {
	for s.Lines.Scan() {
		go s.Handler.Handle(s.Lines.Text())
	}
}
`
	found := make(map[string]string)
	for _, f := range clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=request-race", "./...").Findings {
		if f.Rule == report.RuleRequestRace {
			found[filepath.Base(filepath.Dir(f.File))] = string(f.Confidence)
		}
	}
	direct := map[string]bool{"early": true, "object": true, "stripped": true, "queue": true, "wrapped": true, "nested": true, "inside": true,
		"same": true, "result": true, "literal": true, "both": true}
	for form := range forms {
		for name, want := range map[string]string{"off": "", "on": string(report.ConfidenceProven), "unknown": string(report.ConfidenceLikely)} {
			got := found[form+name]
			if !direct[form] && got == string(report.ConfidenceLikely) {
				continue // gotcha does not follow the handler
			}
			if got != want {
				t.Errorf("%s with the condition %q is %q, want %q", form, conditions[name], got, want)
			}
		}
	}
}

// TestHandlerWithoutRun tests functions that get or return a handler, but no request gets to it. Thus no finding can be proven.
func TestHandlerWithoutRun(t *testing.T) {
	t.Parallel()
	const literal = "return func(w http.ResponseWriter, r *http.Request) { next(w, r) }"
	files := make(map[string]string)
	for name, tc := range map[string]struct{ wrap, code string }{
		"other":        {`if !debug { return idle }; return next`, `http.Handle("/", wrap(s.get))`},
		"replaced":     {`if !debug { next = idle }; return next`, `http.Handle("/", wrap(s.get))`},
		"overwritten":  {`next = idle; ` + literal, `http.Handle("/", wrap(s.get))`},
		"dropped":      {`return func(w http.ResponseWriter, r *http.Request) { println(next == nil) }`, `http.Handle("/", wrap(s.get))`},
		"constant":     {`return func(w http.ResponseWriter, r *http.Request) { if debug { next(w, r) } }`, `http.Handle("/", wrap(s.get))`},
		"unused":       {`return func(w http.ResponseWriter, r *http.Request) { f := func() { next(w, r) }; println(f == nil) }`, `http.Handle("/", wrap(s.get))`},
		"panics":       {`if !debug { panic("off") }; ` + literal, `defer func() { recover(); http.ListenAndServe(":81", nil) }(); http.Handle("/", wrap(s.get))`},
		"unregistered": {literal, `println(wrap(s.get) == nil)`},
		"discarded":    {literal, `wrap(s.get)`},
		"uncalled":     {literal, `if debug { http.Handle("/", wrap(s.get)) }`},
		"result":       {literal, `println(s.handler() == nil)`},
		"onecaller":    {literal, `println(s.handler() == nil); if off { http.Handle("/", s.handler()) }`},
		"variable":     {literal, `var h func(http.ResponseWriter, *http.Request) = idle; if off { h = s.get }; http.HandleFunc("/", h)`},
		"replacedvar":  {literal, `var h http.HandlerFunc = s.get; if !off { h = idle }; http.Handle("/", h)`},
	} {
		files[name+"/main.go"] = `package main

import "net/http"

const debug = false

var off = false

type server struct{ n int }

func (s *server) get(w http.ResponseWriter, r *http.Request) { s.n++ }
func (s *server) handler() http.HandlerFunc                  { return s.get }
func idle(w http.ResponseWriter, r *http.Request)            {}

func wrap(next http.HandlerFunc) http.HandlerFunc { ` + tc.wrap + ` }

func main() {
	s := &server{}
	` + tc.code + `
	http.ListenAndServe(":80", nil)
}
`
	}
	for _, f := range clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=request-race", "./...").Findings {
		if f.Rule == report.RuleRequestRace && f.Confidence == report.ConfidenceProven {
			t.Errorf("%s is proven", f.File)
		}
	}
}
