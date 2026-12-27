package integration

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestWayToAccess checks that a claim of one package also tells the conditions around its accesses, and those around the calls and the
// go statements of other packages that lead to them.
func TestWayToAccess(t *testing.T) {
	clitest.Module(t, map[string]string{
		"stats/stats.go": `package stats

import "sync/atomic"

type Stats struct {
	On                         bool
	always, own, called, never int64
	off                        bool
}

func (s *Stats) Hit() {
	atomic.AddInt64(&s.always, 1)
	atomic.AddInt64(&s.own, 1)
	atomic.AddInt64(&s.called, 1)
	atomic.AddInt64(&s.never, 1)
}

func (s *Stats) Always() int64 { return s.always } // proven

func (s *Stats) Own() int64 {
	if s.On {
		return s.own // proven: the program gets On from the environment
	}
	return 0
}

func (s *Stats) Called() int64 { return s.called } // proven

func (s *Stats) Never() int64 {
	if s.off {
		return s.never
	}
	return 0
}
`,
		"loop/loop.go": `package loop

import "time"

type Config struct{ Limit, Off int }

func Refresh(c *Config) {
	for range time.Tick(time.Second) {
		c.Limit++ // proven
	}
}
`,
		"main.go": `package main

import (
	"fmt"
	"net/http"
	"os"

	"example.com/demo/loop"
	"example.com/demo/stats"
)

type server struct {
	s *stats.Stats
	c *loop.Config
}

func main() {
	sv := &server{s: &stats.Stats{On: os.Getenv("ON") != ""}, c: &loop.Config{}}
	sv.start(os.Getenv("LOOP") != "")
	http.HandleFunc("/hit", sv.hit)
	http.HandleFunc("/show", sv.show)
	http.HandleFunc("/limit", sv.limit)
	http.ListenAndServe("localhost:0", nil)
}

func (sv *server) start(refresh bool) {
	if refresh {
		go loop.Refresh(sv.c)
	}
}

func (sv *server) hit(w http.ResponseWriter, r *http.Request) { sv.s.Hit() }

func (sv *server) show(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, sv.s.Always(), sv.s.Own(), sv.s.Never())
	if sv.s.On {
		fmt.Fprintln(w, sv.s.Called())
	}
}

func (sv *server) limit(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, sv.c.Limit) }
`,
	})
	type found struct {
		rule       string
		file       string
		line       int
		assumption string
	}
	var got []found
	for _, f := range clitest.JSONReport(t, "--enable=races", "./...").Findings {
		assumption := ""
		if f.Confidence != report.ConfidenceProven {
			assumption = f.Assumptions[0]
		}
		got = append(got, found{f.Rule, filepath.Base(f.File), f.Line, assumption})
	}
	want := []found{
		{report.RuleRequestRace, "loop.go", 9, ""},
		{report.RuleGoroutineRace, "main.go", 32, ""},
		{report.RuleMixedAtomic, "stats.go", 18, ""},
		{report.RuleMixedAtomic, "stats.go", 22, ""},
		{report.RuleMixedAtomic, "stats.go", 27, ""},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// TestWayThroughPackages checks that gotcha decides the conditions on a way through two packages, also if the cache has the results of a package
// from a run in which no code asked for them.
func TestWayThroughPackages(t *testing.T) {
	const before, after = `package main

import "example.com/demo/store"

func main() { println(store.New()) }
`, `package main

import (
	"net/http"

	"example.com/demo/store"
)

type server struct{ s *store.Store }

func (sv *server) serve(w http.ResponseWriter, r *http.Request) {
	sv.s.Limit++
	sv.s.Hit()
	sv.s.Miss()
	sv.s.Print()
}

func main() {
	sv := &server{store.New()}
	http.HandleFunc("/", sv.serve)
	http.ListenAndServe("localhost:0", nil)
}
`
	dir := clitest.Module(t, map[string]string{"main.go": before, "store/store.go": `package store

import (
	"fmt"
	"os"
)

type Store struct {
	Limit        int
	hits, misses int
	off          bool
}

func New() *Store { return &Store{} }

func (s *Store) Hit() {
	if os.Getenv("HITS") != "" {
		s.hits++
	}
}

func (s *Store) Miss() {
	if s.off { // no code sets it
		s.misses++
	}
}

func (s *Store) Print() {
	if os.Getenv("PRINT") != "" {
		fmt.Println(s.Limit)
	}
}
`})
	cache := "--cache-dir=" + t.TempDir()
	if f := clitest.JSONReport(t, "--enable=request-race", cache, "./...").Findings; len(f) > 0 {
		t.Fatalf("a finding in a program without requests: %+v", f)
	}
	clitest.Write(t, filepath.Join(dir, "main.go"), after)
	for _, flag := range []string{cache, cache, "--cache=false"} {
		var got []string
		for _, f := range clitest.JSONReport(t, "--enable=request-race", flag, "./...").Findings {
			got = append(got, fmt.Sprintf("%s:%d %s", filepath.Base(f.File), f.Line, f.Confidence))
		}
		if want := []string{"main.go:12 proven", "store.go:18 proven"}; !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", flag, got, want)
		}
	}
}

// TestWayToOneObject checks that gotcha decides the conditions of two runs of which only the complete program shows that they use one object.
func TestWayToOneObject(t *testing.T) {
	clitest.Module(t, map[string]string{"main.go": `package main

import (
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
)

type stats struct{ hits int64 }

func (s *stats) hit() { atomic.AddInt64(&s.hits, 1) }

func (s *stats) show() int64 { return s.hits } // proven

type writer struct{ s *stats }

func (h *writer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("HIT") != "" {
		h.s.hit()
	}
}

type reader struct{ all *stats }

func (h *reader) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("SHOW") != "" {
		fmt.Fprintln(w, h.all.show())
	}
}

func main() {
	s := &stats{}
	http.Handle("/hit", &writer{s})
	http.Handle("/show", &reader{s})
	http.ListenAndServe("localhost:0", nil)
}
`})
	var got []string
	for _, f := range clitest.JSONReport(t, "--enable="+report.RuleMixedAtomic, "./...").Findings {
		got = append(got, fmt.Sprintf("%s:%d %s %q", filepath.Base(f.File), f.Line, f.Confidence, f.Assumptions))
	}
	if want := []string{"main.go:14 proven []"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestWayOfEnvironment checks that the user decides an environment variable, but only if no other code of the program examines or sets it.
func TestWayOfEnvironment(t *testing.T) {
	clitest.Module(t, map[string]string{"one/main.go": `package main

import "os"

func main() {
	if os.Getenv("COUNT") == "" {
		return
	}
	n := 0
	go func() { n++ }() // proven
	println(n)
}
`, "two/main.go": `package main

import "os"

func init() {
	if os.Getenv("COUNT") != "" {
		os.Exit(1)
	}
}

func main() {
	if os.Getenv("COUNT") == "" {
		return
	}
	n := 0
	go func() { n++ }() // likely
	println(n)
}
`})
	var got []string
	for _, f := range clitest.JSONReport(t, "--enable=races", "./...").Findings {
		got = append(got, filepath.Base(filepath.Dir(f.File))+" "+f.Rule+" "+f.Confidence)
	}
	want := []string{"one goroutine-race " + report.ConfidenceProven, "two goroutine-race " + report.ConfidenceLikely}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
