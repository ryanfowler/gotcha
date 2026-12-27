package integration

import (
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
		return s.own // likely
	}
	return 0
}

func (s *Stats) Called() int64 { return s.called } // likely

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
		c.Limit++ // likely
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
		{report.RuleRequestRace, "loop.go", 9, "The argument refresh can be true at this time."},
		{report.RuleGoroutineRace, "main.go", 32, ""},
		{report.RuleMixedAtomic, "stats.go", 18, ""},
		{report.RuleMixedAtomic, "stats.go", 22, "The condition at stats.go:21 can be true at this time."},
		{report.RuleMixedAtomic, "stats.go", 27, "The condition at main.go:36 can be true at this time."},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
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
