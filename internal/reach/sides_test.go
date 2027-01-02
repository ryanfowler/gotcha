package reach

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
)

// TestStartsBoth checks that two runs do not meet if the program starts only one of them, and that there is a doubt if the conditions around the
// two starts possibly exclude each other.
func TestStartsBoth(t *testing.T) {
	const lib = `package lib

import "net/http"

type Store struct{ n int }

var (
	_       http.Handler
	Default Store
	ticks   chan bool
)

func (s *Store) get() int { return s.n }
func (s *Store) set()     { s.n++ }
`
	const starts = `
func get(http.ResponseWriter, *http.Request) { Default.get() }
func loop()                                   { for range ticks { Default.set() } }

func Serve() { http.HandleFunc("/get", get) }
func Work()  { go loop() }
`
	const functions = `
func Get(http.ResponseWriter, *http.Request) { Default.get() }
func Loop()                                   { for range ticks { Default.set() } }
func Set()                                    { Default.set() }
`
	const again = "func start(serve bool) { if serve { lib.Serve() } else { lib.Work() } }"
	const elsewhere = "func serve() { http.HandleFunc(\"/get\", lib.Get) }\nfunc work() { go lib.Loop() }"
	const callback = "\nvar kept func(bool)\nfunc run(f func(bool)) { kept = f }"
	for _, tc := range []struct {
		name, first, second string // the code of two commands; second can be empty
		more                string // more code of the first command
		meet, doubt         bool
	}{
		{name: "both", first: "lib.Serve(); lib.Work()", meet: true},
		{name: "a selection", first: "if local { lib.Serve() } else { lib.Work() }"},
		{name: "a return", first: "if local { lib.Serve(); return }; lib.Work()"},
		{name: "two selections", first: "if local { lib.Serve() }; if !local { lib.Work() }", meet: true, doubt: true},
		{name: "one selection of both", first: "if local { lib.Serve() }; if local { lib.Work() }", meet: true},
		{name: "two selections of different variables", first: "if local { lib.Serve() }; if !long { lib.Work() }", meet: true},
		{name: "a start in the first of two selections", first: "if !local { lib.Serve() }; if !local { println() }; lib.Work()", meet: true},
		{name: "two modes", first: `if mode == "a" { lib.Serve() }; if mode == "b" { lib.Work() }`, meet: true, doubt: true},
		{name: "two selections after one", first: "if local { lib.Serve(); if !local { println() }; lib.Work() }", meet: true},
		{name: "two selections in two functions", first: "if local { lib.Serve() }; work()", more: "func work() { if !local { lib.Work() } }", meet: true, doubt: true},
		{name: "one selection in two functions", first: "if local { lib.Serve() }; work()", more: "func work() { if local { lib.Work() } }", meet: true},
		{name: "a handler of a different package", first: "serve(); work()", more: elsewhere, meet: true},
		{name: "a selection of a handler of a different package", first: "if local { serve() } else { work() }", more: elsewhere},
		{name: "two selections of a handler of a different package", first: "if local { serve() }; if !local { work() }", more: elsewhere, meet: true, doubt: true},
		{name: "a selection of a goroutine of a different package", first: "if local { go lib.Loop() } else { serve() }", more: elsewhere},
		{name: "a goroutine of a different package with a return", first: "if local { go lib.Loop(); select {} }; serve()", more: elsewhere},
		{name: "a goroutine of a different package in a switch", first: `switch mode { case "a": go lib.Loop(); case "b": println(); default: serve() }`, more: elsewhere},
		{name: "a goroutine of a different package in both branches", first: "if local { go lib.Loop() } else { go lib.Loop(); serve() }", more: elsewhere, meet: true},
		{name: "a goroutine of a different package before a selection", first: "go lib.Loop(); if local { serve() }", more: elsewhere, meet: true},
		{name: "two selections of a goroutine of a different package", first: "if local { go lib.Loop() }; if !local { serve() }", more: elsewhere, meet: true, doubt: true},
		{name: "a selection in a loop", first: "for range 2 { if local { lib.Serve() } else { lib.Work() } }", meet: true},
		{name: "a goroutine of a different package in both branches in a loop", first: `for range 2 { if local { go lib.Loop(); local = false } else { go lib.Loop(); http.HandleFunc("/get", lib.Get) } }`, meet: true},
		{name: "a goroutine in both branches in a loop", first: `for range 2 { if local { go loop(); local = false } else { go loop(); http.HandleFunc("/get", lib.Get) } }`, more: "var events chan bool\nfunc loop() { for range events { lib.Set() } }", meet: true},
		{name: "a selection in a function", first: "start(local)", more: again},
		{name: "a selection in a function with two calls", first: "start(true); start(false)", more: again, meet: true},
		{name: "a selection in a function value", first: "f := start; run(f)", more: again + callback, meet: true, doubt: true},
		{name: "a selection in a function literal", first: "run(func(bool) { if local { lib.Serve() } else { lib.Work() } })", more: callback, meet: true, doubt: true},
		{name: "a selection in a function of a function value", first: "run(func(bool) { start(local) })", more: again + callback, meet: true, doubt: true},
		{name: "a selection in a method of an interface", first: "var c command = cmd{}; c.run()", more: "type command interface{ run() }\ntype cmd struct{}\nfunc (cmd) run() { if local { lib.Serve() } else { lib.Work() } }", meet: true, doubt: true},
		{name: "both in a function value", first: "run(both)", more: "func both(bool) { lib.Serve(); if local { lib.Work() } }" + callback, meet: true},
		{name: "a selection in a function value that the code also calls two times", first: "run(start); start(true); start(false)", more: again + callback, meet: true},
		{name: "a selection in a literal of a function with two calls", first: "two(); two()", more: "func two() { start(local); run(start) }\n" + again + callback, meet: true},
		{name: "a selection in a request handler", first: `http.HandleFunc("/", func(http.ResponseWriter, *http.Request) { start(local) })`, more: again, meet: true},
		{name: "two function values", first: "run(func(bool) { lib.Serve() }); run(func(bool) { lib.Work() })", more: callback, meet: true, doubt: true},
		{name: "a function value and a call", first: "run(func(bool) { lib.Serve() }); lib.Work()", more: callback, meet: true},
		{name: "a function value in a function value", first: "run(func(bool) { lib.Serve(); run(func(bool) { lib.Work() }) })", more: callback, meet: true},
		{name: "a second registration", first: "if local { lib.Serve() } else { lib.Work(); lib.Serve() }", meet: true},
		{name: "two commands", first: "lib.Serve()", second: "lib.Work()"},
		{name: "two commands with a handler of a different package", first: `http.HandleFunc("/get", lib.Get)`, second: "go lib.Loop()"},
		{name: "one command with a handler of a different package", first: `http.HandleFunc("/get", lib.Get); go lib.Loop()`, second: "go lib.Loop()", meet: true},
		{name: "two commands, one with both", first: "lib.Serve()", second: "lib.Work(); lib.Serve()", meet: true},
		{name: "an init function", first: "lib.Serve()", more: "func init() { lib.Work() }", meet: true},
		{name: "code that no command runs", first: "if local { lib.Serve() } else { lib.Work() }", more: "func other() { lib.Serve(); lib.Work() }"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := func(code string) string {
				return "package main\n\nimport (\n\"lib\"\n\"net/http\"\n)\n\nvar _ http.Handler\nvar mode = lib.Default.String()\nvar local, long = len(mode) > 0, len(mode) > 1\n\nfunc main() { " + code + " }\n"
			}
			more := starts
			if strings.Contains(tc.first+tc.more, "lib.Get") { // the package lib gives its functions to the command
				more = functions
			}
			files := map[string]string{"lib/lib.go": lib + more + "\nfunc (s *Store) String() string { return \"\" }\n", "a/main.go": command(tc.first) + tc.more}
			packages := []string{"lib", "a"}
			if tc.second != "" {
				files["b/main.go"], packages = command(tc.second), append(packages, "b")
			}
			var summaries []*Summary
			for _, pkg := range packages {
				summaries = append(summaries, analyzeSummary(t, files, pkg))
			}
			meet, doubt := false, true
			p := Join(summaries)
			for m := range p.meetings(claim.Access{Place: claim.Place{Func: "(*lib.Store).get"}}, claim.Access{Place: claim.Place{Func: "(*lib.Store).set"}}) {
				_, needs := p.startsBoth(m.a, m.b)
				meet, doubt = true, doubt && needs != ""
			}
			if doubt = doubt && meet; doubt != tc.doubt {
				t.Errorf("a doubt about the starts: %v, want %v", doubt, tc.doubt)
			}
			if meet != tc.meet {
				t.Errorf("the runs meet: %v, want %v", meet, tc.meet)
			}
		})
	}
}

// TestOpposedOnlyForStarts checks that a summary has the opposite sides of a function only if two of its places can lead to a run. A long
// function that examines a configuration has very many opposite sides.
func TestOpposedOnlyForStarts(t *testing.T) {
	sum := analyzeSummary(t, map[string]string{
		"p/p.go": `package p

import "errors"

type config struct{ a, b int }

func validate(c *config) error {
	if c.a > 0 && c.b == 1 {
		return errors.New("a")
	}
	if c.a < 0 && c.b == 2 {
		return fail()
	}
	return nil
}

func fail() error { return errors.New("b") }

func work() {}

func run() { go work() }

func leads() { run() }

func start(c *config) {
	if c.a > 0 {
		run()
	}
	if c.a < 0 {
		go work()
	}
	if c.a == 0 {
		fail()
	}
}

func startIndirectly(c *config) {
	if c.a > 0 {
		leads()
	}
	if c.a < 0 {
		leads()
	}
}

func startOnce(c *config) {
	if c.a > 0 {
		fail()
	}
	if c.a < 0 {
		leads()
	}
}
`}, "p")
	if got, want := slices.Sorted(maps.Keys(sum.Opposed)), []string{"p.start", "p.startIndirectly"}; !slices.Equal(got, want) {
		t.Errorf("the summary has opposite sides for %v, want %v", got, want)
	}
	if got := len(sum.Opposed["p.start"]); got != 1 {
		t.Errorf("start has %d pairs of opposite sides, want 1: %v", got, sum.Opposed["p.start"])
	}
}
