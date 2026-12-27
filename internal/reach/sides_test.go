package reach

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
)

// TestSelects checks that two runs do not meet if the program starts only one of them.
func TestSelects(t *testing.T) {
	const lib = `package lib

import "net/http"

type Store struct{ n int }

var (
	Default Store
	ticks   chan bool
)

func get(http.ResponseWriter, *http.Request) { Default.get() }
func loop()                                   { for range ticks { Default.set() } }

func (s *Store) get() int { return s.n }
func (s *Store) set()     { s.n++ }

func Serve() { http.HandleFunc("/get", get) }
func Work()  { go loop() }
`
	const again = "func start(serve bool) { if serve { lib.Serve() } else { lib.Work() } }"
	for _, tc := range []struct {
		name, first, second string // the code of two commands; second can be empty
		more                string // more code of the first command
		meet                bool
	}{
		{name: "both", first: "lib.Serve(); lib.Work()", meet: true},
		{name: "a selection", first: "if local { lib.Serve() } else { lib.Work() }"},
		{name: "a return", first: "if local { lib.Serve(); return }; lib.Work()"},
		{name: "two selections", first: "if local { lib.Serve() }; if !local { lib.Work() }", meet: true}, // the conditions are for package outcome
		{name: "a selection in a loop", first: "for range 2 { if local { lib.Serve() } else { lib.Work() } }", meet: true},
		{name: "a selection in a function", first: "start(local)", more: again},
		{name: "a selection in a function with two calls", first: "start(true); start(false)", more: again, meet: true},
		{name: "a second registration", first: "if local { lib.Serve() } else { lib.Work(); lib.Serve() }", meet: true},
		{name: "two commands", first: "lib.Serve()", second: "lib.Work()"},
		{name: "two commands, one with both", first: "lib.Serve()", second: "lib.Work(); lib.Serve()", meet: true},
		{name: "an init function", first: "lib.Serve()", more: "func init() { lib.Work() }", meet: true},
		{name: "code that no command runs", first: "if local { lib.Serve() } else { lib.Work() }", more: "func other() { lib.Serve(); lib.Work() }"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := func(code string) string {
				return "package main\n\nimport \"lib\"\n\nvar local = len(lib.Default.String()) > 0\n\nfunc main() { " + code + " }\n"
			}
			files := map[string]string{"lib/lib.go": lib + "\nfunc (s *Store) String() string { return \"\" }\n", "a/main.go": command(tc.first) + tc.more}
			packages := []string{"lib", "a"}
			if tc.second != "" {
				files["b/main.go"], packages = command(tc.second), append(packages, "b")
			}
			var summaries []*Summary
			for _, pkg := range packages {
				summaries = append(summaries, analyzeSummary(t, files, pkg))
			}
			meet := false
			for range Join(summaries).meetings(claim.Place{Func: "(*lib.Store).get"}, claim.Place{Func: "(*lib.Store).set"}) {
				meet = true
			}
			if meet != tc.meet {
				t.Errorf("the runs meet: %v, want %v", meet, tc.meet)
			}
		})
	}
}
