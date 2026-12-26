package reach

import (
	"strings"
	"testing"
)

// TestOneObject checks when the program makes only one object of a type.
func TestOneObject(t *testing.T) {
	const store = `package store

type Store struct{ n int }

func New() *Store { return &Store{} }
`
	const main = `package main

import "store"

type app struct {
	s     *store.Store
	inner part
}

type part struct{ n int }

func main() { run() }

func run() {
	a := &app{s: store.New()}
	use(a)
}

var last any

func use(a *app) { last = a }
`
	for _, tc := range []struct {
		name, more string // more is the text of another file of package main
		one        map[string]bool
	}{
		{"one of each", "", map[string]bool{"store.Store": true, "main.app": true, "main.part": true}},
		{"a second call", "func init() { last = store.New() }", map[string]bool{"main.app": true, "main.part": true}},
		{"a call for a package variable", "var again = store.New()", map[string]bool{"main.app": true, "main.part": true}},
		{"a second place", "func init() { last = &app{} }", map[string]bool{"store.Store": true}},
		{"a call in a loop", "func init() { for range 2 { run() } }", nil},
		{"a value", "var f = run", nil},
		{"a loop", "func init() { for range 2 { last = &part{} } }", map[string]bool{"store.Store": true, "main.app": true}},
		{"a list", "var parts = make([]part, 3)", map[string]bool{"store.Store": true, "main.app": true}},
		{"a package variable", "var global app", map[string]bool{"store.Store": true}},
		{"a second run of main", "func again() { main() }", nil},
		{"a function literal of init", "func init() { f := func() { last = &part{} }; f(); f() }", map[string]bool{"store.Store": true, "main.app": true}},
		{"a generic function", "func makeNew[T any]() *T { return new(T) }\n\nfunc init() { last = makeNew[store.Store]() }", map[string]bool{"main.app": true, "main.part": true}},
		{"a list of reflection", "func fill(v any) {}\n\nfunc init() { var list []store.Store; fill(&list) }", map[string]bool{"main.app": true, "main.part": true}},
		{"an exported field", "type config struct{ S *store.Store }\n\nfunc fill(v any) {}\n\nfunc init() { fill(&config{}) }", map[string]bool{"main.app": true, "main.part": true}},
		{"a local value", "func init() { var p part; p.n++; println(p.n) }", map[string]bool{"store.Store": true, "main.app": true, "main.part": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			more := "package main\n\n" + tc.more
			if strings.Contains(tc.more, "store.") {
				more = "package main\n\nimport \"store\"\n\n" + tc.more
			}
			files := map[string]string{"store/store.go": store, "main/main.go": main, "main/more.go": more}
			summaries := []*Summary{analyzeSummary(t, files, "store"), analyzeSummary(t, files, "main")}
			for typ := range map[string]bool{"store.Store": true, "main.app": true, "main.part": true} {
				if got := Join(summaries).oneObject(typ); got != tc.one[typ] {
					t.Errorf("%s: one object is %v, want %v", typ, got, tc.one[typ])
				}
				if JoinPartial(summaries).oneObject(typ) {
					t.Errorf("%s: a partial program shows one object", typ)
				}
			}
		})
	}
}
