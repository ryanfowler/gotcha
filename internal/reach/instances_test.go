package reach

import (
	"fmt"
	"strings"
	"testing"
)

// TestOneObject checks when the program makes only one object of a type.
func TestOneObject(t *testing.T) {
	const store = `package store

type Store struct{ n int }

func New() *Store { return &Store{} }

func Copy(v any) any { return v }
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

var current *app

func use(a *app) { current = a }
`
	// many has more functions that make an object than the summary names. A command runs only the last one.
	many := "func init() { last = &app{} }"
	for i := range 2 * maxMakings {
		many = fmt.Sprintf("func other%d() { last = &app{} }\n\n", i) + many
	}
	const again = "func again(v any) any { return reflect.New(reflect.TypeOf(v).Elem()).Interface() }"
	for _, tc := range []struct {
		name, more string // more is the text of another file of package main
		one        map[string]bool
	}{
		{"one of each", "", map[string]bool{"store.Store": true, "main.app": true, "main.part": true}},
		{"a second call", "func init() { last = store.New() }", map[string]bool{"main.app": true, "main.part": true}},
		{"a call for a package variable", "var again = store.New()", map[string]bool{"main.app": true, "main.part": true}},
		{"a second place", "func init() { last = &app{} }", map[string]bool{"store.Store": true}},
		{"a second call that no command runs", "func other() { last = store.New() }", map[string]bool{"store.Store": true, "main.app": true, "main.part": true}},
		{"a second place that no command runs", "func other() { last = &app{} }", map[string]bool{"store.Store": true, "main.app": true, "main.part": true}},
		{"a list that no command makes", "func other() { last = make([]app, 3) }", map[string]bool{"store.Store": true, "main.app": true, "main.part": true}},
		{"a method that a command possibly runs", "type maker struct{}\n\nfunc (maker) String() string { last = &app{}; return \"\" }\n\nfunc init() { last = maker{} }", map[string]bool{"store.Store": true}},
		{"many places", many, map[string]bool{"store.Store": true}},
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
		{"a generic function with pointers", "func decode[T any]() (t T) { return t }\n\nfunc init() { last = decode[[]*store.Store]() }", map[string]bool{"main.app": true, "main.part": true}},
		{"a copy of a list", "func init() { current = slices.Clone([]*app{current})[0] }", map[string]bool{"store.Store": true, "main.app": true, "main.part": true}},
		{"reflection for other values", again + "\n\nfunc init() { last = again(1); fmt.Println(current) }", map[string]bool{"store.Store": true, "main.app": true, "main.part": true}},
		{"reflection for a value", again + "\n\nfunc init() { last = again(current) }", nil}, // also for the parts of the value
		{"reflection for a function", again + "\n\nfunc init() { last = again(use) }", nil},
		{"reflection for a type argument", "func init() { last = reflect.New(reflect.TypeFor[app]().Field(0).Type.Elem()).Interface() }", nil},
		{"reflection for a part", again + "\n\ntype first struct{ list []second }\n\ntype second struct{ s map[string]*store.Store }\n\nfunc init() { last = again(first{}) }", map[string]bool{"main.app": true, "main.part": true}},
		{"an embedded type that is not exported", "type holder struct{ inner }\n\ntype inner struct{ S *store.Store }\n\nfunc fill(v any) {}\n\nfunc init() { fill(&holder{}) }", map[string]bool{"main.app": true, "main.part": true}},
		{"an error that keeps a value", again + "\n\nfunc (*app) Error() string { return \"\" }\n\nfunc init() { last = again(errors.Unwrap(fmt.Errorf(\"%w\", current))) }", nil},
		{"a value with many levels", "type a struct{ B *b }\n\ntype b struct{ C []c }\n\ntype c struct{ D map[string]d }\n\ntype d struct{ S *store.Store }\n\nfunc fill(v any) {}\n\nfunc init() { fill(&a{}) }", map[string]bool{"main.app": true, "main.part": true}},
		{"reflection for a value behind an interface", again + "\n\ntype thing interface{ do() }\n\nfunc (*app) do() {}\n\nfunc init() { var t thing = current; last = again(t) }", nil},
		{"reflection for an error", again + "\n\nfunc (*app) Error() string { return \"\" }\n\nfunc init() { var err error = current; last = again(err) }", nil},
		{"reflection for another interface of an error", again + "\n\nfunc (*app) Error() string { return \"\" }\n\nfunc (*app) String() string { return \"\" }\n\nfunc init() { var err error = current; last = again(err.(fmt.Stringer)) }", nil},
		{"reflection for an alias of an interface", again + "\n\nfunc (*app) Error() string { return \"\" }\n\nfunc (*app) String() string { return \"\" }\n\ntype failure = error\n\ntype text = fmt.Stringer\n\nfunc init() { var err failure = current; last = again(err.(text)) }", nil},
		{"an object with an alias of its type", "type same = app\n\nfunc init() { last = &same{} }", map[string]bool{"store.Store": true}},
		{"a text of a value", "func init() { fmt.Println(current) }", map[string]bool{"store.Store": true, "main.app": true, "main.part": true}},
		{"other code gets a value", "func init() { last = store.Copy(current) }", map[string]bool{"store.Store": true, "main.part": false}},
		{"a local value", "func init() { var p part; p.n++; println(p.n) }", map[string]bool{"store.Store": true, "main.app": true, "main.part": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			more := "package main\n"
			for _, pkg := range []string{"errors", "fmt", "reflect", "slices", "store"} {
				if strings.Contains(tc.more, pkg+".") {
					more += fmt.Sprintf("\nimport %q\n", pkg)
				}
			}
			more += "\n" + tc.more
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
