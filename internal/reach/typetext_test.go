package reach

import (
	"strings"
	"testing"
)

// TestImplementationWithOtherNames checks that two types which implement an interface both count, also if the code writes their methods, or
// the types themselves, in a different way. If not, a call has a proof with the wrong method.
func TestImplementationWithOtherNames(t *testing.T) {
	t.Parallel()
	const typeA, typeB = "func newA() store { return &a{} }\n", "func newB() store { return &b{} }\n"
	for _, tc := range []struct {
		name, param, a, b string
		code              string
		want              string // the method that the call surely runs
	}{
		{"one text", "v []mode", "v []mode", "v []mode", typeA + typeB, ""},
		{"one type", "v []mode", "v []mode", "v []mode", typeA, "(*main.a).do"},
		{"a different method", "v []mode", "v []mode", "v []int", typeA, "(*main.a).do"},
		{"an alias", "v []mode", "v []mode", "v []alias", typeA + typeB, ""},
		{"an alias in a map", "v map[alias]mode", "v map[mode]alias", "v map[mode]mode", typeA + typeB, ""},
		{"an alias of any", "v []any", "v []any", "v []interface{}", typeA + typeB, ""},
		{"a parameter name", "v func(x int)", "v func(x int)", "v func(y int)", typeA + typeB, ""},
		{"no parameter name", "v func(x int)", "v func(x int)", "v func(int)", typeA + typeB, ""},
		{"types in two functions", "v int", "v int", "v int", "func newA() store { type w struct{ *a }; return w{&a{}} }\nfunc newB() store { type w struct{ *b }; return w{&b{}} }\n", ""},
		{"types in one function", "v int", "v int", "v int", "func newA() store { type w struct{ *a }; if len(os.Args) > 1 { type w struct{ *b }; return w{&b{}} }; return w{&a{}} }\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sum := analyzeSummary(t, map[string]string{"main/main.go": `package main

import "os"

type (
	mode  int
	alias = mode
	store interface{ do(` + tc.param + `) }
	a     struct{}
	b     struct{}
)

func (*a) do(` + tc.a + `) {}
func (*b) do(` + tc.b + `) {}

func run(s store) { s.do(nil0()) }

func main() { _ = os.Args; run(newA()) }
` + tc.code + "\nfunc nil0() (" + tc.param + ") { return }\n"}, "main")
			p := Join([]*Summary{sum})
			methods := p.ifaces["main.store"]
			if len(methods) != 1 || !strings.HasPrefix(methods[0], "do") {
				t.Fatalf("got the methods %q", methods)
			}
			if got := p.implementation("main.store", methods[0]).Func; got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
