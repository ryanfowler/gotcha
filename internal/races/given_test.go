package races_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestGivenFunctionRuns checks that a call with a list gives a race, for each form in which the code can name the function that runs. The
// function that the call gives is often not the one that makes the access: the compiler makes a wrapper, or the function calls a different
// one. A second call gives no list and a different function.
func TestGivenFunctionRuns(t *testing.T) {
	t.Parallel()
	const proven, likely = report.ConfidenceProven, report.ConfidenceLikely
	cases := []struct{ name, before, fn, code, want string }{
		{"Literal", "", "func() { s.x++ }", "", proven},
		{"Method", "", "s.inc", "", proven},
		{"LiteralOfMethod", "", "func() { s.inc() }", "", proven},
		{"LiteralOfLiteral", "", "func() { func() { s.x++ }() }", "", proven},
		{"LiteralOfFunction", "", "func() { step(s) }", "func step(s *S) { s.inc() }", proven},
		{"MethodOfMethod", "", "s.far", "func (s *S) far() { s.near() }\nfunc (s *S) near() { s.inc() }", proven},
		{"Promoted", "e := E{s}", "e.inc", "type E struct{ *S }", proven},
		{"PromotedPointer", "e := &E{s}", "e.inc", "type E struct{ *S }", proven},
		{"PromotedTwice", "e := &D{E{s}}", "e.inc", "type E struct{ *S }\ntype D struct{ E }", proven},
		{"Generic", "", "func() { bump[int](s) }", "func bump[T any](s *S) { s.x++ }", proven},
		{"Variable", "f := s.inc", "f", "", proven},
		{"VariableLiteral", "f := func() { s.x++ }", "f", "", proven},
		{"InterfaceLiteral", "var i incer = s", "func() { i.inc() }", "type incer interface{ inc() }", proven},
		{"Named", "var a action = s.inc", "a", "type action func()", proven},
		{"Converted", "", "action(s.inc)", "type action func()", proven},
		{"MethodOfFunction", "", "action(s.inc).run", "type action func()\nfunc (a action) run() { a() }", likely},
		{"Field", "h := &holder{s.inc}", "h.fn", "type holder struct{ fn func() }", proven},

		// The search for races does not know these functions.
		{"MethodExpression", "f := (*S).inc", "func() { f(s) }", "", ""},
		{"InterfaceMethod", "var i incer = s", "i.inc", "type incer interface{ inc() }", ""},
		{"Two", "f := s.inc; if !on { f = func() {} }", "f", "", ""},
		{"Made", "", "maker(s)", "func maker(s *S) func() { return s.inc }", ""},
	}
	conditions := []struct{ name, param, loop, runs string }{
		{"List", "list []int", "for range list { go fn() }", "[]int{1, 2}"},
		{"Unknown", "list []int", "for range list { go fn() }", "list"},
		{"Map", "list map[int]int", "for range list { go fn() }", "map[int]int{1: 1, 2: 2}"},
		{"Nested", "list []int", "for range list { go func() { fn() }() }", "list"},
	}
	files, want := make(map[string]string), make(map[string]string)
	var packages []string
	for _, tc := range cases {
		for _, c := range conditions {
			name := tc.name + c.name
			packages, want[name] = append(packages, name), tc.want
			files[name+"/a.go"] = fmt.Sprintf(`package %s

type S struct{ x int }

func (s *S) inc() { s.x++ }

%s

func run(%s, fn func()) { %s }

func Other() { run(nil, func() {}) }

func Test(s *S, list []int, on bool) int { %s; run(%s, %s); return s.x }
`, name, tc.code, c.param, c.loop, tc.before, c.runs, tc.fn)
		}
	}
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	got := make(map[string]string)
	for _, r := range analyzertest.Run(discard{t}, analyzertest.WriteFiles(t, files), analyzer, packages...) {
		for _, f := range r.Result.(*races.Result).Findings {
			if strings.HasSuffix(f.Symbol, "x") {
				got[r.Pass.Pkg.Name()] = f.Confidence
			}
		}
	}
	for _, name := range packages {
		if got[name] != want[name] {
			t.Errorf("%s: got %q, want %q", name, got[name], want[name])
		}
	}
}
