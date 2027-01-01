package prooftest

import (
	"fmt"

	"github.com/ryanfowler/gotcha/internal/report"
)

// emptyLoopCase is a function that opens a file, and does not close it if an iteration of its loop fails. The calls decide if the loop has an
// iteration.
type emptyLoopCase struct {
	name string
	// isReal is true if a call gives the loop an iteration.
	isReal bool
	params string
	loop   string
	demo   string // has the calls
	// before and after are statements around the loop, and declarations has other functions.
	before, after, declarations string
}

const emptyLoopFile = `
%s
func demo() { %s }

func work(%s) error {
	%s
	f, err := os.Open(".")
	if err != nil {
		return err
	}
	%s {
		if _, err := os.Stat("missing"); err != nil {
			return err
		}
	}
	%s
	return f.Close()
}
`

func emptyLoopCases() []pathCase {
	var cases []pathCase
	for _, c := range emptyLoops {
		tc := pathCase{name: "emptyloop" + c.name, rule: report.RuleResourceLeak, code: fmt.Sprintf(emptyLoopFile, c.declarations, c.demo, c.params, c.before, c.loop, c.after)}
		if c.isReal {
			tc.shows = "file"
		}
		cases = append(cases, tc)
	}
	return append(cases, leavingLoops...)
}

// leavingLoops have a loop that always leaves in its first iteration.
var leavingLoops = []pathCase{
	{name: "leavinglooplist", rule: report.RuleResourceLeak, code: `
func demo() { work(nil) }

func work(l []string) error {
	for range l {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}
	return nil
}
`},
	{name: "leavinglooplistreal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { work([]string{"a"}) }

func work(l []string) error {
	for range l {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}
	return nil
}
`},
	{name: "leavinglooplistoneofmany", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { work(nil); work([]string{"a"}) }

func work(l []string) error {
	for range l {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}
	return nil
}
`},
	{name: "leavingloopmap", rule: report.RuleResourceLeak, code: `
func demo() { work(nil) }

func work(m map[string]int) error {
	for range m {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}
	return nil
}
`},
	{name: "leavingloopmapreal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { work(map[string]int{"a": 1}) }

func work(m map[string]int) error {
	for range m {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}
	return nil
}
`},
	{name: "leavingloopcount", rule: report.RuleResourceLeak, code: `
func demo() { work(0) }

func work(n int) error {
	for range n {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}
	return nil
}
`},
	{name: "leavingloopcountreal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { work(1) }

func work(n int) error {
	for range n {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}
	return nil
}
`},
	{name: "leavingloopouterlist", rule: report.RuleResourceLeak, code: `
func demo() { work(nil) }

func work(l []string) error {
	for i := 0; i < 3; i++ { for range l {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}}
	return nil
}
`},
	{name: "leavingloopouterlistreal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { work([]string{"a"}) }

func work(l []string) error {
	for i := 0; i < 3; i++ { for range l {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}}
	return nil
}
`},
	{name: "leavingloopoutermap", rule: report.RuleResourceLeak, code: `
func demo() { work(nil) }

func work(m map[string]int) error {
	for i := 0; i < 3; i++ { for range m {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}}
	return nil
}
`},
	{name: "leavingloopoutermapreal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { work(map[string]int{"a": 1}) }

func work(m map[string]int) error {
	for i := 0; i < 3; i++ { for range m {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}}
	return nil
}
`},
	{name: "leavingloopoutercount", rule: report.RuleResourceLeak, code: `
func demo() { work(0) }

func work(n int) error {
	for i := 0; i < 3; i++ { for range n {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}}
	return nil
}
`},
	{name: "leavingloopoutercountreal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { work(1) }

func work(n int) error {
	for i := 0; i < 3; i++ { for range n {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}}
	return nil
}
`},
	{name: "leavinglooptext", rule: report.RuleResourceLeak, code: `
func demo() { work("") }

func work(s string) error {
	for range s {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}
	return nil
}
`},
	{name: "leavinglooptextreal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { work(""); work("a") }

func work(s string) error {
	for range s {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		return nil
	}
	return nil
}
`},
	{name: "leavinglooptextagain", rule: report.RuleResourceLeak, code: `
func demo() { work("") }

func work(s string) error {
	for range s {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		if s == "b" { return nil }
	}
	return nil
}
`},
	{name: "leavinglooptextagainreal", rule: report.RuleResourceLeak, shows: "file", code: `
func demo() { work("a") }

func work(s string) error {
	for range s {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		_ = f
		if s == "a" { return nil }
	}
	return nil
}
`},
}

var emptyLoops = []emptyLoopCase{
	{name: "count", params: "n int", loop: "for i := 0; i < n; i++", demo: "work(0); work(-1)"},
	{name: "countreal", isReal: true, params: "n int", loop: "for i := 0; i < n; i++", demo: "work(0); work(1)"},
	{name: "start", params: "n int", loop: "for i := 10; i < n; i++", demo: "work(5)"},
	{name: "startreal", isReal: true, params: "n int", loop: "for i := 10; i < n; i++", demo: "work(11)"},
	{name: "equal", isReal: true, params: "n int", loop: "for i := 0; i <= n; i++", demo: "work(0)"},
	{name: "down", params: "n int", loop: "for i := n; i > 0; i--", demo: "work(0)"},
	{name: "downreal", isReal: true, params: "n int", loop: "for i := n; i > 0; i--", demo: "work(1)"},
	{name: "mirrored", params: "n int", loop: "for i := 0; n > i; i++", demo: "work(0)"},
	{name: "mirroredreal", isReal: true, params: "n int", loop: "for i := 0; n > i; i++", demo: "work(1)"},
	{name: "both", params: "n int", loop: "for i, j := 0, n; i < j; i, j = i+1, j-1", demo: "work(0)"},
	{name: "bothreal", isReal: true, params: "n int", loop: "for i, j := 0, n; i < j; i, j = i+1, j-1", demo: "work(2)"},
	{name: "limit", isReal: true, params: "few bool", before: "n := 5; if few { n = 0 }", loop: "for i := 0; i < n; i++", demo: "work(false)"},
	{name: "range", params: "n int", loop: "for range n", demo: "work(0)"},
	{name: "rangereal", isReal: true, params: "n int", loop: "for range n", demo: "work(2)"},
	{name: "unsigned", params: "n uint8", loop: "for i := 0; i < int(n); i++", demo: "work(0)"},
	{name: "list", params: "l []string", loop: "for range l", demo: `work(nil); work([]string{}); work(make([]string, 0, 4))`},
	{name: "listsize", params: "l []string", loop: "for range l", demo: `n := len(os.Args); work(make([]string, 0, n))`},
	{name: "listreal", isReal: true, params: "l []string", loop: "for range l", demo: `work(nil); work(make([]string, 1, 4))`},
	{name: "listindex", params: "l []string", loop: "for i := 0; i < len(l); i++", demo: `work(nil)`},
	{name: "listappend", isReal: true, params: "l []string", loop: "for range l", demo: `work(append(make([]string, 0, 4), "a"))`},
	{name: "map", params: "m map[string]int", loop: "for range m", demo: `work(nil)`},
	{name: "mapreal", isReal: true, params: "m map[string]int", loop: "for range m", demo: `m := map[string]int{}; m["a"] = 1; work(m)`},
	{name: "text", params: "s string", loop: "for range s", demo: `work("")`},
	{name: "textreal", isReal: true, params: "s string", loop: "for range s", demo: `work(""); work("a")`},
	{name: "textchecked", isReal: true, params: "s string", before: `if s == "" { return nil }`, loop: "for range s", demo: `work("a")`},
	{name: "textexported", isReal: true, params: "s string", loop: "for range s", demo: `First("a")`, declarations: `
func First(s string) { work(s) }`},
	{name: "variadic", params: "l ...string", loop: "for range l", demo: `work()`},
	{name: "variadicreal", isReal: true, params: "l ...string", loop: "for range l", demo: `work(); work("a")`},
	{name: "levels", params: "n int", loop: "for i := 0; i < n; i++", demo: "first(0)", declarations: `
func first(n int) { second(n) }
func second(n int) { work(n) }`},
	{name: "levelsreal", isReal: true, params: "n int", loop: "for i := 0; i < n; i++", demo: "first(0); second(3)", declarations: `
func first(n int) { second(n) }
func second(n int) { work(n) }`},
	{name: "exported", isReal: true, params: "n int", loop: "for i := 0; i < n; i++", demo: "First(3); work(0)", declarations: `
func First(n int) { work(n) }`},
	{name: "again", params: "n int, again bool", loop: "for i := 0; i < n; i++", demo: "work(0, true)", before: `if again { work(n, false) }`},
	{name: "againreal", isReal: true, params: "n int, again bool", loop: "for i := 0; i < n; i++", demo: "work(0, true)", before: `if again { work(n+1, false) }`},
	{name: "againfar", isReal: true, params: "n int, again bool", loop: "for i := 0; i < n; i++", demo: "work(0, true)", before: `if again { next(n) }`, declarations: `
func next(n int) { work(n + 1, false) }`},
	{name: "value", isReal: true, params: "n int", loop: "for i := 0; i < n; i++", demo: "work(0); run(work)", declarations: `
func run(f func(int) error) { f(2) }`},
	{name: "methodvalue", isReal: true, params: "n int", loop: "for i := 0; i < n; i++", demo: "(size{}).do(0); f := (size{}).do; run(f)", declarations: `
type size struct{}
func (size) do(n int) { work(n) }
func run(f func(int)) { f(2) }`},
	{name: "interface", isReal: true, params: "n int", loop: "for i := 0; i < n; i++", demo: "s := size{}; s.do(0); run(s)", declarations: `
type size struct{}
type doer interface{ do(n int) }
func (size) do(n int) { work(n) }
func run(d doer) { d.do(2) }`},
	{name: "deferred", params: "n int", loop: "for i := 0; i < n; i++", demo: "defer work(0)"},
	{name: "deferredreal", isReal: true, params: "n int", loop: "for i := 0; i < n; i++", demo: "defer work(1)"},
	// A condition before the loop selects the start.
	{name: "chosen", isReal: true, params: "n int, low bool", before: "i := 0; if low { i = -5 }", loop: "for ; i < n; i++", demo: "work(0, true)"},
	// The return after the loop is a real defect.
	{name: "after", isReal: true, params: "n int", loop: "for i := 0; i < n; i++", demo: "work(0)", after: `if _, err := os.Stat("missing"); err != nil { return err }`},
	{name: "second", isReal: true, params: "n, m int", loop: "for i := 0; i < n; i++", demo: "work(0, 1)", after: `for i := 0; i < m; i++ { if _, err := os.Stat("missing"); err != nil { return err } }`},
	{name: "changed", isReal: true, params: "n int", before: "n += len(os.Args)", loop: "for i := 0; i < n; i++", demo: "work(0)"},
}
