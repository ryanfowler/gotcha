package integration

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkLibrary has helpers that return only for a good argument, in the forms of the usual packages for tests, and helpers that look similar.
const checkLibrary = `package check

import (
	"log"
	"testing"
)

type T interface {
	Errorf(string, ...any)
	FailNow()
}

func NoErr(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("error: %v", err)
	}
}

func Err(t testing.TB, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
}

func fail(t T, msg string) bool {
	t.Errorf("%s", msg)
	return false
}

func isNoErr(t T, err error) bool {
	if err != nil {
		return fail(t, err.Error())
	}
	return true
}

func True(t T, ok bool, msg ...any) {
	if ok {
		return
	}
	fail(t, "false")
	t.FailNow()
}

type Object struct{ t T }

func New(t T) *Object { return &Object{t} }

func (o *Object) NoErr(err error, msg ...any) {
	if isNoErr(o.t, err) {
		return
	}
	o.t.FailNow()
}

func (o *Object) Err(err error) { True(o.t, err != nil) }

func Must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func Changed(t testing.TB, err error) {
	err = nil
	if err != nil {
		t.Fatal(err)
	}
}

func Unless(t testing.TB, err error, skip bool) {
	if skip {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

func Recovers(err error) {
	defer func() { _ = recover() }()
	if err != nil {
		panic(err)
	}
}
`

// TestCheckedArgument tests that a call of a helper that checks its argument is the same as the check in the code.
func TestCheckedArgument(t *testing.T) {
	t.Parallel()
	// Each situation has the calls NOERR(x), which returns only if x is nil, and ERR(x), which returns only if it is not nil.
	situations := []struct {
		name, rule string // rule is empty if the code is correct
		code       string
	}{
		{"use after the check", "", `u, err := find(name); NOERR(err); fmt.Println(u.name)`},
		{"close after the check", "", `f, err := os.Open(name); NOERR(err); fmt.Println(f.Name()); f.Close()`},
		{"an expected error", "", `_, err := http.Get(name); ERR(err)`},
		{"an error of the context", "", `n := 0; ch := make(chan error, 1); go func() { n++; ch <- nil }(); var err error
	select { case err = <-ch: case <-ctx.Done(): err = ctx.Err() }; NOERR(err); fmt.Println(n)`},
		{"a new error", "", `u, err := find(name); if err != nil { err = fmt.Errorf("x: %w", err); NOERR(err) }; fmt.Println(u.name)`},
		{"leak after the check", report.RuleResourceLeak, `f, err := os.Open(name); NOERR(err); if name == "a" { return }; f.Close()`},
		{"check of an old error", report.RuleResourceLeak, `f, err := os.Open(name); if err != nil { return }; if name == "a" { NOERR(err); return }; f.Close()`},
		{"deadlock after the check", report.RuleSelfDeadlock, `mu.Lock(); _, err := find(name); NOERR(err); mu.Lock()`},
		{"the opposite check", report.RuleUseAfterError, `u, err := find(name); ERR(err); fmt.Println(u.name)`},
		{"race before the check", report.RuleGoroutineRace, `n := 0; ch := make(chan error, 1); go func() { n++; ch <- nil }(); _, err := find(name); NOERR(err); fmt.Println(n); <-ch`},
		{"use before the check", report.RuleEarlyUse, `r, err := http.Get(name); defer r.Body.Close(); NOERR(err)`},
	}
	forms := []struct{ name, noErr, err string }{
		{"code", "if X != nil { t.Fatal(X) }", "if X == nil { t.Fatal() }"},
		{"function", "check.NoErr(t, X)", "check.Err(t, X)"},
		{"bool", "check.True(t, X == nil)", "check.True(t, X != nil, name)"},
		{"method", "check.New(t).NoErr(X)", "check.New(t).Err(X)"},
		{"program", "check.Must(X)", "check.Err(t, X)"},
	}
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.24\n", "check/check.go": checkLibrary}
	want, names := make(map[string]string), make(map[string]string) // for each file
	add := func(name, rule, code string) {
		file := fmt.Sprintf("p/case%d.go", len(names))
		names[file], want[file] = name, rule
		files[file] = fmt.Sprintf(`package p

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"testing"

	"example.com/demo/check"
)

var (
	_ = errors.New
	_ = fmt.Sprint
	_ = http.Get
	_ = os.Open
	_ = check.New
)

func F%d(ctx context.Context, t *testing.T, mu *sync.Mutex, name string) {
	%s
}
`, len(names), code)
	}
	files["p/p.go"] = `package p

import "errors"

type user struct{ name string }

var (
	good  bool
	state [1]struct{ good bool }
)

func find(name string) (*user, error) {
	if name == "" {
		return nil, errors.New("no name")
	}
	return &user{name}, nil
}
`
	for _, s := range situations {
		for _, form := range forms {
			add(s.name+": "+form.name, s.rule, replaceCalls(replaceCalls(s.code, "NOERR(", form.noErr), "ERR(", form.err))
		}
	}
	for _, helper := range []string{`check.NoErr(t, other)`, `check.True(t, other == nil)`, `check.New(t).NoErr(other)`, `check.Changed(t, err)`, `check.Unless(t, err, name == "a")`, `check.Recovers(err)`} {
		add(helper, report.RuleUseAfterError, `_, other := find("b"); u, err := find(name); if err != nil { `+helper+` }; fmt.Println(u.name); _ = other`)
	}
	add("the answer in a variable of the package", "",
		`u, err := find(name); good = err == nil; if err != nil { fmt.Println(err) }; check.True(t, good); fmt.Println(u.name)`)
	add("the answer in a field", "",
		`u, err := find(name); s := &state[0]; s.good = err == nil; if err != nil { fmt.Println(err) }; check.True(t, s.good); fmt.Println(u.name)`)
	add("a field without the answer", report.RuleUseAfterError,
		`s := &state[0]; u, err := find(name); if err != nil { fmt.Println(err) }; check.True(t, s.good); fmt.Println(u.name)`)
	rep := clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=all", "--confidence=likely", "--include-tests", "./...")
	got := make(map[string][]string)
	for _, f := range rep.Findings {
		file := "p/" + filepath.Base(f.File)
		if f.Rule != report.RuleFreshErrorCompare { // err == nil for a new error is strange code in each form
			got[file] = append(got[file], f.Rule)
		}
	}
	for _, file := range slices.Sorted(maps.Keys(names)) {
		if rule := want[file]; rule == "" && len(got[file]) > 0 || rule != "" && !slices.Contains(got[file], rule) {
			t.Errorf("%s: findings %v, want %q", names[file], got[file], rule)
		}
	}
}

// TestPossibleCheck tests that a finding has no proof if its way has a call that possibly examines the failure and ends the run: the code does
// not show which function the call runs.
func TestPossibleCheck(t *testing.T) {
	t.Parallel()
	const isLibrary = `package is

type T interface {
	Fail()
	FailNow()
	Log(...any)
}

type I struct {
	t    T
	fail func()
}

func New(t T) *I        { return &I{t, t.FailNow} }
func NewRelaxed(t T) *I { return &I{t, t.Fail} }

func (is *I) logf(text string) {
	is.t.Log(text)
	is.fail()
}

func (is *I) NoErr(err error) {
	if err != nil {
		is.logf(err.Error())
	}
}

func (is *I) True(ok bool) {
	if !ok {
		is.logf("not true")
	}
}
`
	const stops, returns = "if err != nil { t.T.Fatal(err) }", "if err != nil { fmt.Println(err) }"
	for _, tc := range []struct {
		name, declarations, call, condition string
		isProven                            bool
	}{
		{"function in a field", "", "is.New(t).NoErr(err)", "is.New(t).True(err != nil)", false},
		{"unknown method", "", "a.NoError(err)", "a.IsTrue(err != nil)", false},
		{"method that ends the test", "type impl struct{ *testing.T }\n\nfunc (t impl) NoError(err error) { " + stops + " }\nfunc (t impl) IsTrue(ok bool) { if !ok { t.T.FailNow() } }",
			"a.NoError(err)", "a.IsTrue(err != nil)", false},
		{"method that returns", "type impl struct{ *testing.T }\n\nfunc (t impl) NoError(err error) { " + returns + " }\nfunc (t impl) IsTrue(ok bool) { fmt.Println(ok) }",
			"a.NoError(err)", "a.IsTrue(err != nil)", true},
		{"no failure as argument", "", "a.IsTrue(name == x)", "a.IsTrue(name == x)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := clitest.JSONReportIn(t, clitest.WriteModule(t, map[string]string{
				"go.mod":   "module example.com/demo\n\ngo 1.24\n",
				"is/is.go": isLibrary,
				"p/p.go": `package p

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"example.com/demo/is"
)

var _ = is.New

type asserter interface {
	NoError(err error)
	IsTrue(ok bool)
}

` + tc.declarations + `

func Leak(t *testing.T, a asserter, name, x string) {
	r, err := http.Get(name)
	` + tc.condition + `
	_, _ = r, err
}

func Race(ctx context.Context, t *testing.T, a asserter, name, x string) {
	n := 0
	ch := make(chan error, 1)
	go func() { n++; ch <- nil }()
	var err error
	select {
	case err = <-ch:
	case <-ctx.Done():
		err = ctx.Err()
	}
	` + tc.call + `
	_ = err
	fmt.Println(n)
}
`}), "--enable=all", "--confidence=unsupported", "--include-tests", "./...")
			got := make(map[string]bool)
			for _, f := range rep.Findings {
				got[f.Rule] = f.Confidence == report.ConfidenceProven
			}
			for _, rule := range []string{report.RuleHTTPBodyLeak, report.RuleGoroutineRace} {
				if isProven, ok := got[rule]; !ok || isProven != tc.isProven {
					t.Errorf("%s: finding %t, proven %t, want %t", rule, ok, isProven, tc.isProven)
				}
			}
		})
	}
}

// replaceCalls replaces each call name(x) in code with form, in which X is the argument.
func replaceCalls(code, name, form string) string {
	for {
		before, after, ok := strings.Cut(code, name)
		if !ok {
			return code
		}
		end, depth := 0, 1
		for ; depth > 0; end++ {
			switch after[end] {
			case '(':
				depth++
			case ')':
				depth--
			}
		}
		code = before + strings.ReplaceAll(form, "X", after[:end-1]) + after[end:]
	}
}
