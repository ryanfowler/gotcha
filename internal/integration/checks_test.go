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
	"reflect"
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

func isNil(v any) bool {
	if v == nil {
		return true
	}
	value := reflect.ValueOf(v)
	switch value.Kind() {
	case reflect.Map, reflect.Ptr:
		return value.IsNil()
	}
	return false
}

func Nil(t T, v any) { True(t, isNil(v)) }

func NotNil(t T, v any) { True(t, !isNil(v)) }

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
		{"reflection", "check.Nil(t, X)", "check.NotNil(t, X)"},
		{"closure", "{ must := func(err error) { t.Helper(); if err != nil { t.Fatal(err) } }; must(X) }", "{ fails := func(err error) { check.Err(t, err) }; fails(X) }"},
		{"method value", "{ must := check.New(t).NoErr; must(X) }", "{ fails := check.New(t).Err; fails(X) }"},
		{"function value", "{ must := check.NoErr; must(t, X) }", "{ fails := check.Err; fails(t, X) }"},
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
	const must = `must := func(err error) { if err != nil { t.Fatal(err) } }; `
	add("closure in a subtest", "", must+`t.Run(name, func(t *testing.T) { u, err := find(name); if err != nil { must(err) }; fmt.Println(u.name) })`)
	add("closure in a goroutine", "", must+`go func() { u, err := find(name); if err != nil { must(err) }; fmt.Println(u.name) }()`)
	add("closure that the code changes", report.RuleUseAfterError, must+`must = func(err error) { fmt.Println(err) }; u, err := find(name); if err != nil { must(err) }; fmt.Println(u.name)`)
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

import "reflect"

func Equal(t T, want, got any) {
	if !reflect.DeepEqual(want, got) {
		t.FailNow()
	}
}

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
	const (
		fatal = "type fatal struct{ *testing.T }\n\nfunc (f fatal) NoError(err error) { if err != nil { f.T.Fatal(err) } }\nfunc (f fatal) IsTrue(ok bool) { if !ok { f.T.FailNow() } }\n"
		safe  = "type safe struct{}\n\nfunc (safe) NoError(err error) { if err != nil { fmt.Println(err) } }\nfunc (safe) IsTrue(ok bool) { fmt.Println(ok) }\n"

		extended  = "type extended interface {\n\tasserter\n\tExtra()\n}\n\nfunc (safe) Extra() {}\n"
		withCheck = "func check(t *testing.T, err error) { if err != nil { t.Fatal(err) } }\n"
	)
	const helper = "func checkErr(a asserter, err error) { a.NoError(err) }\n"
	const otherImport = "\n\t\"example.com/demo/other\""
	const osImport = "\n\t\"os\""
	const isNil = "func isNil(v any) bool { return v == nil }\n"
	leakIn := func(name, check string) string {
		return "func " + name + "(t *testing.T, a asserter, e extended, name string) {\n\tr, err := http.Get(name)\n\t" + check + "\n\t_, _ = r, err\n}\n"
	}
	cases := []struct {
		name, declarations string
		condition          string // in Leak
		call               string // in Race, or empty
		isProven           bool
		imports            string
	}{
		{"function in a field", "", "is.New(t).True(err != nil)", "is.New(t).NoErr(err)", false, ""},
		{"function in a field, with an error", "", "is.New(t).NoErr(err)", "", false, ""},
		{"unknown method", "", "a.IsTrue(err != nil)", "a.NoError(err)", false, ""},
		{"method that ends the test", fatal, "a.IsTrue(err != nil)", "a.NoError(err)", false, ""},
		{"method that returns", safe, "a.IsTrue(err != nil)", "a.NoError(err)", true, ""},
		{"no failure as argument", "", "a.IsTrue(name == x)", "a.IsTrue(name == x)", true, ""},
		{"no error", "", "a.NoError(nil)", "a.NoError(nil)", true, ""},
		{"message about the error", "func text(err error) string { return fmt.Sprint(err) }\n", "j.Log(text(err))", "j.Log(text(err))", true, ""},
		{"checked argument", withCheck, "check(t, err)", "", true, ""},

		{"not", "", "a.IsTrue(!(err != nil))", "", false, ""},
		{"and", "", "a.IsTrue(err == nil && ok)", "", false, ""},
		{"or", "", "a.IsTrue(err == nil || ok)", "", false, ""},
		{"or not", "", "a.IsTrue(ok || !(err != nil))", "", false, ""},
		{"and without an error", "", "a.IsTrue(name == x && ok)", "", true, ""},
		{"earlier condition", "", "if err != nil { fmt.Println(err) }; a.IsTrue(name == x && ok)", "", true, ""},
		{"assignment under a condition", "", "good := false; if name == x || err == nil { good = true }; a.IsTrue(good)", "", false, ""},
		{"call that gets the error", "", "a.IsTrue(errors.Is(err, io.EOF))", "", false, ""},
		{"call that gets the error as any", isNil, "a.IsTrue(isNil(err))", "", false, ""},
		{"call that gets a bool as any", isNil, "a.IsTrue(isNil(err == nil))", "", false, ""},
		{"type of the error", "", "_, isURL := err.(*url.Error); a.IsTrue(isURL)", "", false, ""},
		{"error as any", "", "j.IsNil(err)", "j.IsNil(err)", false, ""},
		{"bool as any", "", "j.IsNil(err == nil)", "", false, ""},

		{"unknown method with a result", "", "j.Check(err)", "j.Check(err)", true, ""},
		{"method with a result that ends the test", "type checker struct {\n\tjudge\n\tt *testing.T\n}\n\nfunc (c checker) Check(err error) bool { if err != nil { c.t.FailNow() }; return true }\n",
			"j.Check(err)", "j.Check(err)", false, ""},
		{"method of an embedded interface", "type wrapper struct{ asserter }\n", "a.IsTrue(err != nil)", "a.NoError(err)", false, ""},
		{"comparison with an error", "", "is.Equal(t, io.EOF, err)", "is.Equal(t, nil, err)", false, ""},
		{"comparison without an error", "", "is.Equal(t, name, x)", "", true, ""},
		{"text of the error", "", "is.Equal(t, name, err.Error())", "", false, ""},
		{"text of an examined error", "", "if err != nil { fmt.Println(err.Error()) }", "if err != nil { fmt.Println(err.Error()) }", true, ""},

		{"text before the check", "", "fmt.Println(err.Error()); if err != nil { return }", "", false, ""},
		{"text of a copy before the check", "", "e := err; fmt.Println(e.Error()); if err != nil { return }", "", false, ""},
		{"text of a copy after the check", "", "if e := err; e != nil { fmt.Println(err.Error()); return }", "", true, ""},
		{"text on the wrong side of the check", "", "if err == nil { fmt.Println(err.Error()) }", "", false, ""},
		{"text after the end of the check", "", "if err != nil { fmt.Println(ok) }; fmt.Println(err.Error())", "", false, ""},
		{"text of a captured error", "", "func() { _, err = fmt.Println() }(); if err == nil { select {} }; fmt.Println(err.Error())", "", true, ""},
		{"text of a changed error", "", "func() { _, err = fmt.Println() }(); if err == nil { select {} }; _, err = fmt.Println(); fmt.Println(err.Error())", "", false, ""},

		{"helper that stops for a different reason", "func note(err error) { if len(os.Args) > 9 { os.Exit(1) }; fmt.Println(err) }\n", "note(err)", "", true, osImport},
		{"helper with a condition after the stop", "func note(err error) { if len(os.Args) > 9 { os.Exit(1) }; if err != nil { fmt.Println(err) } }\n", "note(err)", "", true, osImport},
		{"helper before the helper that it calls", "func caller(err error) { if len(os.Args) > 9 { os.Exit(1) }; callee(err) }\nfunc callee(err error) { if len(os.Args) > 8 { os.Exit(1) }; fmt.Println(err) }\n", "caller(err)", "", true, osImport},
		{"helper after the helper that it calls", "func callee(err error) { if len(os.Args) > 8 { os.Exit(1) }; fmt.Println(err) }\nfunc caller(err error) { if len(os.Args) > 9 { os.Exit(1) }; callee(err) }\n", "caller(err)", "", true, osImport},
		{"helpers that call each other", "func caller(err error) { if len(os.Args) > 9 { os.Exit(1) }; callee(err) }\nfunc callee(err error) { if len(os.Args) > 8 { caller(err) }; fmt.Println(err) }\n", "caller(err)", "", true, osImport},
		{"helpers that call each other, in the other order", "func callee(err error) { if len(os.Args) > 8 { caller(err) }; fmt.Println(err) }\nfunc caller(err error) { if len(os.Args) > 9 { os.Exit(1) }; callee(err) }\n", "callee(err)", "", true, osImport},
		{"helper that stops in a deferred call", "func check(err error) { defer func() { if err == nil { os.Exit(1) } }() }\n", "check(err)", "", false, osImport},
		{"helper of a different package that stops in a deferred call", "", "other.DeferExit(err)", "", false, otherImport},
		{"helper that defers a helper that stops", "func check(err error) { defer end(err, len(os.Args)) }\nfunc end(err error, n int) { if n > 8 && err == nil { os.Exit(1) } }\n", "check(err)", "", false, osImport},
		{"text of an error that a call changes", "func clear(err *error) { *err = nil }\n", "func() { _, err = fmt.Println() }(); if err == nil { select {} }; clear(&err); fmt.Println(err.Error())", "", false, ""},
		{"text of an error that a condition changes", "func reset(err *error) bool { *err = nil; return false }\n",
			"func() { _, err = fmt.Println() }(); if err == nil || reset(&err) { select {} }; fmt.Println(err.Error())", "", false, ""},
		{"helper that stops for one of two reasons", "func check(err error) { if len(os.Args) > 9 || err != nil && len(os.Args) > 8 { os.Exit(1) } }\n", "check(err)", "check(err)", false, osImport},
		{"helper that stops after two conditions", "func check(err error) { if len(os.Args) > 9 { if err != nil { os.Exit(1) } } }\n", "check(err)", "check(err)", false, osImport},
		{"helper with a variable", "type state struct{ err error }\n\nfunc (s *state) check(err error) { s.err = err; if s.err != nil && len(os.Args) > 9 { os.Exit(1) } }\n",
			"new(state).check(err)", "new(state).check(err)", false, osImport},
		{"helper that gives the error to one that stops", "func check(err error) { if len(os.Args) > 9 { log.Fatal(\"end\") }; end(err) }\nfunc end(err error) { if err != nil && len(os.Args) > 9 { os.Exit(1) } }\n",
			"check(err)", "check(err)", false, osImport + "\n\t\"log\""},
		{"helper of a different package that stops for a different reason", "", "other.Note(err)", "", true, otherImport},
		{"helper that calls a method", helper, "checkErr(a, err)", "checkErr(a, err)", false, ""},
		{"helper that gives a condition", "func check(a asserter, err error) { a.IsTrue(err != nil) }\n", "check(a, err)", "check(a, err)", false, ""},
		{"helper of a helper", "func fails(a asserter, err error) { check(a, err != nil) }\nfunc check(a asserter, ok bool) { a.IsTrue(ok) }\n", "fails(a, err)", "fails(a, err)", false, ""},
		{"helper with a parameter of type any", "func check(j judge, v any) { j.IsNil(v) }\n", "check(j, err)", "check(j, err)", false, ""},
		{"helper with a different condition", "func check(t *testing.T, err error, ends bool) { if ends { t.FailNow() }; fmt.Println(err) }\n", "check(t, err, ok)", "", true, ""},
		{"helper of a different package", "", "other.Check(a, err)", "other.Check(a, err)", false, otherImport},
		{"helper with a method that returns", safe + helper, "checkErr(a, err)", "checkErr(a, err)", true, ""},
		{"helper that does not give the error", "func note(a asserter, err error) { fmt.Println(err); a.IsTrue(true) }\n", "note(a, err)", "note(a, err)", true, ""},
		{"type with a different name", safe + "var _ other.Alias\n", "a.IsTrue(err != nil)", "a.NoError(err)", false, otherImport},
	}
	files := map[string]string{
		"go.mod":         "module example.com/demo\n\ngo 1.24\n",
		"is/is.go":       isLibrary,
		"fatal/fatal.go": "package fatal\n\nimport \"testing\"\n\n" + strings.ReplaceAll(fatal, "fatal", "Fatal"),
		"other/other.go": "package other\n\nimport (\n\t\"os\"\n\n\t\"example.com/demo/fatal\"\n)\n\ntype Alias = fatal.Fatal\n\nfunc DeferExit(err error) {\n\tdefer func() {\n\t\tif err == nil {\n\t\t\tos.Exit(1)\n\t\t}\n\t}()\n}\n\nfunc Note(err error) {\n\tif len(os.Args) > 9 {\n\t\tos.Exit(1)\n\t}\n}\n\nfunc Check(a interface{ NoError(error) }, err error) { a.NoError(err) }\n",
	}
	// The same method of two interfaces, in both orders: only the types that have the larger interface always return.
	for name, functions := range map[string]string{
		"first": leakIn("Base", "a.NoError(err)") + leakIn("Extended", "e.NoError(err)"),
		"last":  leakIn("Extended", "e.NoError(err)") + leakIn("Base", "a.NoError(err)"),
	} {
		files[name+"/p.go"] = "package p\n\nimport (\n\"fmt\"\n\"net/http\"\n\"testing\"\n)\n\ntype asserter interface {\n\tNoError(err error)\n\tIsTrue(ok bool)\n}\n\n" + fatal + safe + extended + functions
	}
	for i, tc := range cases {
		files[fmt.Sprintf("p%d/p.go", i)] = `package p

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"testing"

	"example.com/demo/is"` + tc.imports + `
)

var (
	_ = is.New
	_ = errors.Is
	_ = io.EOF
	_ url.Error
)

type asserter interface {
	NoError(err error)
	IsTrue(ok bool)
}

type judge interface {
	IsNil(v any)
	Check(err error) bool
	Log(text string)
}

` + tc.declarations + `

func Leak(t *testing.T, a asserter, j judge, name, x string, ok bool) {
	r, err := http.Get(name)
	` + tc.condition + `
	_, _ = r, err
}

func Race(ctx context.Context, t *testing.T, a asserter, j judge, name, x string) {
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
`
	}
	rep := clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=all", "--confidence=unsupported", "--include-tests", "./...")
	check := func(t *testing.T, pkg, rule, symbol string, want bool) {
		t.Helper()
		for _, f := range rep.Findings {
			if f.Package == "example.com/demo/"+pkg && f.Rule == rule && (f.Struct == symbol || f.Symbol == symbol) {
				if isProven := f.Confidence == report.ConfidenceProven; isProven != want {
					t.Errorf("%s: proven %t, want %t", rule, isProven, want)
				}
				return
			}
		}
		t.Errorf("no finding of %s for %s", rule, symbol)
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			check(t, fmt.Sprintf("p%d", i), report.RuleHTTPBodyLeak, "Leak", tc.isProven)
			if tc.call != "" {
				check(t, fmt.Sprintf("p%d", i), report.RuleGoroutineRace, "Race:n", tc.isProven)
			}
		})
	}
	for _, pkg := range []string{"first", "last"} {
		t.Run("two interfaces, base "+pkg, func(t *testing.T) {
			check(t, pkg, report.RuleHTTPBodyLeak, "Base", false)
			check(t, pkg, report.RuleHTTPBodyLeak, "Extended", true)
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

// TestLeakWithoutReturn tests the proof that a function leaves a goroutine if a call before its return statement possibly stops. Only the end of
// the process also ends the goroutine.
func TestLeakWithoutReturn(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, helper string
		isProven     bool
	}{
		{"test", "if err != nil && len(os.Args) > 9 { t.FailNow() }", true},
		{"panic", "if err != nil && len(os.Args) > 9 { panic(err) }", true},
		{"text", "", true},
		{"process", "if err != nil && len(os.Args) > 9 { os.Exit(1) }", false},
		{"both", "if err != nil && len(os.Args) > 9 { if len(os.Args) > 10 { log.Fatal(err) }; t.FailNow() }", false},
		{"logger", "if err != nil && len(os.Args) > 9 { l.Fatal(err) }", false},
		{"unknown function that gets one that panics", "if err != nil && len(os.Args) > 9 { f(func() { panic(1) }) }", false},
		{"known function that gets one that panics", "if err != nil && len(os.Args) > 9 { run(func() { panic(1) }) }", true},
		{"method Panic", "if err != nil && len(os.Args) > 9 { p.Panic(err) }", false},
		{"interface that looks like a test", "if err != nil && len(os.Args) > 9 { s.Fatal(err) }", false},
		{"helper of a method that looks like a test", "if err != nil && len(os.Args) > 9 { end(s, err) }", false},
		{"method value", "g := s.Fatal; if len(os.Args) > 8 { g = p.print }; if err != nil && len(os.Args) > 9 { g(err) }", false},
		{"interface that embeds a test", "if err != nil && len(os.Args) > 9 { e.Fatal(err) }", true},
		{"interface of a test", "if err != nil && len(os.Args) > 9 { tb.Fatal(err) }", true},
	}
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.24\n"}
	for i, tc := range cases {
		call := "check(t, tb, l, p, s, e, f, err)"
		if tc.helper == "" {
			call = "_ = err.Error()"
		}
		files[fmt.Sprintf("p%d/p.go", i)] = `package p

import (
	"log"
	"os"
	"testing"
)

var _ = log.Fatal

type logger interface{ Fatal(...any) }

type panicker interface {
	Panic(any)
	print(...any)
}

type similar interface {
	FailNow()
	Fatal(...any)
}

type embeds interface{ testing.TB }

func run(f func()) {
	if len(os.Args) > 11 {
		panic(1)
	}
	f()
}

func end(s similar, err error) { s.Fatal(err) }

func check(t *testing.T, tb testing.TB, l logger, p panicker, s similar, e embeds, f func(func()), err error) { ` + tc.helper + ` }

func Leak(t *testing.T, tb testing.TB, l logger, p panicker, s similar, e embeds, f func(func()), run func() error, name string) {
	ch := make(chan error)
	go func() { ch <- run() }()
	_, err := os.Stat(name)
	` + call + `
	if err != nil {
		return
	}
	<-ch
}
`
	}
	rep := clitest.JSONReportIn(t, clitest.WriteModule(t, files), "--enable=goroutine-leak", "--confidence=unsupported", "./...")
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkg := fmt.Sprintf("example.com/demo/p%d", i)
			at := slices.IndexFunc(rep.Findings, func(f report.Finding) bool { return f.Package == pkg })
			if at < 0 {
				t.Fatal("no finding")
			}
			if f := rep.Findings[at]; (f.Confidence == report.ConfidenceProven) != tc.isProven {
				t.Errorf("%s with the assumptions %q, want proven %v", f.Confidence, f.Assumptions, tc.isProven)
			}
		})
	}
}
