package races_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCallbackNeeds checks the conditions around a callback in a function of a different package. Each case is a call in a function with the
// variable x, which the function then reads, and the parameters ctx, on, n, and p. An empty confidence stands for no finding.
func TestCallbackNeeds(t *testing.T) {
	t.Parallel()
	const (
		never  = ""
		likely = report.ConfidenceLikely
		proven = report.ConfidenceProven
	)
	const set = "func() { x = 1 })"
	const cancel = "c, stop := context.WithCancel(ctx); _ = stop; "
	cases := []struct {
		name string
		code string
		want string
	}{
		// A bool, a number, and nil.
		{"False", "lib.Run(false, " + set, never},
		{"True", "lib.Run(true, " + set, proven},
		{"Parameter", "lib.Run(on, " + set, likely},
		{"ParameterFalse", "if !on { lib.Run(on, " + set + " }", likely},
		{"Opposite", "lib.Unless(true, " + set, never},
		{"OppositeTrue", "lib.Unless(false, " + set, proven},
		{"Small", "lib.Above(2, " + set, never},
		{"Large", "lib.Above(5, " + set, proven},
		{"SmallFlipped", "lib.Below(2, " + set, never},
		{"LargeFlipped", "lib.Below(5, " + set, proven},
		{"Nil", "lib.With(nil, " + set, never},
		{"NotNil", "lib.With(new(int), " + set, proven},
		{"PossiblyNil", "lib.With(p, " + set, proven}, // a caller usually gives a value
		{"NoError", "lib.After(nil, " + set, proven},
		{"Error", "lib.After(errors.New(\"no\"), " + set, likely},
		{"Zero", "lib.Times(0, " + set, never},
		{"Times", "lib.Times(2, " + set, proven},
		{"Range", "lib.Range(0, " + set, never},
		{"RangeTimes", "lib.Range(2, " + set, proven},

		{"DownZero", "lib.Down(0, " + set, never},
		{"Down", "lib.Down(2, " + set, proven},
		{"DownNested", "lib.DownNested(0, " + set, never},
		{"Later", "lib.Later(2, " + set, proven}, // the third round fulfils the condition
		{"LaterTest", "lib.LaterTest(2, " + set, likely},
		{"UnsafeNil", "lib.Unsafe(nil, " + set, never},
		{"Unsafe", "lib.Unsafe(unsafe.Pointer(&n), " + set, proven},
		{"UnsafeOnlyNil", "lib.OnlyNil(nil, " + set, proven},
		{"UnsafeOnlyNilGiven", "lib.OnlyNil(unsafe.Pointer(&n), " + set, likely},
		{"Handle", "lib.Handles(nil, " + set, never},

		// A context that is not canceled.
		{"Context", "lib.Context(ctx, " + set, proven},
		{"ContextNew", "lib.Context(context.Background(), " + set, proven},
		{"ContextCanceled", cancel + "stop(); lib.Context(c, " + set, never},
		{"ContextChild", cancel + "d := context.WithValue(c, 1, 2); stop(); lib.Context(d, " + set, never},
		{"ContextPossiblyCanceled", cancel + "if on { stop() }; lib.Context(c, " + set, proven},
		{"ContextCanceledLater", cancel + "defer stop(); lib.Context(c, " + set, proven},
		{"ContextEnded", "lib.Ended(ctx, " + set, likely},
		{"Select", "lib.Select(ctx, " + set, proven},
		{"SelectCanceled", cancel + "stop(); lib.Select(c, " + set, never},

		// The result of a different callback.
		{"Refused", "lib.Check(func() bool { return false }, " + set, never},
		{"GoRefused", "go lib.Check(func() bool { return false }, " + set, never},
		{"Accepted", "lib.Check(func() bool { return true }, " + set, proven},
		{"GoAccepted", "go lib.Check(func() bool { return true }, " + set, proven},
		{"PossiblyAccepted", "lib.Check(func() bool { return n > 3 }, " + set, likely},
		{"NotInitialized", "lib.Init(func() error { return errors.New(\"no\") }, " + set, never},
		{"Initialized", "lib.Init(func() error { return nil }, " + set, proven},

		// More than one condition.
		{"Both", "lib.Both(true, true, " + set, proven},
		{"BothFalse", "lib.Both(true, false, " + set, never},
		{"BothPossibly", "lib.Both(true, on, " + set, likely},
		{"Either", "lib.Either(false, false, " + set, likely},
		{"Inside", "lib.Inside(true, " + set, proven},
		{"InsideFalse", "lib.Inside(false, " + set, never},

		// The callback runs in the goroutine of the caller.
		{"GoArgument", "go lib.Call(nil, " + set, never},
		{"GoArgumentGiven", "go lib.Call(new(int), " + set, proven},

		// A call that can fail, and a state.
		{"Made", "lib.Made(\"dir\", " + set, proven},
		{"Helper", "lib.Helper(" + set, proven},
		{"Examined", "lib.Examined(-1, " + set, likely},
		{"NeverMade", "lib.NeverMade(" + set, likely},
		{"Disabled", "lib.RunConfig(&lib.Config{}, " + set, likely},
		{"Field", "lib.RunField(lib.Config{Fn: " + strings.TrimSuffix(set, ")") + "})", proven},

		{"Opens", "lib.Open(func() (int, error) { return 0, nil }, " + set, proven},
		{"OpenFails", "lib.Open(func() (int, error) { return 0, errors.New(\"no\") }, " + set, never},
		{"Panics", "lib.Init(func() error { panic(\"no\") }, " + set, never},

		// A function between the two packages gives the argument.
		{"Far", "far.Run(&x)", likely},
		{"FarFalse", "far.RunFalse(&x)", never},
	}
	var app strings.Builder
	app.WriteString("package app\n\nimport (\n\t\"context\"\n\t\"errors\"\n\t\"far\"\n\t\"lib\"\n\t\"unsafe\"\n)\n\nvar _, _ = errors.New, context.Background\nvar _ unsafe.Pointer\n\n")
	for _, tc := range cases {
		fmt.Fprintf(&app, "func %s(ctx context.Context, on bool, n int, p *int) int {\n\tx := 0\n\t%s\n\treturn x\n}\n\n", tc.name, tc.code)
	}
	dir := analyzertest.WriteFiles(t, map[string]string{
		"lib/lib.go": `package lib

import (
	"context"
	"errors"
	"os"
	"unsafe"
)

func Down(n int, fn func())       { for i := n; i > 0; i-- { go fn() } }
func DownNested(n int, fn func()) { for range 3 { for i := n; i > 0; i-- { go fn() } } }
func Later(n int, fn func())      { for i := n; ; i++ { if i > 3 { go fn(); return } } }
func LaterTest(n int, fn func())  { for i := n; i < 9; i++ { if i > 3 { go fn() } } }

type Handle unsafe.Pointer

func Unsafe(p unsafe.Pointer, fn func())  { if p == nil { return }; go fn() }
func OnlyNil(p unsafe.Pointer, fn func()) { if p == nil { go fn() } }
func Handles(p Handle, fn func())         { if p == nil { return }; go fn() }

func Context(ctx context.Context, fn func()) { if err := ctx.Err(); err != nil { return }; go fn() }
func Ended(ctx context.Context, fn func())   { if ctx.Err() != nil { go fn() } }
func Select(ctx context.Context, fn func())  { select { case <-ctx.Done(): return; default: }; go fn() }

func Run(on bool, fn func())     { if !on { return }; go fn() }
func Unless(off bool, fn func()) { if !off { go fn() } }
func Above(n int, fn func())     { if n > 3 { go fn() } }
func Below(n int, fn func())     { if 3 < n { go fn() } }
func With(p *int, fn func())     { if p == nil { return }; go fn() }
func After(err error, fn func()) { if err != nil { return }; go fn() }
func Times(n int, fn func())     { for i := 0; i < n; i++ { go fn() } }
func Range(n int, fn func())     { for range n { go fn() } }

func Check(check func() bool, fn func()) { if !check() { return }; go fn() }
func Init(init func() error, fn func())  { if err := init(); err != nil { return }; go fn() }

func Open(init func() (int, error), fn func()) { if _, err := init(); err != nil { return }; go fn() }

func Both(a, b bool, fn func())   { if a && b { go fn() } }
func Either(a, b bool, fn func()) { if a || b { go fn() } }
func Inside(on bool, fn func())   { go func() { if on { fn() } }() }
func Call(p *int, fn func())      { if p != nil { fn() } }

func Made(dir string, fn func()) error { if err := os.MkdirAll(dir, 0o755); err != nil { return err }; go fn(); return nil }
func Helper(fn func()) error           { if err := helper(); err != nil { return err }; go fn(); return nil }
func Examined(n int, fn func()) error  { if err := examine(n); err != nil { return err }; go fn(); return nil }
func NeverMade(fn func()) error        { if err := always(); err != nil { return err }; go fn(); return nil }

func helper() error       { return os.Remove("lock") }
func always() error       { return errors.New("always") }
func examine(n int) error { if n < 0 { return errors.New("too small") }; return nil }

type Config struct {
	On bool
	Fn func()
}

func RunConfig(c *Config, fn func()) { if c.On { go fn() } }
func RunField(c Config)              { if c.Fn != nil { go c.Fn() } }
`,
		"far/far.go": `package far

import "lib"

var on = len("a") > 0

func Run(p *int)      { lib.Run(on, func() { *p = 1 }) }
func RunFalse(p *int) { lib.Run(false, func() { *p = 1 }) }
`,
		"app/app.go": app.String(),
	})
	got := make(map[string]string)
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	for _, r := range analyzertest.Run(discard{t}, dir, analyzer, "app") {
		for _, f := range r.Result.(*races.Result).Findings {
			got[f.Symbol] = f.Confidence
		}
	}
	for _, tc := range cases {
		if got[tc.name+":x"] != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got[tc.name+":x"], tc.want)
		}
	}
}

// TestCallbackNeedsInPackage is TestCallbackNeeds for functions of the same package, if the result of a callback decides. Each case is in
// its own package with a second call, which has the callback other: the function alone then does not tell if the first callback permits the
// start.
func TestCallbackNeedsInPackage(t *testing.T) {
	t.Parallel()
	const (
		yes    = "func() bool { return true }"
		no     = "func() bool { return false }"
		works  = "func() error { return nil }"
		fails  = "func() error { return errors.New(\"no\") }"
		likely = report.ConfidenceLikely
		proven = report.ConfidenceProven
	)
	cases := []struct{ name, call, callback, other, want string }{
		{"False", "run", no, yes, ""},
		{"True", "run", yes, no, proven},
		{"Check", "run", "check", yes, ""}, // a caller possibly knows that the callback does not permit the start
		{"Arguments", "run", "func() bool { return len(os.Args) > 3 }", yes, ""},
		{"Small", "above", "func() int { return 2 }", "func() int { return 5 }", ""},
		{"Large", "above", "func() int { return 5 }", "func() int { return 2 }", proven},
		{"Closed", "closable", yes, no, ""},
		{"OuterTrue", "outerRun", yes, no, ""}, // a known gap
		{"Select", "inSelect(ch, ", yes, no, ""},
		{"Default", "inDefault(ch, ", yes, no, proven},
		{"AfterSelect", "afterSelect(ch, ", yes, no, proven},
		{"DefaultOfClosed", "inDefault(closedChannel(), ", yes, no, ""},
		{"DefaultAfterClose", "made := make(chan int); close(made); inDefault(made, ", yes, no, ""},
		{"DefaultBeforeClose", "made := make(chan int); defer close(made); inDefault(made, ", yes, no, proven},
		{"DefaultAfterSend", "made := make(chan int, 1); made <- 1; inDefault(made, ", yes, no, ""},
		{"Receive", "received(ch, ", yes, no, ""},
		{"Range", "inRange(ch, ", yes, no, ""},
		{"Done", "inDone(context.Background(), ", yes, no, ""},
		{"NotDone", "notDone(context.Background(), ", yes, no, proven},
		{"GoFalse", "go run", no, yes, ""},
		{"GoNever", "go run", "never", yes, ""},
		{"GoTrue", "go run", yes, no, proven},
		{"GoArguments", "go run", "func() bool { return len(os.Args) > 3 }", no, proven},
		{"GoCheck", "go run", "check", yes, likely},
		{"Fails", "start", fails, works, ""},
		{"GoFails", "go start", fails, works, ""},
		{"GoFailing", "go start", "failing", works, ""},
		{"Succeeds", "start", works, fails, proven},
		{"GoSucceeds", "go start", works, fails, proven},
		{"Removes", "start", "func() error { return os.Remove(\"lock\") }", fails, proven},
		{"Init", "start", "init", works, likely},
		{"GoInit", "go start", "init", works, likely},
		{"GoSmall", "go above", "func() int { return 2 }", "func() int { return 5 }", ""},
		{"GoLarge", "go above", "func() int { return 5 }", "func() int { return 2 }", proven},
		{"GoCount", "go above", "count", "func() int { return 5 }", likely},
		{"Context", "after", "ctx", "context.Background()", proven},
		{"GoContext", "go after", "ctx", "context.Background()", proven},

		// Functions pass the callback on.
		{"Outer", "outer", works, fails, proven},
		{"OuterFails", "outer", fails, works, ""},
		{"OuterInit", "outer", "init", works, likely},
		{"GoOuter", "go outer", works, fails, proven},
		{"GoOuterFails", "go outer", fails, works, ""},
		{"Outermost", "outermost", works, fails, proven},
		{"OutermostFails", "outermost", fails, works, ""},
		{"OutermostInit", "outermost", "init", works, likely},
		{"Inside", "inside", works, fails, proven},
		{"InsideFails", "inside", fails, works, ""},

		{"Launches", "launches", works, fails, proven},
		{"LaunchesFails", "launches", fails, works, ""},
		{"LaunchesInit", "launches", "init", works, likely},

		{"Generic", "generic(1, ", works, fails, proven},
		{"GenericFails", "generic(1, ", fails, works, ""},
		{"GenericInit", "generic(1, ", "init", works, likely},
		{"Opens", "open", "func() (int, error) { return 0, nil }", "func() (int, error) { return 0, errors.New(\"no\") }", proven},
		{"OpenFails", "open", "func() (int, error) { return 0, errors.New(\"no\") }", "func() (int, error) { return 0, nil }", ""},
		{"Panics", "start", "func() error { panic(\"no\") }", works, ""},
		{"Recovers", "start", "func() (err error) { defer func() { recover() }(); panic(\"no\") }", works, proven},
	}
	// An unused function that passes its callback on changes the results of the other cases.
	passes := map[string]string{"outer": "func outer(init func() error, fn func()) { start(init, fn) }"}
	passes["outermost"] = passes["outer"] + "\nfunc outermost(init func() error, fn func()) { outer(init, fn) }"
	passes["outerRun"] = "func outerRun(check func() bool, fn func()) { run(check, fn) }"
	passes["inside"] = "func inside(init func() error, fn func()) { func() { start(init, fn) }() }"
	passes["launches"] = "func launches(init func() error, fn func()) { go start(init, fn) }"
	files := make(map[string]string)
	var packages []string
	for _, tc := range cases {
		packages = append(packages, tc.name)
		call := tc.call
		if !strings.Contains(call, "(") {
			call += "("
		}
		files[tc.name+"/a.go"] = fmt.Sprintf(`package %s

import (
	"context"
	"errors"
	"os"
)

var _, _ = errors.New, os.Args

func after(ctx context.Context, fn func()) { if ctx.Err() != nil { return }; go fn() }
func run(check func() bool, fn func())   { if !check() { return }; go fn() }
func start(init func() error, fn func()) { if err := init(); err != nil { return }; go fn() }
func above(count func() int, fn func())  { if count() > 3 { go fn() } }

var closed bool

var ch = make(chan int) // no code sends to it

func inSelect(ch <-chan int, check func() bool, fn func()) { select { case <-ch: if check() { go fn() }; default: } }
func inDefault(ch <-chan int, check func() bool, fn func()) { select { case <-ch: return; default: if check() { go fn() } } }
func afterSelect(ch <-chan int, check func() bool, fn func()) { select { case <-ch: default: }; if check() { go fn() } }
func closedChannel() chan int { c := make(chan int); close(c); return c }
func received(ch <-chan int, check func() bool, fn func()) { <-ch; if check() { go fn() } }
func inRange(ch <-chan int, check func() bool, fn func())  { for range ch { if check() { go fn() } } }
func inDone(ctx context.Context, check func() bool, fn func()) { select { case <-ctx.Done(): if check() { go fn() }; default: } }
func notDone(ctx context.Context, check func() bool, fn func()) { select { case <-ctx.Done(): return; default: }; if check() { go fn() } }

func closable(check func() bool, fn func()) { if closed { return }; if check() { go fn() } }

%s
func generic[T any](v T, init func() error, fn func()) { if err := init(); err != nil { return }; go fn() }
func open(init func() (int, error), fn func())         { if _, err := init(); err != nil { return }; go fn() }

func never() bool    { return false }
func failing() error { return errors.New("no") }

func Test(ctx context.Context, check func() bool, init func() error, count func() int) int { x := 0; %s%s, func() { x = 1 }); return x }
func Other() int { y := 0; _ = context.Background; %s%s, func() { y = 1 }); return y }
`, tc.name, passes[strings.TrimPrefix(tc.call, "go ")], call, tc.callback, call, tc.other)
	}
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	got := make(map[string]string)
	for _, r := range analyzertest.Run(discard{t}, analyzertest.WriteFiles(t, files), analyzer, packages...) {
		for _, f := range r.Result.(*races.Result).Findings {
			if f.Symbol == "Test:x" {
				got[r.Pass.Pkg.Name()] = f.Confidence
			}
		}
	}
	for _, tc := range cases {
		if got[tc.name] != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got[tc.name], tc.want)
		}
	}
}
