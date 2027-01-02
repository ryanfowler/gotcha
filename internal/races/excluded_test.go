package races_test

import (
	"fmt"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestExcludedSteps checks that code which no run gets to gives no race: an earlier signal, an argument, or a callback always excludes it. Each
// case is in its own package, because a different call can change the result.
func TestExcludedSteps(t *testing.T) {
	t.Parallel()
	const (
		proven = report.ConfidenceProven
		never  = ""
		ctx    = "ctx, cancel := context.WithCancel(context.Background()); defer cancel(); "
		parent = "parent, cancel := context.WithCancel(context.Background()); cancel(); "
		made   = "ch := make(chan int); "
		work   = "func() { if ctx.Err() == nil { x = 1 } }"
		poll   = "func() { select { case <-ctx.Done(): default: x = 1 } }"
		listen = "func() { select { case <-ch: default: x = 1 } }"
		two    = "go %[1]s(); go %[1]s()"
		set    = "func() { x = 1 })"
		no     = "func() bool { return false }"
		yes    = "func() bool { return true }"
	)
	twice := func(start, work string) string { return start + fmt.Sprintf(two, work) }
	cases := []struct{ name, code, want string }{
		// A signal before the start of each goroutine.
		{"Canceled", twice(ctx+"cancel(); ", work), never},
		{"CanceledParent", twice(parent+"ctx, stop := context.WithCancel(parent); defer stop(); ", work), never},
		{"CanceledValue", twice(parent+"ctx := context.WithValue(parent, 1, 2); ", work), never},
		{"CanceledLoop", ctx + "cancel(); for range 2 { go " + work + "() }", never},
		{"CanceledHelper", ctx + "cancel(); go help(ctx, &x); go help(ctx, &x)", never},
		{"CanceledSelect", twice(ctx+"cancel(); ", poll), never},
		{"Closed", twice(made+"close(ch); ", listen), never},
		{"ClosedArgument", made + "close(ch); listen(ch, " + set, never},
		{"ClosedOfTwo", made + "close(ch); listenTwo(nil, ch, " + set, never},

		// A signal that comes later, or only in some runs.
		{"NotCanceled", twice(ctx, work), proven},
		{"CanceledLater", twice(ctx, work) + "; cancel()", proven},
		{"CanceledSometimes", twice(ctx+"if on { cancel() }; ", work), proven},
		{"CanceledBetween", ctx + "go " + work + "(); cancel(); go " + work + "()", proven},
		{"CanceledOther", twice(ctx+"_, stop := context.WithCancel(ctx); stop(); ", work), proven},
		{"CanceledWithout", twice(ctx+"cancel(); ctx = context.WithoutCancel(ctx); ", work), proven},
		{"CanceledEither", twice(ctx+"cancel(); ", "func() { if on || ctx.Err() == nil { x = 1 } }"), proven},
		{"ClosedLater", twice(made, listen) + "; close(ch)", proven},
		{"ClosedOther", twice(made+"other := make(chan int); close(other); ", listen), proven},
		{"ClosedArgumentLater", made + "listen(ch, " + set + "; close(ch)", proven},

		// A loop that has no iteration for this call.
		{"Nil", "each(nil, " + set, never},
		{"Empty", "each([]int{}, " + set, never},
		{"GoNil", "go eachCall(nil, " + set, never},
		{"NilMap", "eachKey(nil, " + set, never},
		{"NoText", "eachByte(\"\", " + set, never},
		{"NoArguments", "eachOf(" + set, never},
		{"List", "each([]int{1}, " + set, proven},
		{"Unknown", "each(list, " + set, proven},
		{"GoList", "go eachCall([]int{1}, " + set, proven},
		{"Map", "eachKey(map[int]int{1: 1}, " + set, proven},
		{"Text", "eachByte(\"a\", " + set, proven},
		{"Arguments", "eachOf(" + set[:len(set)-1] + ", 1)", proven},
		{"NilAndList", "each(nil, func() { on = true }); each([]int{1}, " + set, proven},

		// Callbacks with one result.
		{"Either", "either(" + no + ", " + no + ", " + set, never},
		{"EitherFirst", "either(" + yes + ", " + no + ", " + set, proven},
		{"EitherSecond", "either(" + no + ", " + yes + ", " + set, proven},
		{"EitherFails", "succeeds(fails, fails, " + set, never},
		{"EitherSucceeds", "succeeds(fails, works, " + set, proven},
		{"Waits", "waits(" + no + ", " + set + "; waits(" + yes + ", func() {})", never},
		{"WaitsTrue", "waits(" + yes + ", " + set, proven},
	}
	files := make(map[string]string)
	var packages []string
	for _, tc := range cases {
		packages = append(packages, tc.name)
		files[tc.name+"/a.go"] = fmt.Sprintf(`package %s

import (
	"context"
	"errors"
)

var _ = context.Background

func help(ctx context.Context, n *int) { if ctx.Err() != nil { return }; *n = 1 }
func listen(ch chan int, fn func()) { select { case <-ch: return; default: go fn(); go fn() } }
func listenTwo(a, b chan int, fn func()) { select { case <-a: case <-b: default: go fn(); go fn() } }

func each(list []int, fn func())       { for range list { go fn() } }
func eachCall(list []int, fn func())   { for range list { fn() } }
func eachKey(list map[int]int, fn func()) { for range list { go fn() } }
func eachByte(text string, fn func())  { for range text { go fn() } }
func eachOf(fn func(), list ...int)    { for range list { go fn() } }

func either(a, b func() bool, fn func())    { if a() || b() { go fn() } }
func succeeds(a, b func() error, fn func()) { if a() == nil || b() == nil { go fn() } }
func waits(check func() bool, fn func())    { for !check() {}; go fn() }
func fails() error { return errors.New("no") }
func works() error { return nil }

func Test(on bool, list []int) int { x := 0; %s; return x }
`, tc.name, tc.code)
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
