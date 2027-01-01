package races_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCallbackOrder checks what a function of a different package waits for before a callback or before it starts a goroutine, and what it
// signals after the callback. Each case is the body
// of a function with the variable x.
func TestCallbackOrder(t *testing.T) {
	t.Parallel()
	const group = "var wg, other sync.WaitGroup; _ = &other; wg.Add(1); "
	const channel = "ch, other := make(chan struct{}), make(chan struct{}); _, _ = ch, other; "
	const cancel = "ctx, cancel := context.WithCancel(context.Background()); other, end := context.WithCancel(context.Background()); _, _, _, _ = ctx, cancel, other, end; "
	cases := []struct {
		name  string
		code  string
		races bool
	}{
		// A signal after the callback.
		{"Done", group + "go func() { lib.Done(&wg, func() { x = 1 }) }(); wg.Wait(); println(x)", false},
		{"GoDone", group + "go lib.Done(&wg, func() { x = 1 }); wg.Wait(); println(x)", false},
		{"Close", channel + "go func() { lib.Close(ch, func() { x = 1 }) }(); <-ch; println(x)", false},
		{"GoClose", channel + "go lib.Close(ch, func() { x = 1 }); <-ch; println(x)", false},
		{"DoneFirst", group + "go func() { lib.DoneFirst(&wg, func() { x = 1 }) }(); wg.Wait(); println(x)", true},
		{"GoDoneFirst", group + "go lib.DoneFirst(&wg, func() { x = 1 }); wg.Wait(); println(x)", true},
		{"DoneOther", group + "go func() { lib.Done(&other, func() { x = 1 }) }(); go wg.Done(); wg.Wait(); println(x)", true},
		{"CloseOther", channel + "go lib.Close(other, func() { x = 1 }); go close(ch); <-ch; println(x)", true},
		{"ReadFirst", group + "go lib.Done(&wg, func() { x = 1 }); println(x); wg.Wait()", true},

		// A wait before the callback, in the goroutine of a go statement.
		{"Wait", channel + "go lib.AfterWait(ch, func() { println(x) }); x = 1; close(ch)", false},
		{"WaitHelper", channel + "go lib.AfterHelper(ch, func() { println(x) }); x = 1; close(ch)", false},
		{"WaitGroup", group + "go lib.AfterGroup(&wg, func() { println(x) }); x = 1; wg.Done()", false},
		{"WaitEarly", channel + "go lib.AfterWait(ch, func() { println(x) }); close(ch); x = 1", true},
		{"WaitOther", channel + "close(other); go lib.AfterWait(other, func() { println(x) }); x = 1; close(ch)", true},
		{"WaitGroupEarly", group + "go lib.AfterGroup(&wg, func() { println(x) }); wg.Done(); x = 1", true},
		{"WaitGroupOther", group + "go lib.AfterGroup(&other, func() { println(x) }); x = 1; wg.Done()", true},
		{"WaitGroupPart", group + "wg.Add(1); go lib.AfterGroup(&wg, func() { println(x) }); wg.Done(); x = 1; wg.Done()", false},
		{"WaitGroupLoop", group + "i := 0\nloop:\n\twg.Add(1); i++; if i < 2 { goto loop }; go lib.AfterGroup(&wg, func() { println(x) }); wg.Done(); wg.Done(); x = 1", false},
		{"WaitIf", channel + "go lib.AfterIf(ch, len(os.Args) > 1, func() { println(x) }); x = 1; close(ch)", true},
		{"WaitLast", channel + "go lib.WaitLast(ch, func() { println(x) }); x = 1; close(ch)", true},
		{"WaitBoth", channel + "close(other); go lib.AfterBoth(other, ch, func() { println(x) }); x = 1; close(ch)", false},
		{"WaitBothEarly", channel + "close(other); close(ch); go lib.AfterBoth(other, ch, func() { println(x) }); x = 1", true},
		{"WaitStart", channel + "go lib.StartAfter(ch, func() { println(x) }); x = 1; close(ch)", false},
		{"WaitStartEarly", channel + "go lib.StartAfter(ch, func() { println(x) }); close(ch); x = 1", true},
		{"TwoGoroutines", channel + "go lib.AfterWait(ch, func() { println(x) }); go func() { x = 1; close(ch) }()", false},
		{"TwoGoroutinesOther", channel + "close(other); go lib.AfterWait(other, func() { println(x) }); go func() { x = 1; close(ch) }()", true},
		{"Relay", channel + "go lib.AfterWait(ch, func() { close(other) }); go func() { x = 1; close(ch) }(); <-other; println(x)", false},

		// A wait before the callback, in a goroutine that the function starts.
		{"Cancel", cancel + "lib.OnCancel(ctx, func() { println(x) }); x = 1; cancel()", false},
		{"CancelDeferred", cancel + "defer cancel(); lib.OnCancel(ctx, func() { println(x) }); x = 1", false},
		{"CancelEarly", cancel + "lib.OnCancel(ctx, func() { println(x) }); cancel(); x = 1", true},
		{"CancelOther", cancel + "end(); lib.OnCancel(other, func() { println(x) }); x = 1; cancel()", true},
		{"CancelParent", cancel + "child, stop := context.WithCancel(ctx); stop(); lib.OnCancel(child, func() { println(x) }); x = 1", true},
		{"CancelEarlyAndDeferred", cancel + "defer cancel(); cancel(); lib.OnCancel(ctx, func() { println(x) }); x = 1", true},
		{"CancelEarlyAndLater", cancel + "lib.OnCancel(ctx, func() { println(x) }); cancel(); x = 1; cancel()", true},
		{"CancelPossiblyEarly", cancel + "lib.OnCancel(ctx, func() { println(x) }); if len(os.Args) > 1 { cancel() }; x = 1; cancel()", false},
		{"CancelChildOnly", cancel + "defer cancel(); child, stop := context.WithCancel(ctx); stop(); lib.OnCancel(child, func() { println(x) }); x = 1", true},
		{"CancelParentOnly", cancel + "child, stop := context.WithCancel(ctx); defer stop(); cancel(); lib.OnCancel(child, func() { println(x) }); x = 1", true},
		{"CancelParentLater", cancel + "child, stop := context.WithCancel(ctx); defer stop(); lib.OnCancel(child, func() { println(x) }); x = 1; cancel()", false},
		{"CancelNever", cancel + "lib.OnCancel(context.Background(), func() { println(x) }); x = 1", false},
		{"CancelLast", cancel + "lib.CancelLast(ctx, func() { println(x) }); x = 1; cancel()", true},
		{"CancelIf", cancel + "lib.OnCancelIf(ctx, len(os.Args) > 1, func() { println(x) }); x = 1; cancel()", true},
		{"Lock", "var mu sync.Mutex; mu.Lock(); lib.AfterLock(&mu, func() { println(x) }); x = 1; mu.Unlock()", false},
		{"LockUnused", "var mu sync.Mutex; lib.AfterLock(&mu, func() { println(x) }); x = 1", true},
		{"Later", channel + "lib.Later(ch, func() { println(x) }); x = 1; close(ch)", false},
		{"LaterEarly", channel + "lib.Later(ch, func() { println(x) }); close(ch); x = 1", true},

		// A different callback, or a sync.Once, before the callback.
		{"Two", "go lib.Two(func() {}, func() { x = 1 }); println(x)", true},
		{"TwoWaits", channel + "go lib.Two(func() { <-ch }, func() { println(x) }); x = 1; close(ch)", false},
		{"TwoOtherWait", channel + "go lib.Two(func() {}, func() { x = 1 }); go close(ch); <-ch; println(x)", true},
		{"TwoDoneBetween", group + "go lib.TwoDoneBetween(&wg, func() {}, func() { x = 1 }); wg.Wait(); println(x)", true},
		{"TwoNever", "go lib.Two(func() { select {} }, func() { x = 1 }); println(x)", false},
		{"Once", "var once sync.Once; go lib.AfterOnce(&once, func() { println(x) }); x = 1", true},
		{"OnceShared", "var once sync.Once; go lib.AfterOnce(&once, func() { println(x) }); once.Do(func() { x = 1 })", false},

		// A wait before the function starts a goroutine without a callback.
		{"Load", channel + "go lib.Load(ch, &x); x = 1; close(ch)", false},
		{"LoadEarly", channel + "go lib.Load(ch, &x); close(ch); x = 1", true},
		{"LoadSent", "ch := make(chan struct{}, 1); go lib.Load(ch, &x); ch <- struct{}{}; x = 1", true},
		{"LoadOther", channel + "close(other); go lib.Load(other, &x); x = 1; close(ch)", true},
		{"LoadIf", channel + "go lib.LoadIf(ch, len(os.Args) > 1, &x); x = 1; close(ch)", true},
		{"LoadFirst", channel + "go lib.LoadFirst(ch, &x); x = 1; close(ch)", true},
		{"LoadHelper", channel + "go lib.LoadHelper(other, ch, &x); close(other); x = 1; close(ch)", false},
		{"LoadLater", channel + "go lib.LoadLater(other, ch, &x); close(other); x = 1; close(ch)", false},
		{"LoadGroup", group + "go lib.LoadGroup(&wg, &x); x = 1; wg.Done()", false},
		{"LoadGroupEarly", group + "go lib.LoadGroup(&wg, &x); wg.Done(); x = 1", true},
		{"LoadCancel", cancel + "go lib.LoadCancel(ctx, &x); x = 1; cancel()", false},
		{"LoadCancelEarly", cancel + "go lib.LoadCancel(ctx, &x); cancel(); x = 1", true},
		{"LoadWithoutGo", channel + "close(ch); lib.Load(ch, &x); x = 1", true},
		{"LoadLocked", channel + "var mu sync.Mutex; go lib.LoadLocked(ch, &mu, &x); x = 1; close(ch)", false},
		{"LoadLockedEarly", channel + "var mu sync.Mutex; go lib.LoadLocked(ch, &mu, &x); close(ch); x = 1", true},
		{"LoadLockedHeld", channel + "var mu sync.Mutex; mu.Lock(); go lib.LoadLocked(ch, &mu, &x); close(ch); x = 1; mu.Unlock()", false},
		{"LoadLockedHeldDeferred", channel + "var mu sync.Mutex; mu.Lock(); defer mu.Unlock(); go lib.LoadLocked(ch, &mu, &x); close(ch); x = 1", false},
		{"LoadLockedFree", channel + "var mu sync.Mutex; mu.Lock(); go lib.LoadLocked(ch, &mu, &x); close(ch); mu.Unlock(); x = 1", true},
		{"RunLocked", channel + "var mu sync.Mutex; go lib.RunLocked(ch, &mu, func() { println(x) }); close(ch); mu.Lock(); x = 1; mu.Unlock()", false},
		{"RunLockedEarly", channel + "var mu sync.Mutex; go lib.RunLocked(ch, &mu, func() { println(x) }); close(ch); x = 1", true},
		{"LoadTwo", channel + "go lib.Load(ch, &x); go func() { x = 1; close(ch) }()", false},
		{"LoadTwoOther", channel + "close(other); go lib.Load(other, &x); go func() { x = 1; close(ch) }()", true},
		{"LoadFar", channel + "go far.Load(ch, &x); x = 1; close(ch)", false},
		{"LoadFarStart", channel + "go far.LoadStart(ch, &x); x = 1; close(ch)", false},

		{"Twice", channel + "lib.Twice(ch, func() { println(x) }); x = 1; close(ch)", true},
	}
	var app strings.Builder
	app.WriteString("package app\n\nimport (\n\t\"context\"\n\t\"far\"\n\t\"lib\"\n\t\"os\"\n\t\"sync\"\n)\n\nvar _ = context.Background\nvar _ sync.Mutex\nvar _ = os.Args\n\n")
	for _, tc := range cases {
		fmt.Fprintf(&app, "func %s() {\n\tx := 0\n\t%s\n}\n\n", tc.name, tc.code)
	}
	const header = "\n\nimport (\n\t\"context\"\n\t\"sync\"\n"
	dir := analyzertest.WriteFiles(t, map[string]string{
		"lib/lib.go": "package lib" + header + `)

func Done(wg *sync.WaitGroup, fn func())      { defer wg.Done(); fn() }
func DoneFirst(wg *sync.WaitGroup, fn func()) { wg.Done(); fn() }
func Signal(wg *sync.WaitGroup)                { wg.Done() }
func Close(ch chan struct{}, fn func())       { fn(); close(ch) }

func AfterWait(ch <-chan struct{}, fn func())         { <-ch; fn() }
func AfterGroup(wg *sync.WaitGroup, fn func())        { wg.Wait(); fn() }
func AfterBoth(a, b <-chan struct{}, fn func())       { <-a; <-b; fn() }
func AfterIf(ch <-chan struct{}, ok bool, fn func())  { if ok { <-ch }; fn() }
func WaitLast(ch <-chan struct{}, fn func())          { fn(); <-ch }
func StartAfter(ch <-chan struct{}, fn func())        { <-ch; go fn() }
func AfterHelper(ch <-chan struct{}, fn func())       { receive(ch); fn() }
func receive(ch <-chan struct{})                      { <-ch }

func OnCancel(ctx context.Context, fn func())            { go func() { <-ctx.Done(); fn() }() }
func OnCancelIf(ctx context.Context, ok bool, fn func()) { go func() { if ok { <-ctx.Done() }; fn() }() }
func CancelLast(ctx context.Context, fn func())          { go func() { fn(); <-ctx.Done() }() }
func AfterLock(mu *sync.Mutex, fn func())                { go func() { mu.Lock(); mu.Unlock(); fn() }() }
func Later(ch <-chan struct{}, fn func())                { go func() { <-ch; fn() }() }

func Two(first, fn func())                  { first(); fn() }
func TwoDoneBetween(wg *sync.WaitGroup, first, fn func()) { first(); wg.Done(); fn() }
func AfterOnce(once *sync.Once, fn func())  { once.Do(func() {}); fn() }

func Load(ch <-chan struct{}, p *int)                 { <-ch; go func() { println(*p) }() }
func LoadIf(ch <-chan struct{}, ok bool, p *int)      { if ok { <-ch }; go func() { println(*p) }() }
func LoadFirst(ch <-chan struct{}, p *int)            { go func() { println(*p) }(); <-ch }
func LoadGroup(wg *sync.WaitGroup, p *int)            { wg.Wait(); go func() { println(*p) }() }
func LoadCancel(ctx context.Context, p *int)          { <-ctx.Done(); go func() { println(*p) }() }
func LoadHelper(a, b <-chan struct{}, p *int)         { <-a; load(b, p) }
func LoadLocked(ch <-chan struct{}, mu *sync.Mutex, p *int) { <-ch; mu.Lock(); go func() { println(*p) }(); mu.Unlock() }
func RunLocked(ch <-chan struct{}, mu *sync.Mutex, fn func()) { <-ch; mu.Lock(); fn(); mu.Unlock() }
func LoadLater(a, b <-chan struct{}, p *int)          { <-a; go func() { <-b; println(*p) }() }
func load(ch <-chan struct{}, p *int)                 { <-ch; go func() { println(*p) }() }

func Twice(ch <-chan struct{}, fn func())                { go func() { fn(); <-ch; fn() }() }
`,
		// The functions of far give the callback to lib, or call it themselves between two calls of lib.
		"far/far.go": "package far" + header + "\t\"lib\"\n" + `)

func Done(wg *sync.WaitGroup, fn func())       { lib.Done(wg, fn) }
func AfterWait(ch <-chan struct{}, fn func())  { lib.AfterWait(ch, fn) }
func OnCancel(ctx context.Context, fn func())  { lib.OnCancel(ctx, fn) }
func After(ch <-chan struct{}, fn func())      { lib.AfterWait(ch, func() {}); fn() }
func Before(wg *sync.WaitGroup, fn func())     { fn(); lib.Done(wg, func() {}) }
func Load(ch <-chan struct{}, p *int)          { lib.Load(ch, p) }
func LoadStart(ch <-chan struct{}, p *int)     { go lib.Load(ch, p) }
func Between(wg *sync.WaitGroup, fn func())    { lib.Signal(wg); fn() }
`,
		"app/app.go": app.String(),
		"app2/app2.go": "package app2" + header + "\t\"far\"\n" + `)

func Done() {
	x := 0
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { far.Done(&wg, func() { x = 1 }) }()
	wg.Wait()
	println(x)
}

func AfterWait() {
	x := 0
	ch := make(chan struct{})
	go far.AfterWait(ch, func() { println(x) })
	x = 1
	close(ch)
}

func OnCancel() {
	x := 0
	ctx, cancel := context.WithCancel(context.Background())
	far.OnCancel(ctx, func() { println(x) })
	x = 1
	cancel()
}

func After() {
	x := 0
	ch := make(chan struct{})
	go far.After(ch, func() { println(x) })
	x = 1
	close(ch)
}

func Before() {
	x := 0
	var wg sync.WaitGroup
	wg.Add(1)
	go far.Before(&wg, func() { x = 1 })
	wg.Wait()
	println(x)
}

func Between() {
	x := 0
	var wg sync.WaitGroup
	wg.Add(1)
	go far.Between(&wg, func() { x = 1 })
	wg.Wait()
	println(x) // the goroutine signals before the callback
}
`,
	})
	want := map[string]bool{"Between:x": true}
	for _, tc := range cases {
		if tc.races {
			want[tc.name+":x"] = true
		}
	}
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}})
	for _, r := range analyzertest.Run(discard{t}, dir, analyzer, "app", "app2") {
		for _, f := range r.Result.(*races.Result).Findings {
			if !want[f.Symbol] || f.Rule != report.RuleGoroutineRace || f.Confidence != report.ConfidenceProven {
				t.Errorf("unexpected %s %s for %s: %s", f.Confidence, f.Rule, f.Symbol, f.Message)
			}
			delete(want, f.Symbol)
		}
	}
	for symbol := range want {
		t.Errorf("no finding for %s", symbol)
	}
}
