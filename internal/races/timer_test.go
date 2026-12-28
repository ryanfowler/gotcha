package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestTriggeredTimer checks an access after a wait. The goroutine of the other access possibly ends this wait with a call that starts the
// function of a timer.
func TestTriggeredTimer(t *testing.T) {
	t.Parallel()
	const proven, likely = report.ConfidenceProven, report.ConfidenceLikely
	const onEnd, timer = "context.AfterFunc(ctx, func() { close(done) }); ", "t := time.AfterFunc(time.Hour, func() { close(done) }); "
	const channel = "t := time.NewTimer(time.Hour); "
	const wait = "; <-done"
	cases := []struct{ name, confidence, code string }{
		// Only the call after the write ends the wait. This code is correct.
		{"cancel", likely, onEnd + "go func() { x = 1; cancel() }()" + wait},
		{"deferred", likely, "defer cancel(); " + onEnd + "go func() { defer cancel(); x = 1 }()" + wait},
		{"relay", likely, onEnd + "ch := make(chan int); go func() { x = 1; ch <- 1 }(); go func() { <-ch; cancel() }()" + wait},
		{"child", likely, "child, stop := context.WithCancel(ctx); defer stop(); context.AfterFunc(child, func() { close(done) }); go func() { x = 1; cancel() }()" + wait},
		{"unknown", likely, "context.AfterFunc(Given, func() { close(done) }); go func() { x = 1; cancel() }()" + wait},
		{"parent", likely, "child, stop := context.WithCancel(Given); context.AfterFunc(child, func() { close(done) }); go func() { x = 1; stop() }()" + wait},
		{"reset", likely, timer + "go func() { x = 1; t.Reset(0) }()" + wait},
		{"method", likely, timer + "reset := t.Reset; go func() { x = 1; reset(0) }()" + wait},
		{"escapes", likely, timer + "Kept = t; go func() { x = 1; t.Reset(0) }()" + wait},
		{"short", likely, "t := time.AfterFunc(time.Second, func() { close(done) }); go func() { x = 1; t.Reset(0) }()" + wait},
		{"parked", likely, timer + "t.Stop(); go func() { x = 1; t.Reset(0) }()" + wait},
		{"channel", likely, channel + "go func() { x = 1; t.Reset(0) }(); <-t.C"},
		{"fromstarter", likely, channel + "go func() { <-t.C; println(x) }(); x = 1; t.Reset(0); return 0"},
		{"reader", likely, onEnd + "go func() { x = 1; cancel() }(); go func() { <-done; println(x) }(); return 0"},

		// A call after the write is not the only one that ends the wait. This code has a race.
		{"canceltwice", likely, onEnd + "go func() { cancel(); x = 1; cancel() }()" + wait},
		{"bothcancel", likely, onEnd + "go func() { x = 1; cancel() }(); cancel()" + wait},
		{"thirdcancels", likely, onEnd + "go func() { x = 1; cancel() }(); go func() { cancel() }()" + wait},
		{"othercontext", likely, onEnd + "_, other := context.WithCancel(context.Background()); go func() { x = 1; other() }(); cancel()" + wait},
		{"bothreset", likely, timer + "go func() { x = 1; t.Reset(0) }(); t.Reset(0)" + wait},
		{"othertimer", likely, timer + "other := time.NewTimer(time.Hour); go func() { x = 1; other.Reset(0) }(); t.Reset(0)" + wait},
		{"otherchannel", likely, channel + "u := time.NewTimer(time.Hour); go func() { x = 1; u.Reset(0) }(); <-t.C"},
		{"foreignreset", likely, timer + "Use(t); go func() { x = 1; t.Reset(0) }()" + wait},
		{"onefunction", likely, "end := func() { close(done) }; time.AfterFunc(0, end); t := time.AfterFunc(time.Hour, end); go func() { x = 1; t.Reset(0) }()" + wait},
		{"secondclose", likely, onEnd + "go func() { close(done) }(); go func() { x = 1; cancel() }()" + wait},

		// No call after the write starts a function, or the other access does not wait.
		{"cancelfirst", proven, onEnd + "go func() { cancel(); x = 1 }()" + wait},
		{"startercancels", proven, onEnd + "go func() { x = 1 }(); cancel()" + wait},
		{"resetfirst", proven, timer + "go func() { t.Reset(0); x = 1 }()" + wait},
		{"plain", proven, timer + "defer t.Stop(); go func() { x = 1; cancel() }()" + wait},
		{"channelfirst", proven, channel + "go func() { t.Reset(0); x = 1 }(); <-t.C"},
		{"nowait", proven, onEnd + "go func() { x = 1; cancel() }()"},
		{"noreset", proven, channel + "go func() { x = 1 }(); <-t.C"},
		{"waitbefore", proven, onEnd + "<-Out; go func() { x = 1; cancel() }()"},
	}
	files, pkgs := make(map[string]string), make([]string, 0, len(cases))
	for _, test := range cases {
		files[test.name+"/a.go"] = "package " + test.name + `

import (
	"context"
	"time"
)

var (
	Given context.Context
	Kept  *time.Timer
	Out   chan bool
	Use   func(*time.Timer)
)

func Run() int {
	x := 0
	done := make(chan bool)
	ctx, cancel := context.WithCancel(context.Background())
	_, _, _ = ctx, cancel, done
	` + test.code + `
	return x
}
`
		pkgs = append(pkgs, test.name)
	}
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	got := make(map[string]string)
	for _, r := range analyzertest.Run(discard{t}, analyzertest.WriteFiles(t, files), analyzer, pkgs...) {
		for _, f := range r.Result.(*races.Result).Findings {
			got[r.Pass.Pkg.Path()] = f.Confidence
		}
	}
	for _, test := range cases {
		if got[test.name] != test.confidence {
			t.Errorf("%s: the finding is %q, want %q", test.name, got[test.name], test.confidence)
		}
	}
}
