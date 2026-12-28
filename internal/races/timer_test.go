package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestTriggeredTimer checks a function of a timer that closes a channel. A goroutine that starts this function, with the end of a context or
// with Reset, comes before each receive from the channel.
func TestTriggeredTimer(t *testing.T) {
	t.Parallel()
	const onEnd, timer = "context.AfterFunc(ctx, func() { close(done) }); ", "t := time.AfterFunc(time.Hour, func() { close(done) }); "
	cases := []struct {
		name  string
		races bool
		code  string
	}{
		{"cancel", false, onEnd + "go func() { x = 1; cancel() }()"},
		{"relay", false, onEnd + "ch := make(chan int); go func() { x = 1; ch <- 1 }(); go func() { <-ch; cancel() }()"},
		{"reset", false, timer + "go func() { x = 1; t.Reset(0) }()"},
		{"parked", false, timer + "t.Stop(); go func() { x = 1; t.Reset(0) }()"},
		{"child", false, "child, stop := context.WithCancel(ctx); defer stop(); context.AfterFunc(child, func() { close(done) }); go func() { x = 1; cancel() }()"},
		{"cancelfirst", true, onEnd + "go func() { cancel(); x = 1 }()"},
		{"startercancels", true, onEnd + "go func() { x = 1 }(); cancel()"},
		{"resetfirst", true, timer + "go func() { t.Reset(0); x = 1 }()"},
		{"othercontext", true, onEnd + "_, other := context.WithCancel(context.Background()); go func() { x = 1; other() }(); cancel()"},
		{"othertimer", true, timer + "other := time.AfterFunc(time.Hour, func() {}); go func() { x = 1; other.Reset(0) }(); t.Reset(0)"},
		{"plain", true, timer + "defer t.Stop(); go func() { x = 1; cancel() }()"},
	}
	files, pkgs := make(map[string]string), make([]string, 0, len(cases))
	for _, test := range cases {
		files[test.name+"/a.go"] = "package " + test.name + `

import (
	"context"
	"time"
)

const _ = time.Second

func Run() int {
	x := 0
	done := make(chan bool)
	ctx, cancel := context.WithCancel(context.Background())
	_, _ = ctx, cancel
	` + test.code + `
	<-done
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
		want := ""
		if test.races {
			want = report.ConfidenceProven
		}
		if got[test.name] != want {
			t.Errorf("%s: the finding is %q, want %q", test.name, got[test.name], want)
		}
	}
}
