package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestOpenChannel checks an access that a goroutine makes only after the close of a channel. No run makes it if no code closes the channel.
func TestOpenChannel(t *testing.T) {
	t.Parallel()
	const loop = "go func() { for range ch { }; x = 1 }(); ch <- 1"
	cases := []struct {
		name  string
		races bool
		code  string
	}{
		{"loop", false, loop},
		{"result", false, "go func() { if _, ok := <-ch; !ok { x = 1 } }(); ch <- 1"},
		{"helper", false, "go func() { for range ch { }; x = 1 }(); go send(ch)"},
		{"closed", true, loop + "; close(ch)"},
		{"thirdcloses", true, loop + "; go close(ch)"},
		{"leaves", true, "go func() { for v := range ch { if v > 0 { break } }; x = 1 }(); ch <- 1"},
	}
	files, pkgs := make(map[string]string), make([]string, 0, len(cases))
	for _, test := range cases {
		files[test.name+"/a.go"] = "package " + test.name + `

func send(ch chan int) { ch <- 1 }

func Run() {
	x := 0
	ch := make(chan int)
	` + test.code + `
	println(x)
	_ = ch
}
`
		pkgs = append(pkgs, test.name)
	}
	analyzer := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	got := make(map[string]bool)
	for _, r := range analyzertest.Run(discard{t}, analyzertest.WriteFiles(t, files), analyzer, pkgs...) {
		got[r.Pass.Pkg.Path()] = len(r.Result.(*races.Result).Findings) > 0
	}
	for _, test := range cases {
		if got[test.name] != test.races {
			t.Errorf("%s: a finding is %v, want %v", test.name, got[test.name], test.races)
		}
	}
}
