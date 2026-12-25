package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

func runConfig(t *testing.T, files map[string]string, cfg races.Config, pkgs ...string) {
	t.Helper()
	dir := analyzertest.WriteFiles(t, files)
	analyzertest.Run(t, dir, diagOnly(races.NewAnalyzer(cfg)), pkgs...)
}

// runFiles runs one rule with diagOnly on the given files and packages.
func runFiles(t *testing.T, rule string, files map[string]string, pkgs ...string) {
	t.Helper()
	runConfig(t, files, races.Config{Rules: map[string]bool{rule: true}}, pkgs...)
}

// TestForeignAtomicFields checks fields of other packages: a field of a package
// that the caller does not import, a field in a struct that another package
// contains, and a field of a struct without a name.
func TestForeignAtomicFields(t *testing.T) {
	runConfig(t, map[string]string{
		"base/base.go": `package base

import "sync/atomic"

type Counter struct {
	N     int64
	Inner struct{ M int64 }
}

func (c *Counter) Inc() {
	atomic.AddInt64(&c.N, 1)
	atomic.AddInt64(&c.Inner.M, 1)
}

type Plain struct{ N int64 }

func (p *Plain) Inc() { p.N++ }
`,
		"mid/mid.go": `package mid

import "base"

type Holder struct {
	C *base.Counter
	P *base.Plain
	V struct{ C base.Counter }
}
`,
		"top/top.go": `package top

import (
	"mid"
	"sync/atomic"
)

func Read(h *mid.Holder) int64 {
	return h.C.N // want "field Counter.N is read without sync/atomic, but it is accessed atomically in base"
}

func ReadInner(h *mid.Holder) int64 {
	return h.C.Inner.M // want "field Counter.Inner.M is read without sync/atomic, but it is accessed atomically in base"
}

func Load(h *mid.Holder) int64 {
	return atomic.LoadInt64(&h.P.N) // want "field Plain.N is read atomically here, but it is accessed without sync/atomic in base"
}

func Reset(h, from *mid.Holder) {
	h.V = from.V // want "field Holder.V .containing Counter.N. is written without sync/atomic" "field Holder.V .containing Counter.N. is read without sync/atomic"
}

func Safe(h *mid.Holder) int64 { return atomic.LoadInt64(&h.C.N) }
`,
	}, races.Config{Rules: map[string]bool{report.RuleMixedAtomic: true}}, "top")
}

// TestPeerStartedByNextIteration checks two goroutines for which only one order
// is a race: the reader of one iteration and the writer of the next one.
func TestPeerStartedByNextIteration(t *testing.T) {
	runConfig(t, map[string]string{"peer/peer.go": `package peer

func use(int) {}

func loop(n int) {
	x := 0
	for range n {
		done := make(chan struct{})
		go func() {
			x = 1 // want "x is written in the goroutine .* and read"
			close(done)
		}()
		<-done
		go func() { use(x) }()
	}
}
`}, races.Config{}, "peer")
}

// TestExitInDeferredFunction checks that a function of the program that ends the
// process does not count as an exit that runs the deferred functions, although
// the call never returns.
func TestExitInDeferredFunction(t *testing.T) {
	t.Parallel()
	runConfig(t, map[string]string{"exits/exits.go": `package exits

import (
	"os"
	"runtime"
	"syscall"
)

func die() { os.Exit(1) }

func helperExit() {
	ch := make(chan int)
	defer close(ch)
	close(ch)
	die()
}

func systemExit() {
	ch := make(chan int)
	defer close(ch)
	close(ch)
	syscall.Exit(1)
}

func goexit() {
	ch := make(chan int)
	defer close(ch)
	close(ch) // want "closed here and again by deferred close"
	runtime.Goexit()
}
`}, races.Config{}, "exits")
}
