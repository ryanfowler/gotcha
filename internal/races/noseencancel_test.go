package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestNoSeenCancel has goroutines that examine ctx.Err(). If the result is nil, the goroutine did not see the end of the context, and a later
// cancel orders nothing.
func TestNoSeenCancel(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleGoroutineRace, map[string]string{"p/p.go": `package p

import (
	"context"
	"time"
)

func after(ctx context.Context, fn func()) { if ctx.Err() != nil { return }; go fn() }
func call(ctx context.Context, fn func())  { if err := ctx.Err(); err != nil { return }; fn() }
func set(ctx context.Context, p *int)      { if ctx.Err() == nil { *p = 1 } }

func After(ctx context.Context) int  { x := 0; go after(ctx, func() { x = 1 }); return x } // want "x is read here"
func Call(ctx context.Context) int   { x := 0; go call(ctx, func() { x = 1 }); return x } // want "x is read here"
func Direct(ctx context.Context) int { x := 0; go func() { if ctx.Err() != nil { return }; x = 1 }(); return x } // want "x is read here"
func Loop(ctx context.Context) int   { x := 0; go func() { for ctx.Err() == nil { x = 1 } }(); return x } // want "x is read here"

func CanceledLater(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	go set(c, &x)
	y := x // want "x is read here"
	cancel()
	return y
}

// The goroutine sees the end of the context, and the starter cancels it only after the read.
func Ended(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	go func() { if c.Err() != nil { x = 1 } }()
	y := x
	cancel()
	return y
}

func AfterLoop(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	go func() { for c.Err() == nil { println() }; x = 1 }()
	y := x
	cancel()
	return y
}

func Waits(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	go func() { <-c.Done(); if ctx.Err() != nil { return }; x = 1 }()
	y := x
	cancel()
	return y
}

func ended(ctx context.Context) error { if err := ctx.Err(); err != nil { return err }; return nil }

func EndedInHelper(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	go func() { if ended(c) != nil { x = 1 } }()
	y := x
	cancel()
	return y
}

// The starter cancels the context first, so the goroutine never gets to the write.
func Canceled(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	cancel()
	go set(c, &x)
	return x
}

func CanceledStart(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	cancel()
	go after(c, func() { x = 1 })
	return x
}

func CanceledDirect(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	cancel()
	go func() { if c.Err() != nil { return }; x = 1 }()
	return x
}

type server struct {
	ctx    context.Context
	cancel context.CancelFunc
	n      int
}

func (s *server) stop() { s.cancel() }

// Code that the search does not follow possibly cancels the context before the start.
func (s *server) Field() int {
	s.stop()
	go func() { if s.ctx.Err() != nil { return }; s.n = 1 }()
	return s.n
}

func (s *server) Stored(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.stop()
	go set(c, &x)
	return x
}

func CanceledInLiteral(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	func() { cancel() }()
	go set(c, &x)
	return x
}

func end(cancel func()) { cancel() }

func CanceledInHelper(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	end(cancel)
	go set(c, &x)
	return x
}

func CanceledInGoroutine(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	go func() { cancel(); if c.Err() == nil { x = 1 } }()
	return x
}

func CanceledByArgument(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	go func(ctx context.Context, cancel func()) { cancel(); if ctx.Err() == nil { x = 1 } }(c, cancel)
	return x
}

func Child(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	d, end := context.WithTimeout(c, 5000000000)
	defer end()
	defer cancel()
	go set(d, &x)
	return x // want "x is read here"
}

func CanceledParent(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	d, end := context.WithCancel(c)
	defer end()
	cancel()
	go set(d, &x)
	return x
}

// The end of the context starts the function.
func StartedByCancel(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	go func() { context.AfterFunc(c, func() { if ctx.Err() == nil { x = 1 } }) }()
	y := x
	cancel()
	return y
}

func StartedDirectly(ctx context.Context) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	context.AfterFunc(c, func() { if ctx.Err() == nil { x = 1 } })
	y := x
	cancel()
	return y
}

// A run must get to the start without a cancel.
func CanceledOnBothBranches(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	if on { cancel() } else { cancel() }
	go after(c, func() { x = 1 })
	return x
}

func CanceledInEachCase(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	switch n { case 1: cancel(); case 2: cancel(); default: cancel() }
	go after(c, func() { x = 1 })
	return x
}

func CanceledOnOneBranch(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	if on { cancel() }
	go after(c, func() { x = 1 })
	return x // want "x is read here"
}

func CanceledInPart(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	d2, end := context.WithCancel(c)
	if on { cancel() } else { end() }
	c = d2
	go after(c, func() { x = 1 })
	return x
}

func CanceledBeforeThisStart(ctx context.Context, on bool) int {
	x := 0
	c, cancel := context.WithCancel(ctx)
	if on { cancel() }
	if on { go after(c, func() { x = 1 }) }
	return x
}

func AfterEnd(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	<-c.Done()
	go after(c, func() { x = 1 })
	return x
}

func AfterEndOfParameter(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c := ctx
	if c.Err() == nil { return 0 }
	go after(c, func() { x = 1 })
	return x
}

func InSwitch(ctx context.Context) int {
	x := 0
	switch ctx.Err() { case context.Canceled: go after(ctx, func() { x = 1 }) }
	return x
}

func InCaseOfEnd(ctx context.Context) int {
	x := 0
	select {
	case <-ctx.Done():
		go after(ctx, func() { x = 1 })
	default:
	}
	return x
}

// A context with a time limit that is over at the start.
func Zero(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithTimeout(ctx, 0)
	defer cancel()
	go after(c, func() { x = 1 })
	return x
}

func Negative(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithTimeout(ctx, -time.Second)
	defer cancel()
	go after(c, func() { x = 1 })
	return x
}

func ZeroCause(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithTimeoutCause(ctx, 0, nil)
	defer cancel()
	go after(c, func() { x = 1 })
	return x
}

func Timeout(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	go after(c, func() { x = 1 })
	return x // want "x is read here"
}

func TimeoutParameter(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	go after(c, func() { x = 1 })
	return x // want "x is read here"
}

func ZeroTime(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithDeadline(ctx, time.Time{})
	defer cancel()
	go after(c, func() { x = 1 })
	return x
}

func PastDeadline(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	go after(c, func() { x = 1 })
	return x
}

func PastDeadlineCause(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithDeadlineCause(ctx, time.Now().Add(-time.Second), nil)
	defer cancel()
	go after(c, func() { x = 1 })
	return x
}

func UnknownDeadline(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithDeadline(ctx, time.Now().Add(d))
	defer cancel()
	go after(c, func() { x = 1 })
	return x
}

func Deadline(ctx context.Context, on bool, n int, d time.Duration) int {
	x := 0
	c, cancel := context.WithDeadline(ctx, time.Now().Add(time.Second))
	defer cancel()
	go after(c, func() { x = 1 })
	return x // want "x is read here"
}

// The finding about the last read has an assumption, but the one about the two goroutines has a proof.
func TwoStarts(ctx context.Context) int {
	x := 0
	for i := 0; i < 2; i++ {
		go after(ctx, func() { x = 1 }) // want "x is written by several goroutines"
	}
	return x
}

func Joined(ctx context.Context) int {
	x, done := 0, make(chan struct{})
	go func() { defer close(done); if ctx.Err() != nil { return }; x = 1 }()
	<-done
	return x
}
`}, "p")
}
