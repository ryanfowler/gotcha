package positives

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Each function here stores a timer after the timer can already fire, and
// the timer function reads the variable.

type timerCloser struct {
	stop func() bool
}

func newTimerCloser(ctx context.Context) *timerCloser {
	c := &timerCloser{}
	c.stop = context.AfterFunc(ctx, func() { c.Close() }) // want `c.stop is written here after the timer starts`
	return c
}

func (c *timerCloser) Close() { c.stop() }

// clock is an interface that tests use to control the time.
type timerClock interface {
	AfterFunc(d time.Duration, f func()) timerStopper
}

type timerStopper interface {
	Stop() bool
	Reset(d time.Duration) bool
}

type timerSession struct {
	clock timerClock
	timer timerStopper
}

func (s *timerSession) start(d time.Duration) {
	s.timer = s.clock.AfterFunc(d, s.fire) // want `s.timer is written here after the timer starts`
}

func (s *timerSession) fire() { s.timer.Stop() }

// The timer function reads the timer only in some states. The state is
// right from the start. The lock of the timer function has no effect,
// because newPool does not hold it.
type timerPool struct {
	mu    sync.Mutex
	limit time.Duration
	conns []int
	drain *time.Timer
}

func newTimerPool(limit time.Duration) *timerPool {
	p := &timerPool{limit: limit}
	p.drain = time.AfterFunc(limit, func() { p.empty() }) // want `p.drain is written here after the timer starts`
	return p
}

func (p *timerPool) empty() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.limit > 0 {
		p.drain.Stop()
	}
	p.conns = nil
}

// The timer function claims the work first. Nothing keeps it from the
// claim before the store.
type timerWriter struct {
	busy  timerFlag
	timer *time.Timer
}

type timerFlag struct{ v atomic.Int32 }

func (f *timerFlag) take() bool { return f.v.CompareAndSwap(0, 1) }

func (w *timerWriter) run(d time.Duration) {
	w.timer = time.AfterFunc(d, w.ping) // want `w.timer is written here after the timer starts`
}

func (w *timerWriter) ping() {
	if w.busy.take() {
		w.write(1)
	}
}

func (w *timerWriter) write(kind int) {
	rest := 0
	for {
		kind |= rest
		if kind == 0 {
			return
		}
		rest = w.send(kind)
		kind = 0
	}
}

func (w *timerWriter) send(kind int) int {
	if kind&1 != 0 {
		w.timer.Reset(time.Second)
	}
	return kind >> 1
}
