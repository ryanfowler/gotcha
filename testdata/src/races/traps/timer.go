package traps

import (
	"context"
	"sync"
	"time"
)

// Each function here stores a timer in a variable that the timer function
// also uses, in an order that is correct.

// The first duration is only there to be replaced.
type timerDir struct {
	clean *time.Timer
}

func newTimerDir(limit time.Duration) *timerDir {
	d := &timerDir{}
	d.clean = time.AfterFunc(time.Hour, d.fire)
	d.clean.Reset(limit)
	return d
}

func (d *timerDir) fire() { d.clean.Stop() }

// The cache has an element only after a call of put, and the lock puts
// newCache and put before the timer function.
type timerCache struct {
	mu    sync.Mutex
	items []int
	flush *time.Timer
}

func newTimerCache(d time.Duration) *timerCache {
	c := &timerCache{}
	c.flush = time.AfterFunc(d, c.age)
	return c
}

func (c *timerCache) put(x int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = append(c.items, x)
}

func (c *timerCache) age() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) != 0 {
		c.flush.Reset(time.Second)
	}
}

// Both sides hold the lock.
type timerLocked struct {
	mu    sync.Mutex
	limit time.Duration
	timer *time.Timer
}

func (l *timerLocked) start() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.timer = time.AfterFunc(l.limit, l.fire)
}

func (l *timerLocked) fire() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit > 0 {
		l.timer.Stop()
	}
}

// The timer function waits for the lock before it reads the timer.
type timerGate struct {
	mu    sync.Mutex
	limit time.Duration
	timer *time.Timer
}

func (g *timerGate) start() {
	g.mu.Lock()
	g.timer = time.AfterFunc(g.limit, g.fire)
	g.mu.Unlock()
}

func (g *timerGate) fire() {
	g.mu.Lock()
	g.mu.Unlock()
	if g.limit > 0 {
		g.timer.Stop()
	}
}

// The timer function waits until the timer is stored.
type timerWaiting struct {
	ready chan struct{}
	limit time.Duration
	timer *time.Timer
}

func newTimerWaiting(limit time.Duration) *timerWaiting {
	w := &timerWaiting{ready: make(chan struct{}), limit: limit}
	w.timer = time.AfterFunc(limit, w.fire)
	close(w.ready)
	return w
}

func (w *timerWaiting) fire() {
	<-w.ready
	if w.limit > 0 {
		w.timer.Stop()
	}
}

// Only this function can end the context, and it does so after the store.
type timerTask struct {
	stop func() bool
}

func runTimerTask(work func()) {
	ctx, cancel := context.WithCancel(context.Background())
	t := &timerTask{}
	t.stop = context.AfterFunc(ctx, func() { t.stop() })
	work()
	cancel()
}

// Both sides hold the lock, and a helper takes it.
type timerHelper struct {
	mu    sync.Mutex
	limit time.Duration
	timer *time.Timer
}

func (h *timerHelper) lock() { h.mu.Lock() }

func (h *timerHelper) start() {
	h.lock()
	h.timer = time.AfterFunc(h.limit, h.fire)
	h.mu.Unlock()
}

func (h *timerHelper) fire() {
	h.lock()
	if h.limit > 0 {
		h.timer.Stop()
	}
	h.mu.Unlock()
}
