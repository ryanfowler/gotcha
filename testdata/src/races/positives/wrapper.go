package positives

import (
	"sync"
	"time"
)

// A goroutine calls a function that makes an access only in some state.
// The function that starts the goroutines makes the object and does not
// set that state, so the access can run.

type waiter struct {
	mu      sync.RWMutex
	done    bool
	pending map[string]*time.Timer
}

// A read lock does not keep two writers apart.
func (w *waiter) stop() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	for _, timer := range w.pending {
		timer.Stop()
	}
	if w.done {
		return false
	}
	w.done = true // want `w.done is written by several goroutines`
	return true
}

func (w *waiter) reject() bool { return w.stop() }

func newWaiter(limits map[string]time.Duration) *waiter {
	w := &waiter{pending: make(map[string]*time.Timer)}
	w.mu.Lock()
	defer w.mu.Unlock()
	for name, limit := range limits {
		w.pending[name] = time.AfterFunc(limit, func() { w.reject() })
	}
	return w
}

type latch struct {
	set bool
	n   int
}

func (l *latch) trip() {
	if !l.set {
		l.set = true
		l.n++
	}
}

func newLatch() int {
	l := &latch{}
	go func() { l.trip() }()
	return l.n // want `l.n is read here and written`
}
