package traps

import (
	"context"
	"errors"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// This file holds false positives that goguard reported in open-source
// modules.

// A flag of the callee decides whether the goroutine starts. The caller
// knows the flag.
type lexer struct {
	state int
	items chan int
}

func lex(run bool) *lexer {
	l := &lexer{items: make(chan int)}
	if run {
		l.run()
	}
	return l
}

func (l *lexer) run() {
	go func() {
		l.state = 1
		close(l.items)
	}()
}

func lexLater() *lexer {
	l := lex(false)
	l.run()
	return l
}

// Only the first call of Close starts the goroutine.
type session struct {
	mu       sync.Mutex
	gone     bool
	shutdown chan struct{}
}

func (c *session) Close() {
	c.mu.Lock()
	if c.gone {
		c.mu.Unlock()
		return
	}
	c.gone = true
	c.mu.Unlock()
	go func() { close(c.shutdown) }()
}

func closeMany(c *session) {
	for range 3 {
		go c.Close()
	}
	c.Close()
	c.Close()
}

// The timer does not fire before the code starts it with Reset.
type slowWriter struct {
	timer   *time.Timer
	started bool
}

func newSlowWriter() *slowWriter {
	w := &slowWriter{}
	w.timer = time.AfterFunc(time.Duration(math.MaxInt64), func() { w.started = true })
	w.timer.Stop()
	w.started = false
	return w
}

// Each call waits for its goroutine. After the time limit it returns an
// error, and the caller stops.
type framer struct {
	last int
	done chan int
}

func (f *framer) next() (int, error) {
	go func() {
		f.last++
		f.done <- 1
	}()
	select {
	case n := <-f.done:
		return n, nil
	case <-time.After(time.Second):
		return 0, errors.New("timeout")
	}
}

func (f *framer) nextWithTimer() (int, error) {
	go func() {
		f.last++
		f.done <- 1
	}()
	t := time.NewTimer(time.Second)
	defer t.Stop()
	select {
	case n := <-f.done:
		return n, nil
	case <-t.C:
		return 0, errors.New("timeout")
	}
}

func readAll(f *framer) (n int) {
	for {
		if _, err := f.nextWithTimer(); err != nil {
			return n
		}
		if _, err := f.nextWithTimer(); err != nil {
			return n
		}
		n++
	}
}

func readTwo(f *framer) (int, error) {
	if _, err := f.next(); err != nil {
		return 0, err
	}
	if _, err := f.next(); err != nil {
		return 0, err
	}
	return f.last, nil
}

func wait(ctx context.Context, done chan struct{}) error {
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func waitWithContext(ctx context.Context) int {
	n := 0
	done := make(chan struct{})
	go func() {
		n = 1
		close(done)
	}()
	if err := wait(ctx, done); err != nil {
		return 0
	}
	return n
}

// Each iteration makes a new connection.
func dialLoop(addrs []*net.UDPAddr) error {
	for _, addr := range addrs {
		c, err := net.DialUDP("udp", nil, addr)
		if err != nil {
			return err
		}
		go func() { _, _ = c.Read(make([]byte, 8)) }()
	}
	return nil
}

// Only the goroutine that sets the flag first does the work.
type job struct {
	mu   sync.Mutex
	gone bool
	flag atomic.Bool
	n    int
	ch   chan int
}

func (c *job) claimLock() {
	c.mu.Lock()
	if c.gone {
		c.mu.Unlock()
		return
	}
	c.gone = true
	c.mu.Unlock()
	c.n = 1
}

func (c *job) claimCAS() {
	if !c.flag.CompareAndSwap(false, true) {
		return
	}
	c.n = 1
}
func (c *job) claimSwap() {
	if c.flag.Swap(true) {
		return
	}
	close(c.ch)
}

func claimedUnderLock(c *job) {
	for range 3 {
		go c.claimLock()
	}
}

func claimedWithCAS(c *job) {
	for range 3 {
		go c.claimCAS()
	}
}

func claimedWithSwap(c *job) {
	go c.claimSwap()
	go c.claimSwap()
}

func claimedInLiteral(c *job) {
	go func() {
		c.mu.Lock()
		first := !c.gone
		c.gone = true
		c.mu.Unlock()
		if first {
			c.n = 2
		}
	}()
	c.claimLock()
}
