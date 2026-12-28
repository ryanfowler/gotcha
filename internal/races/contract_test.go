package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestContractRace(t *testing.T) {
	dir := analyzertest.WriteFiles(t, map[string]string{
		"transport/transport.go": `package transport

import (
	"net/http"
	"sync"
	"sync/atomic"
)

type Fallback struct {
	base http.RoundTripper
	host string
}

func (f *Fallback) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.host != r.URL.Host {
		f.host = r.URL.Host // want "RoundTrip changes Fallback.host without a lock, and a second call uses it; the contract of http.RoundTripper"
	}
	return f.base.RoundTrip(r)
}

// The write is in a function that RoundTrip calls.
type Counted struct {
	http.RoundTripper
	seen map[string]int
}

func (c *Counted) RoundTrip(r *http.Request) (*http.Response, error) {
	c.count(r.Host)
	return c.RoundTripper.RoundTrip(r)
}

func (c *Counted) count(host string) {
	c.seen[host]++ // want "RoundTrip changes Counted.seen without a lock"
}

// Only the write has the lock.
type HalfLocked struct {
	mu    sync.Mutex
	token string
}

func (h *HalfLocked) RoundTrip(r *http.Request) (*http.Response, error) {
	r.Header.Set("Authorization", h.token)
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil {
		h.mu.Lock()
		h.token = resp.Header.Get("Token") // want "RoundTrip changes HalfLocked.token without a lock"
		h.mu.Unlock()
	}
	return resp, err
}

type Locked struct {
	mu    sync.Mutex
	token string
}

func (l *Locked) RoundTrip(r *http.Request) (*http.Response, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.token == "" {
		l.token = r.Host
	}
	return http.DefaultTransport.RoundTrip(r)
}

type Atomic struct {
	calls  int64
	last   atomic.Pointer[string]
	client *http.Client
}

func (a *Atomic) RoundTrip(r *http.Request) (*http.Response, error) {
	atomic.AddInt64(&a.calls, 1)
	a.last.Store(&r.Host)
	return a.client.Do(r)
}

type Once struct {
	once sync.Once
	base http.RoundTripper
}

func (o *Once) RoundTrip(r *http.Request) (*http.Response, error) {
	o.once.Do(func() { o.base = http.DefaultTransport })
	return o.base.RoundTrip(r)
}

// Result leaves the status for its caller, so an object is for one call.
type Result struct {
	Status int
}

func (o *Result) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil {
		o.Status = resp.StatusCode
	}
	return resp, err
}

// The write is to an object that only this call has.
type Copied struct {
	host string
}

func (c *Copied) RoundTrip(r *http.Request) (*http.Response, error) {
	next := *c
	next.host = r.Host + next.host
	return http.Get(next.host)
}

// Wrapped only passes the call on.
type Wrapped struct {
	http.RoundTripper
	name string
}

func (w *Wrapped) SetName(name string) { w.name = name }

// This type has the method, but not the contract.
type Other struct{ n int }

func (o *Other) RoundTrip() { o.n++ }
`,
		"conn/conn.go": `package conn

import (
	"net"
	"sync"
	"time"
)

type Pipe struct {
	net.Conn
	deadline <-chan time.Time
	in       chan []byte
}

func (p *Pipe) Read(b []byte) (int, error) {
	select {
	case data := <-p.in:
		return copy(b, data), nil
	case <-p.deadline:
		return 0, net.ErrClosed
	}
}

func (p *Pipe) SetReadDeadline(t time.Time) error {
	p.deadline = time.After(time.Until(t)) // want "SetReadDeadline changes Pipe.deadline without a lock, and Read reads it at conn.go:19; the contract of net.Conn"
	return nil
}

// Buffered has one goroutine that reads, and one that writes.
type Buffered struct {
	net.Conn
	read, written int
}

func (c *Buffered) Read(b []byte) (int, error) {
	c.read++
	return c.Conn.Read(b)
}

func (c *Buffered) Write(b []byte) (int, error) {
	c.written++
	return c.Conn.Write(b)
}

// Each Write adds to the map that Close reads.
type Stats struct {
	net.Conn
	sizes map[int]int
	sent  map[int]int
}

func (c *Stats) Write(b []byte) (int, error) {
	c.sizes[len(b)]++ // want "Write changes Stats.sizes without a lock, and Close reads it"
	c.sent[len(b)]++
	return c.Conn.Write(b)
}

func (c *Stats) Close() error {
	if c.sent == nil { // the map itself does not change
		return nil
	}
	for size, n := range c.sizes {
		println(size, n)
	}
	return c.Conn.Close()
}

type Locked struct {
	net.Conn
	mu     sync.Mutex
	closed bool
}

func (c *Locked) Read(b []byte) (int, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	return c.Conn.Read(b)
}

func (c *Locked) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.Conn.Close()
}

// Read uses err only after Close closed the channel.
type Signalled struct {
	net.Conn
	done chan struct{}
	err  error
}

func (c *Signalled) Read(b []byte) (int, error) {
	<-c.done
	return 0, c.err
}

func (c *Signalled) Close() error {
	c.err = net.ErrClosed
	close(c.done)
	return nil
}
`,
	})
	analyzertest.Run(t, dir, races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleContractRace: true}}), "transport", "conn")
}
