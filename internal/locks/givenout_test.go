package locks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestMissingUnlockOfEmbeddedLock(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleMissingUnlock, map[string]string{
		"p/p.go": `package p

import (
	"io"
	"sync"
)

// client leaves the package only as an io.Closer.
type client struct {
	sync.Mutex
	closed bool
}

func New() io.Closer { return &client{} }

func (c *client) Close() error {
	c.Lock()
	if c.closed {
		return io.EOF // want "lock client\\.Mutex was acquired with Lock at .*"
	}
	c.closed = true
	c.Unlock()
	return nil
}

// Other packages can release the lock of the types below.

type Public struct {
	sync.Mutex
	closed bool
}

func (c *Public) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF
	}
	c.closed = true
	c.Unlock()
	return nil
}

type result struct {
	sync.Mutex
	closed bool
}

func NewResult() *result { return &result{} }

func (c *result) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF
	}
	c.closed = true
	c.Unlock()
	return nil
}

type base struct {
	sync.Mutex
	closed bool
}

type Outer struct{ base }

func (c *base) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF
	}
	c.closed = true
	c.Unlock()
	return nil
}

// The caller in the package releases the lock.
type handed struct {
	sync.Mutex
	closed bool
}

func (c *handed) AcquireSafe() bool {
	c.Lock()
	if c.closed {
		c.Unlock()
		return false
	}
	return true
}

func useHanded(c *handed) {
	if c.AcquireSafe() {
		c.closed = true
		c.Unlock()
	}
}

func UseHanded() { useHanded(&handed{}) }
`,
		"l/l.go": `package l

import (
	"io"
	"sync"
)

type locker struct {
	sync.Mutex
	closed bool
}

func NewLocker() sync.Locker { return &locker{} }

func (c *locker) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF
	}
	c.closed = true
	c.Unlock()
	return nil
}
`,
		"m/m.go": `package main

import (
	"io"
	"sync"
)

type Client struct {
	sync.Mutex
	closed bool
}

func (c *Client) Close() error {
	c.Lock()
	if c.closed {
		return io.EOF // want "lock Client\\.Mutex was acquired with Lock at .*"
	}
	c.closed = true
	c.Unlock()
	return nil
}

func main() {
	c := &Client{}
	c.Close()
	c.Close()
}
`,
	}, "p", "l", "m")
}
