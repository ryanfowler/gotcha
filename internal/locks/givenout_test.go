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

func TestMissingUnlockOfAliasedOwner(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleMissingUnlock, map[string]string{"a/a.go": `package a

import (
	"io"
	"sync"
)

type direct struct {
	sync.Mutex
	closed bool
}

type Direct = direct

func NewDirect() *Direct { return &direct{} }

func (c *direct) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF
	}
	c.closed = true
	c.Unlock()
	return nil
}

type pointed struct {
	sync.Mutex
	closed bool
}

type Pointed = *pointed

func (c *pointed) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF
	}
	c.closed = true
	c.Unlock()
	return nil
}

type chained struct {
	sync.Mutex
	closed bool
}

type (
	inner   = []*chained
	Chained = map[string]inner
)

func (c *chained) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF
	}
	c.closed = true
	c.Unlock()
	return nil
}

type hidden struct {
	sync.Mutex
	closed bool
}

type short = hidden

func NewHidden() *short { return &hidden{} }

func (c *hidden) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF
	}
	c.closed = true
	c.Unlock()
	return nil
}

type copied struct {
	sync.Mutex
	closed bool
}

type Copied copied

func NewCopied() *Copied { return (*Copied)(&copied{}) }

func (c *copied) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF
	}
	c.closed = true
	c.Unlock()
	return nil
}

type general[T any] struct {
	sync.Mutex
	closed bool
	value  T
}

type General[T any] = general[T]

func (c *general[T]) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF
	}
	c.closed = true
	c.Unlock()
	return nil
}

// No exported name uses this alias.
type private struct {
	sync.Mutex
	closed bool
}

type secret = private

func NewPrivate() io.Closer { return new(secret) }

func (c *private) Close() error { return c.CloseSafe() }

func (c *private) CloseSafe() error {
	c.Lock()
	if c.closed {
		return io.EOF // want "lock private\\.Mutex was acquired with Lock at .*"
	}
	c.closed = true
	c.Unlock()
	return nil
}
`}, "a")
}

func TestMissingUnlockGivesBackOwner(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleMissingUnlock, map[string]string{"r/r.go": `package r

import (
	"errors"
	"sync"
)

type client struct {
	sync.Mutex
	next  *client
	items []int
}

type held struct{ owner any }

func (c *client) self() any { return c }

func (c *client) fail() (any, error) { return nil, errors.New("fail") }

func (c *client) LockForCaller(keep bool) any {
	c.Lock()
	if keep {
		return c // the caller can release it
	}
	c.Unlock()
	return nil
}

func (c *client) LockAsOther(keep bool) interface{ self() any } {
	c.Lock()
	if keep {
		return c
	}
	c.Unlock()
	return nil
}

func (c *client) LockSecond(keep bool) (int, any) {
	c.Lock()
	if keep {
		return 1, c
	}
	c.Unlock()
	return 0, nil
}

func (c *client) LockInStruct(keep bool) held {
	c.Lock()
	if keep {
		return held{owner: c}
	}
	c.Unlock()
	return held{}
}

func (c *client) LockInPointer(keep bool) *held {
	c.Lock()
	if keep {
		return &held{owner: c}
	}
	c.Unlock()
	return nil
}

func (c *client) LockInSlice(keep bool) []any {
	c.Lock()
	if keep {
		return []any{1, c}
	}
	c.Unlock()
	return nil
}

func (c *client) LockThroughCall(keep bool) any {
	c.Lock()
	if keep {
		return c.self()
	}
	c.Unlock()
	return nil
}

func (c *client) lockForPackage(keep bool) any {
	c.Lock()
	if keep {
		return c
	}
	c.Unlock()
	return nil
}

func (c *client) LockNamed(keep bool) (out any) {
	defer func() { recover() }()
	c.Lock()
	if keep {
		out = c
		return out
	}
	c.Unlock()
	return nil
}

// The caller gets a different value below, and cannot release the lock.
func (c *client) LockAndLose(keep bool) any {
	c.Lock()
	if keep {
		return len(c.items) // want "lock client\\.Mutex was acquired with Lock at .*"
	}
	c.Unlock()
	return nil
}

func (c *client) LockAndLoseItems(keep bool) any {
	c.Lock()
	if keep {
		return c.items // want "lock client\\.Mutex was acquired with Lock at .*"
	}
	c.Unlock()
	return nil
}

func (c *client) LockAndLoseError(keep bool) (any, error) {
	c.Lock()
	if keep {
		_, err := c.fail()
		return nil, err // want "lock client\\.Mutex was acquired with Lock at .*"
	}
	c.Unlock()
	return c, nil
}
`}, "r")
}
