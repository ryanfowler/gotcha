// Package tests checks the --include-tests flag.
package tests

import "sync"

type Counter struct {
	mu sync.Mutex
	n  int
}

func (c *Counter) Inc()     { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *Counter) Dec()     { c.mu.Lock(); c.n--; c.mu.Unlock() }
func (c *Counter) Reset()   { c.mu.Lock(); c.n = 0; c.mu.Unlock() }
func (c *Counter) Get() int { c.mu.Lock(); defer c.mu.Unlock(); return c.n }
