// One mutex has two names: e.c.mu from the entry and c.mu from the cache.
package p

import "sync"

type Cache struct {
	mu   sync.Mutex
	head *Entry
}
type Entry struct {
	c *Cache
	n int
}

func (e *Entry) Inc()      { e.c.mu.Lock(); e.n++; e.c.mu.Unlock() }
func (e *Entry) Dec()      { e.c.mu.Lock(); e.n--; e.c.mu.Unlock() }
func (e *Entry) Get() int  { e.c.mu.Lock(); defer e.c.mu.Unlock(); return e.n }
func (c *Cache) Head() int { c.mu.Lock(); defer c.mu.Unlock(); return c.head.n }
