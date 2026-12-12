// A field that is written only inside sync.Once is constant afterwards.
package p

import "sync"

type L struct {
	mu   sync.Mutex
	once sync.Once
	conn map[string]int
	n    int
}

func (l *L) start() { l.once.Do(func() { l.conn = map[string]int{"a": 1} }) }
func (l *L) A() int { l.start(); l.mu.Lock(); defer l.mu.Unlock(); l.n++; return l.conn["a"] }
func (l *L) B() int { l.start(); l.mu.Lock(); defer l.mu.Unlock(); l.n++; return l.conn["b"] }
func (l *L) C() int { l.start(); l.mu.Lock(); defer l.mu.Unlock(); l.n++; return l.conn["c"] }
func (l *L) D() int { l.start(); return l.conn["d"] }
