// A call inside sync.Once needs no lock.
package p

import "sync"

type Table struct {
	mu   sync.Mutex
	once sync.Once
	rows map[string]int
}

func (t *Table) fill(k string) { t.rows = map[string]int{k: 1} }
func (t *Table) Start()        { t.once.Do(func() { t.fill("x") }) }
func (t *Table) A()            { t.mu.Lock(); t.fill("a"); t.mu.Unlock() }
func (t *Table) B()            { t.mu.Lock(); t.fill("a"); t.mu.Unlock() }
func (t *Table) C()            { t.mu.Lock(); t.fill("a"); t.mu.Unlock() }
func (t *Table) D()            { t.mu.Lock(); t.fill("a"); t.mu.Unlock() }
