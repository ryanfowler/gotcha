// A call from init needs no lock.
package p

import "sync"

var table = &Table{rows: map[string]int{}}

type Table struct {
	mu   sync.Mutex
	rows map[string]int
}

func (t *Table) fill(k string) { t.rows[k] = 1 }
func init()                    { table.fill("x") }
func (t *Table) A()            { t.mu.Lock(); t.fill("a"); t.mu.Unlock() }
func (t *Table) B()            { t.mu.Lock(); t.fill("a"); t.mu.Unlock() }
func (t *Table) C()            { t.mu.Lock(); t.fill("a"); t.mu.Unlock() }
func (t *Table) D()            { t.mu.Lock(); t.fill("a"); t.mu.Unlock() }
