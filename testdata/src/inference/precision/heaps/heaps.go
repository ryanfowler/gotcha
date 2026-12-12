// container/heap calls the methods while the owner holds its lock.
package p

import (
	"container/heap"
	"sync"
)

type S struct {
	mu sync.Mutex
	q  pq
}
type pq struct {
	items []int
	n     int
}

func (p *pq) Len() int           { return len(p.items) }
func (p *pq) Less(i, j int) bool { return true }
func (p *pq) Swap(i, j int)      {}
func (p *pq) Push(x any)         {}
func (p *pq) Pop() any           { return nil }
func (s *S) A(v int)             { s.mu.Lock(); s.q.items = append(s.q.items, v); heap.Init(&s.q); s.mu.Unlock() }
func (s *S) B() int              { s.mu.Lock(); defer s.mu.Unlock(); return s.q.items[0] }
func (s *S) C() int              { s.mu.Lock(); defer s.mu.Unlock(); return s.q.items[1] }
func (s *S) D() int              { s.mu.Lock(); defer s.mu.Unlock(); return s.q.Len() }
