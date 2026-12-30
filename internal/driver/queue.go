package driver

import (
	"container/heap"
	"sync"
)

// nodeHeap orders ready pkgNodes by critical-path height descending, breaking
// ties by total source byte size then file count descending so bottleneck and
// large packages start early.
type nodeHeap []*pkgNode

func (h nodeHeap) Len() int { return len(h) }
func (h nodeHeap) Less(i, j int) bool {
	if h[i].height != h[j].height {
		return h[i].height > h[j].height
	}
	if h[i].sourceBytes != h[j].sourceBytes {
		return h[i].sourceBytes > h[j].sourceBytes
	}
	return len(h[i].pkg.CompiledGoFiles) > len(h[j].pkg.CompiledGoFiles)
}
func (h nodeHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *nodeHeap) Push(x any)   { *h = append(*h, x.(*pkgNode)) }
func (h *nodeHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

func pkgWeight(n *pkgNode, maxWeight int) int {
	nf := len(n.pkg.CompiledGoFiles)
	w := 1
	switch {
	case nf > 45:
		w = 4
	case nf > 20:
		w = 3
	case nf > 8:
		w = 2
	}
	switch {
	case n.sourceBytes > 2<<20:
		w = max(w, 4)
	case n.sourceBytes > 512<<10:
		w = max(w, 3)
	case n.sourceBytes > 128<<10:
		w = max(w, 2)
	}
	// When maxWeight >= 3, leave one slot free so a small package can run beside
	// a large one during single-threaded type checking or SSA builds, while two
	// large packages still cannot overlap. With 2 workers, keep maxWeight so two
	// large packages do not run at the same time.
	if maxWeight >= 3 {
		return min(w, maxWeight-1)
	}
	return min(w, maxWeight)
}

type readyQueue struct {
	mu        sync.Mutex
	cond      *sync.Cond
	h         nodeHeap
	closed    bool
	avail     int
	maxWeight int
	backfills int
}

func newReadyQueue(capHint, maxWeight int) *readyQueue {
	if maxWeight < 1 {
		maxWeight = 1
	}
	q := &readyQueue{
		h:         make(nodeHeap, 0, capHint),
		avail:     maxWeight,
		maxWeight: maxWeight,
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *readyQueue) push(n *pkgNode) {
	q.mu.Lock()
	if !q.closed {
		heap.Push(&q.h, n)
		q.cond.Broadcast()
	}
	q.mu.Unlock()
}

func (q *readyQueue) pop() (*pkgNode, int, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.closed {
		if len(q.h) == 0 {
			q.cond.Wait()
			continue
		}
		w := pkgWeight(q.h[0], q.maxWeight)
		if q.avail >= w {
			q.avail -= w
			q.backfills = 0
			return heap.Pop(&q.h).(*pkgNode), w, true
		}
		// Backfill a smaller ready package when budget is available so cores
		// do not sit idle behind a large head-of-line package, while bounding
		// consecutive backfills so the highest-priority package cannot starve.
		if q.avail > 0 && q.backfills < q.maxWeight/2 {
			bestIdx := -1
			for i := 1; i < len(q.h); i++ {
				if pkgWeight(q.h[i], q.maxWeight) <= q.avail {
					if bestIdx < 0 || q.h.Less(i, bestIdx) {
						bestIdx = i
					}
				}
			}
			if bestIdx >= 0 {
				n := heap.Remove(&q.h, bestIdx).(*pkgNode)
				bw := pkgWeight(n, q.maxWeight)
				q.avail -= bw
				q.backfills++
				return n, bw, true
			}
		}
		q.cond.Wait()
	}
	return nil, 0, false
}

func (q *readyQueue) release(w int) {
	q.mu.Lock()
	q.avail += w
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *readyQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}
