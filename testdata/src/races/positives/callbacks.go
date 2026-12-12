package positives

import "sync"

// The goroutine runs a method value that it gets through helpers.
type queue struct {
	mu    sync.Mutex
	items int
	stop  chan struct{}
}

func until(f func(), stop <-chan struct{}) { loopUntil(f, stop) }

func loopUntil(f func(), stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		default:
		}
		f()
	}
}

func (q *queue) flush() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = 0
}

func newQueue() *queue {
	q := &queue{stop: make(chan struct{})}
	go until(q.flush, q.stop)
	return q
}

func lenWithoutLock() int {
	q := newQueue()
	return q.items // want `queue.items is read here and written`
}

// A type that starts a goroutine for each function.
type pool struct{ wg sync.WaitGroup }

func (p *pool) Go(f func()) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		f()
	}()
}

func (p *pool) Wait() { p.wg.Wait() }

func poolLoop(items []int) int {
	var p pool
	sum := 0
	for _, x := range items {
		p.Go(func() { sum += x }) // want `sum is written by several goroutines`
	}
	p.Wait()
	return sum
}

func poolStarter() int {
	var p pool
	n := 0
	p.Go(func() { n = 1 })
	n++ // want `n is written here and written`
	p.Wait()
	return n
}

// The helper runs its argument in several goroutines.
func parallel(workers int, work func(int)) {
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			work(i)
		}()
	}
	wg.Wait()
}

func inParallel() int {
	count := 0
	parallel(4, func(int) {
		count++ // want `count is written by several goroutines`
	})
	return count
}

// A wrapper in a wrapper.
func (p *pool) twice(f func()) {
	p.Go(f)
	p.Go(f)
}

func nestedWrapper() {
	var p pool
	n := 0
	p.twice(func() { n++ }) // want `n is written in the goroutine .* and written in the goroutine`
	p.Wait()
}
