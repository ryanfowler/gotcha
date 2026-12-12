package traps

import "sync"

type pool struct {
	wg  sync.WaitGroup
	sem chan struct{}
}

func (p *pool) Go(f func()) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		f()
	}()
}

func poolWait() int {
	var p pool
	n := 0
	p.Go(func() { n = 1 })
	p.wg.Wait()
	return n
}

// The helper waits for a free slot, and there can be one slot only.
func (p *pool) limited(f func()) {
	p.sem <- struct{}{}
	go func() {
		defer func() { <-p.sem }()
		f()
	}()
}

func oneSlot(items []int) {
	p := &pool{sem: make(chan struct{}, 1)}
	n := 0
	for range items {
		p.limited(func() { n++ })
	}
}

// The goroutines of each call use other memory.
func perCall(items []int) {
	var p pool
	for range items {
		n := 0
		p.Go(func() { n++ })
	}
	p.wg.Wait()
}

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

func parallelShares() (a, b int, c []int) {
	c = make([]int, 2)
	parallel(2, func(i int) {
		c[i] = i
		if i == 0 {
			a = 1
		} else {
			b = 1
		}
	})
	return a, b, c
}

func parallelLocked() int {
	var mu sync.Mutex
	n := 0
	parallel(4, func(int) {
		mu.Lock()
		defer mu.Unlock()
		n++
	})
	return n
}

// The helper runs its argument and does not start a goroutine.
func each(items []int, f func(int)) {
	for _, x := range items {
		f(x)
	}
}

func eachSum(items []int) int {
	n := 0
	each(items, func(x int) { n += x })
	return n
}

// The helper holds a lock when it runs its argument.
func (s *Server) with(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func withLock(s *Server) {
	n := 0
	go s.with(func() { n++ })
	s.with(func() { n++ })
}

// Two goroutines get different closures over different variables.
func (p *pool) both(f, g func()) {
	p.Go(f)
	p.Go(g)
}

func differentCallbacks() {
	var p pool
	a, b := 0, 0
	p.both(func() { a++ }, func() { b++ })
	p.wg.Wait()
}

// Two variables that get their value from each other.
func cycle() {
	var f, g func()
	var a, b *node
	f = g
	a = b
	g = f
	b = a
	go func() {
		_, _ = g, b
		a.next = nil
		f()
	}()
}
