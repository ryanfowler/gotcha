package protected

import "sync"

// Shards reloads each shard in a goroutine. It holds its mutex until all the
// goroutines end.
type Shards struct {
	mu  sync.Mutex
	all map[string]*Shard
}

type Shard struct {
	mu     sync.Mutex
	config int
	weight int
}

func (s *Shards) Reload(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var wg sync.WaitGroup
	for _, sh := range s.all {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sh.setConfig(n)
		}()
	}
	wg.Wait()
}

func (sh *Shard) setConfig(n int) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.config = n
}

func (s *Shards) Config(k string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.all[k].config
}

// The function releases the mutex before it waits.
func (s *Shards) Balance(n int) {
	var wg sync.WaitGroup
	s.mu.Lock()
	for _, sh := range s.all {
		wg.Go(func() { sh.setWeight(n) })
	}
	s.mu.Unlock()
	wg.Wait()
}

func (sh *Shard) setWeight(n int) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.weight = n
}

func (s *Shards) Weight(k string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.all[k].weight // want `protected.Shard.weight is read with protected.Shards.mu held, but not protected.Shard.mu`
}

// Conns holds the connections that nobody uses. A function that takes a
// connection out of the map owns it.
type Conns struct {
	mu   sync.Mutex
	idle map[string]*Conn
}

type Conn struct {
	mu   sync.Mutex
	used int
}

func (c *Conn) mark(n int) {
	c.mu.Lock()
	c.used = n
	c.mu.Unlock()
}

func (p *Conns) take(k string) *Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.idle[k]
	if !ok {
		return nil
	}
	delete(p.idle, k)
	return c
}

func (p *Conns) Acquire(k string, n int) *Conn {
	if c := p.take(k); c != nil {
		c.mark(n)
		return c
	}
	c := &Conn{}
	c.mark(n)
	return c
}

func (p *Conns) Oldest() (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.idle {
		n = max(n, c.used)
	}
	return n
}
