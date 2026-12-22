// Package before holds fixtures for a function that uses a field, and then
// takes the lock for the same field.
package before

import "sync"

type Peers struct {
	mu    sync.Mutex
	set   map[string]bool
	hook  *int
	total int
}

func (p *Peers) Load(set map[string]bool, hook *int) {
	p.mu.Lock()
	p.set, p.hook = set, hook
	p.mu.Unlock()
}

func (p *Peers) Contains(name string) bool {
	if p.set == nil { // want `field Peers.set is read before the function locks Peers.mu, which it holds for the same field at line \d+; every write`
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.set[name]
}

func (p *Peers) Hook() int {
	if p.hook == nil { // want `field Peers.hook is read before the function locks Peers.mu`
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return *p.hook
}

// The goroutine that writes the field can read it without the lock.
func (p *Peers) Count() {
	if p.total < 10 {
		p.mu.Lock()
		p.total++
		p.mu.Unlock()
	}
}

func (p *Peers) Clear() {
	p.mu.Lock()
	p.total = 0
	p.mu.Unlock()
}

// The code does not compare the pointer. Thus the pointer can have its value
// from before the object became shared.
func (p *Peers) UseHook() int {
	n := *p.hook
	p.mu.Lock()
	defer p.mu.Unlock()
	return n + *p.hook
}

// Batch does its work in the goroutine that calls Run. Retries can run in
// another goroutine, but it does not write the field.
type Batch struct {
	mu      sync.Mutex
	retries int
}

func (b *Batch) Retries() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.retries
}

func (b *Batch) Run() (n int) {
	b.reset()
	for range 10 {
		n += b.timedOut()
	}
	return n
}

func (b *Batch) reset() {
	b.mu.Lock()
	b.retries = 0
	b.mu.Unlock()
}

func (b *Batch) timedOut() int {
	b.mu.Lock()
	b.retries++
	b.mu.Unlock()
	return b.retries
}

// Counter is like Batch, but any goroutine can call Reset.
type Counter struct {
	mu sync.Mutex
	n  int
}

func (c *Counter) Reset() {
	c.mu.Lock()
	c.n = 0
	c.mu.Unlock()
}

func (c *Counter) Run() int {
	c.Reset()
	return c.next()
}

func (c *Counter) next() int {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	return c.n // want `field Counter.n is read after the function released Counter.mu`
}

// The mutex protects the elements of aliases. No code replaces the slice after the
// object became shared, and thus its length is constant.
type Aliases struct {
	mu      sync.Mutex
	aliases []string
}

func NewAliases(n int) *Aliases { return &Aliases{aliases: make([]string, n+1)} }

func (a *Aliases) Get(i int) string {
	if i == 0 || i >= len(a.aliases) {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.aliases[i]
}

func (a *Aliases) Put(i int, s string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.aliases[i] = s
}

func (a *Aliases) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.aliases)
}
