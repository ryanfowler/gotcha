package protected

import "sync"

type Pool struct {
	mu      sync.Mutex
	dropped int
	size    int
	label   string

	labelMu sync.Mutex
}

func (p *Pool) Sync(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropped = n
}

func (p *Pool) SetLabel(s string) {
	p.labelMu.Lock()
	defer p.labelMu.Unlock()
	p.label = s
}

// Two locks of one object.
func (p *Pool) Label() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.label // want `protected.Pool.label is read with protected.Pool.mu held, but not protected.Pool.labelMu`
}

type Manager struct {
	mu    sync.Mutex
	pools map[string]*Pool
}

// The lock of the manager does not protect the pool.
func (m *Manager) Dropped() (n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.pools {
		n += p.dropped // want `protected.Pool.dropped is read with protected.Manager.mu held, but not protected.Pool.mu`
	}
	return n
}

// Every caller of resize holds the lock of the manager too.
func (m *Manager) Resize(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resize(m.pools[k])
}

func (m *Manager) resize(p *Pool) {
	p.mu.Lock()
	p.size++
	p.mu.Unlock()
}

func (m *Manager) Size(k string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pools[k].size
}

// The pool is new: no other goroutine can see it.
func (m *Manager) Count(sizes []int) (n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range sizes {
		p := &Pool{dropped: s}
		n += p.dropped
	}
	return n
}
