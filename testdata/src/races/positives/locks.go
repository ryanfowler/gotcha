package positives

import "sync"

// Two mutexes in different fields of one object are two locks, also if
// the object is behind a pointer that the function gets.

type twoMutexes struct {
	a, b sync.Mutex
	in   struct{ mu sync.Mutex }
	n    int
}

func OtherFieldOfParameter(p *twoMutexes) {
	go func() {
		p.a.Lock()
		p.n = 1
		p.a.Unlock()
	}()
	p.b.Lock()
	p.n = 2 // want `p.n is written here and written`
	p.b.Unlock()
}

func (p *twoMutexes) OtherFieldOfReceiver() int {
	go func() {
		p.a.Lock()
		defer p.a.Unlock()
		p.n = 1
	}()
	p.in.mu.Lock()
	defer p.in.mu.Unlock()
	return p.n // want `p.n is read here and written`
}
