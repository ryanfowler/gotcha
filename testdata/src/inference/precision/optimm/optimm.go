// A functional option writes the field before the object is shared.
package p

import "sync"

type S struct {
	mu     sync.Mutex
	n, lim int
}
type Option func(*S)

func WithLim(n int) Option { return func(s *S) { s.lim = n } }
func New(opts ...Option) *S {
	s := &S{}
	for _, o := range opts {
		o(s)
	}
	return s
}
func (s *S) A()     { s.mu.Lock(); s.n += s.lim; s.mu.Unlock() }
func (s *S) B()     { s.mu.Lock(); s.n += s.lim; s.mu.Unlock() }
func (s *S) C()     { s.mu.Lock(); s.n += s.lim; s.mu.Unlock() }
func (s *S) E()     { s.mu.Lock(); s.n += s.lim; s.mu.Unlock() }
func (s *S) F()     { s.mu.Lock(); s.n += s.lim; s.mu.Unlock() }
func (s *S) D() int { return s.lim }
