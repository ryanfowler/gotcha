// Package proven holds fixtures for the difference between a proven defect
// and a statistical outlier. The message of a proven defect tells where the
// function held the lock.
package proven

import (
	"context"
	"fmt"
	"sync"
)

type S struct {
	mu     sync.Mutex
	n      int
	max    int
	conn   *int
	ready  bool
	closed bool
	Public int
}

func (s *S) Set(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n, s.max, s.conn, s.ready, s.Public = n, n, &n, true, n
}

func (s *S) Reset() {
	s.mu.Lock()
	s.n, s.max, s.conn, s.ready, s.Public = 0, 0, nil, false, 0
	s.mu.Unlock()
}

func (s *S) Sum() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n + s.max + *s.conn + s.Public
}

func (s *S) Add(n int) {
	s.mu.Lock()
	s.n += n
	s.n += 2 * n
	s.n += 3 * n
	s.n += 4 * n
	s.n += 5 * n
	s.n += 6 * n
	s.n += 7 * n
	s.mu.Unlock()
}

func (s *S) Sum2() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n + s.max + *s.conn + s.Public
}

func (s *S) Sum3() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n + s.max + *s.conn + s.Public
}

func (s *S) Sum4() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n + s.max + *s.conn + s.Public
}

// ---- Proven.

func (s *S) ReadTwice() int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	return n + s.n // want `field S.n is read without holding S.mu, which the function held for the same field at line 74 and then released`
}

func (s *S) LostUpdate() {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	s.n = n + 1 // want `field S.n is written without holding S.mu, which the function held`
}

func (s *S) Limit(id int) error {
	s.mu.Lock()
	if id > s.max {
		s.mu.Unlock()
		return fmt.Errorf("%d is more than %d", id, s.max) // want `field S.max is read without holding S.mu, which the function held`
	}
	s.ready = true // on another path
	s.mu.Unlock()
	return nil
}

// ---- Outliers: the code can be correct.

// No statement takes the lock: the caller can know that it is not necessary.
func (s *S) Peek() int {
	return s.n // want `field S.n is read without holding S.mu \(guarded`
}

// After a wait, the writers can be gone.
func (s *S) AfterWait(ctx context.Context) int {
	s.mu.Lock()
	n := s.n
	s.mu.Unlock()
	<-ctx.Done()
	return n + s.n // want `field S.n is read without holding S.mu \(guarded`
}

// No other goroutine uses a closed object.
func (s *S) Close() *int {
	s.mu.Lock()
	s.closed = true
	_ = s.conn
	s.mu.Unlock()
	return s.conn // want `field S.conn is read without holding S.mu \(guarded`
}

// The field does not change after the object is ready.
func (s *S) WhenReady() *int {
	s.mu.Lock()
	_ = s.conn
	if !s.ready {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	return s.conn // want `field S.conn is read without holding S.mu \(guarded`
}

func (s *S) WhenSet() *int {
	s.mu.Lock()
	if s.conn == nil {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	return s.conn // want `field S.conn is read without holding S.mu \(guarded`
}

// The documentation of an exported field can give other rules.
func (s *S) Exported() int {
	s.mu.Lock()
	n := s.Public
	s.mu.Unlock()
	return n + s.Public // want `field S.Public is read without holding S.mu \(guarded`
}

// Only one goroutine writes the field, and it can read without the lock.
type owned struct {
	mu sync.Mutex
	n  int
}

func (o *owned) Run() int {
	o.mu.Lock()
	o.n++
	o.mu.Unlock()
	return o.n // want `field owned.n is read without holding owned.mu \(guarded`
}

func (o *owned) A() int { o.mu.Lock(); defer o.mu.Unlock(); return o.n }
func (o *owned) B() int { o.mu.Lock(); defer o.mu.Unlock(); return o.n }
func (o *owned) C() int { o.mu.Lock(); defer o.mu.Unlock(); return o.n }
func (o *owned) D() int { o.mu.Lock(); defer o.mu.Unlock(); return o.n }
