package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestAtomicCheckThenSet(t *testing.T) {
	runRule(t, report.RuleAtomicCheck, `package p

import (
	"sync"
	"sync/atomic"
)

type server struct {
	mu      sync.Mutex
	once    sync.Once
	closed  atomic.Bool
	state   int32
	done    chan struct{}
	started bool
}

func (s *server) run() {}

func (s *server) BadClose() {
	if !s.closed.Load() {
		s.closed.Store(true) // want "the check at p.go:20 and this store are two steps, so two goroutines can both pass the check before one of them stores the new value, and the second close of the channel panics"
		close(s.done)
	}
}

func (s *server) BadEarly() {
	if s.closed.Load() {
		return
	}
	s.closed.Store(true) // want "the second close of the channel panics"
	close(s.done)
}

func (s *server) BadStart() {
	if atomic.LoadInt32(&s.state) == 1 {
		return
	}
	atomic.StoreInt32(&s.state, 1) // want "two goroutines then do the same work"
	go s.run()
}

func (s *server) BadMode(mode string) {
	if mode == "fast" && !s.closed.Load() {
		s.closed.Store(true) // want "the second close of the channel panics"
		close(s.done)
	}
}

func (s *server) GoodSwap() {
	if s.closed.CompareAndSwap(false, true) {
		close(s.done)
	}
}

func (s *server) GoodDouble() {
	if s.closed.Load() {
		return
	}
	if s.closed.CompareAndSwap(false, true) {
		s.closed.Store(true)
		close(s.done)
	}
}

func (s *server) GoodLock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed.Load() {
		s.closed.Store(true)
		close(s.done)
	}
}

func (s *server) GoodCaller() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finish()
}

func (s *server) finish() {
	if !s.closed.Load() {
		s.closed.Store(true)
		close(s.done)
	}
}

func (s *server) closeLocked() {
	if !s.closed.Load() {
		s.closed.Store(true)
		close(s.done)
	}
}

func (s *server) GoodOnce() {
	s.once.Do(func() {
		if !s.closed.Load() {
			s.closed.Store(true)
			close(s.done)
		}
	})
}

func (s *server) GoodState() {
	if !s.closed.Load() {
		s.closed.Store(true)
	}
}

func (s *server) BadUnlocked() {
	s.mu.Lock()
	s.started = true
	s.mu.Unlock()
	if !s.closed.Load() {
		s.closed.Store(true) // want "the second close of the channel panics"
		close(s.done)
	}
}

func (s *server) GoodSecond() {
	if s.closed.Load() {
		return
	}
	s.closed.Store(true)
	if atomic.CompareAndSwapInt32(&s.state, 0, 1) {
		close(s.done)
	}
}

func (s *server) GoodMethodValue() {
	s.once.Do(s.CloseOnce)
}

func (s *server) CloseOnce() {
	if !s.closed.Load() {
		s.closed.Store(true)
		close(s.done)
	}
}

// GoodOther sets the flag for a different reason than the start of the goroutine.
func (s *server) GoodOther() {
	if s.closed.Load() {
		return
	}
	if !s.started {
		s.started = true
		go s.run()
	}
	if _, ok := <-s.done; !ok {
		s.closed.Store(true)
	}
}

// GoodSame stores the value that the check wants.
func (s *server) GoodSame() {
	if s.closed.Load() {
		s.closed.Store(true)
		close(s.done)
	}
}

func (s *server) GoodNew() {
	if !s.closed.Load() {
		s.closed.Store(true)
		ch := make(chan int)
		close(ch)
	}
}
`)
}
