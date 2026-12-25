package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestStuckFlag(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleStuckFlag, `package p

import (
	"errors"
	"log"
	"sync"
	"sync/atomic"
)

type syncer struct {
	mu        sync.Mutex
	syncing   bool
	busy      atomic.Bool
	running   int32
	count     int32
	connected bool
	ok        bool
	started   bool
}

func fetch() error { return errors.New("x") }

func (s *syncer) Bad() error {
	s.mu.Lock()
	if s.syncing {
		s.mu.Unlock()
		return nil
	}
	s.syncing = true
	s.mu.Unlock()
	if err := fetch(); err != nil {
		return err // want "does not clear syncing, so the operation can never start again"
	}
	s.mu.Lock()
	s.syncing = false
	s.mu.Unlock()
	return nil
}

func (s *syncer) BadAtomic() {
	if !s.busy.CompareAndSwap(false, true) {
		return
	}
	if err := fetch(); err != nil {
		log.Println(err)
		return // want "does not clear busy"
	}
	s.busy.Store(false)
}

func (s *syncer) BadNumber() error {
	if atomic.LoadInt32(&s.running) == 1 {
		return errors.New("busy")
	}
	atomic.StoreInt32(&s.running, 1)
	if err := fetch(); err != nil {
		return err // want "does not clear running"
	}
	atomic.StoreInt32(&s.running, 0)
	return nil
}

func (s *syncer) GoodConnect() error { // the flag shows a state
	if s.connected {
		return nil
	}
	s.connected = true
	if err := fetch(); err != nil {
		s.connected = false
		return err
	}
	return nil
}

func (s *syncer) GoodDefer() error {
	if s.ok {
		return nil
	}
	s.ok = true
	defer func() { s.ok = false }()
	if err := fetch(); err != nil {
		return err
	}
	return nil
}

func (s *syncer) GoodElsewhere() error {
	if s.started {
		return nil
	}
	s.started = true
	if err := fetch(); err != nil {
		return err
	}
	s.started = false
	return nil
}

type reader struct{ inFlight bool }

// GoodState can continue with the flag.
func (r *reader) GoodState(kick, out chan int) (int, error) {
	if !r.inFlight {
		kick <- 1
		r.inFlight = true
	}
	select {
	case v := <-out:
		r.inFlight = false
		return v, nil
	case <-kick:
		return 0, errors.New("late")
	}
}

func (s *syncer) GoodCounter() error {
	if atomic.LoadInt32(&s.count) == 1 {
		return errors.New("busy")
	}
	atomic.AddInt32(&s.count, 1)
	if err := fetch(); err != nil {
		return err
	}
	atomic.AddInt32(&s.count, -1)
	return nil
}

func (s *syncer) Reset() { s.started = false }
`)
}
