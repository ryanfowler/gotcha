package positives

import "sync"

// The field has too few accesses for a guard by statistics. But each
// write holds the mutex, and the function that reads it released it.

type runner struct {
	mu      sync.Mutex
	running bool
	stopped chan struct{}
	name    string
}

func (r *runner) Serve() {
	r.mu.Lock()
	r.running = true
	r.stopped = make(chan struct{})
	r.mu.Unlock()
}

func (r *runner) Stop() {
	r.mu.Lock()
	r.running = false
	r.mu.Unlock()
	<-r.stopped // want `field runner.stopped is read after the function released runner.mu, which every write to the field holds`
	<-r.stopped // one finding for each field and function is enough
}

// The function does not use the mutex. But Poll takes the mutex only to read
// the field: the rule protected-data uses that.
func (r *runner) Wait() { <-r.stopped } // want `runner.stopped is read without a lock`

// The read is before the release.
func (r *runner) Poll() bool {
	r.mu.Lock()
	ch := r.stopped
	r.mu.Unlock()
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// One write does not hold the mutex: the writes agree on no lock.
func (r *runner) Rename(n string)  { r.mu.Lock(); r.name = n; r.mu.Unlock() }
func (r *runner) SetName(n string) { r.name = n }
func (r *runner) Describe() string {
	r.mu.Lock()
	r.running = true
	r.mu.Unlock()
	return r.name
}

// A channel is safe to use, but not safe to assign.

type resettable struct {
	mu   sync.Mutex
	done chan struct{}
}

func (m *resettable) A()                    { m.mu.Lock(); _ = m.done; m.mu.Unlock() }
func (m *resettable) B()                    { m.mu.Lock(); _ = m.done; m.mu.Unlock() }
func (m *resettable) C()                    { m.mu.Lock(); _ = m.done; m.mu.Unlock() }
func (m *resettable) Reset()                { m.mu.Lock(); m.done = make(chan struct{}); m.mu.Unlock() }
func (m *resettable) Done() <-chan struct{} { return m.done } // want `field resettable.done is read without holding resettable.mu`

// Other code calls the methods of service through the interface. These callers
// are not known, but they cannot hold the mutex: Stop takes it.

type Service interface {
	Serve()
	Stop()
}

type service struct {
	mu      sync.Locker
	stopped chan struct{}
}

func NewService() Service {
	return &service{mu: new(sync.Mutex), stopped: make(chan struct{})}
}

func (s *service) Serve() {
	s.mu.Lock()
	s.stopped = make(chan struct{})
	s.mu.Unlock()
}

func (s *service) Stop() {
	s.mu.Lock()
	println("stop")
	s.mu.Unlock()
	<-s.stopped // want `field service.stopped is read after the function released service.mu, which every write to the field holds`
}

// The function takes the mutex again.
func (s *service) Restart() {
	s.mu.Lock()
	println("restart")
	s.mu.Unlock()
	s.mu.Lock()
	s.stopped = make(chan struct{})
	s.mu.Unlock()
}
