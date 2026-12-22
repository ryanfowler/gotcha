package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestReadsInWriter checks a goroutine that reads the fields of its object without
// the lock.
func TestReadsInWriter(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{"p/p.go": `package p

import "sync"

// Stop clears the field only after the goroutine is done.
type waits struct {
	mu   sync.Mutex
	stop chan struct{}
	done chan struct{}
}

func (s *waits) Start() {
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return
	}
	s.stop = make(chan struct{})
	s.done = make(chan struct{})
	s.mu.Unlock()
	go s.run()
}

func (s *waits) Stop() {
	s.mu.Lock()
	if s.done == nil {
		s.mu.Unlock()
		return
	}
	close(s.stop)
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.done = nil
	s.mu.Unlock()
}

func (s *waits) run() {
	defer close(s.done)
	s.mu.Lock()
	stop := s.stop
	s.mu.Unlock()
	<-stop
}

// Stop clears the field while the goroutine runs.
type leaves struct {
	mu   sync.Mutex
	stop chan struct{}
	done chan struct{}
}

func (s *leaves) Start() {
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return
	}
	s.stop = make(chan struct{})
	s.done = make(chan struct{})
	s.mu.Unlock()
	go s.run()
}

func (s *leaves) Stop() {
	s.mu.Lock()
	if s.done == nil {
		s.mu.Unlock()
		return
	}
	close(s.stop)
	done := s.done
	s.done = nil
	s.mu.Unlock()
	<-done
}

func (s *leaves) run() {
	s.mu.Lock()
	stop := s.stop
	s.mu.Unlock()
	<-stop
	close(s.done) // want "field leaves.done is read without holding leaves.mu"
}

// A second Start replaces the channel of the first goroutine.
type twice struct {
	mu   sync.Mutex
	done chan struct{}
}

func (s *twice) Start() {
	s.mu.Lock()
	s.done = make(chan struct{})
	s.mu.Unlock()
	go s.run()
}

func (s *twice) Done() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.done
}

func (s *twice) Clear() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.done = nil
	s.mu.Unlock()
}

func (s *twice) run() {
	close(s.done) // want "field twice.done is read without holding twice.mu"
}

// Stop receives a value, not the close.
type value struct {
	mu   sync.Mutex
	done chan int
}

func (s *value) Start() {
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return
	}
	s.done = make(chan int, 1)
	s.mu.Unlock()
	go s.run()
}

func (s *value) Stop() {
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	<-done
	s.mu.Lock()
	s.done = nil
	s.mu.Unlock()
}

func (s *value) Finish() {
	s.mu.Lock()
	s.done <- 1
	s.mu.Unlock()
}

func (s *value) run() {
	close(s.done) // want "field value.done is read without holding value.mu"
}

// Stop waits for the goroutine of another object.
type other struct {
	mu   sync.Mutex
	done chan struct{}
}

func (s *other) Start() {
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return
	}
	s.done = make(chan struct{})
	s.mu.Unlock()
	go s.run()
}

func (s *other) Stop(o *other) {
	o.mu.Lock()
	done := o.done
	o.mu.Unlock()
	<-done
	s.mu.Lock()
	s.done = nil
	s.mu.Unlock()
}

func (s *other) run() {
	close(s.done) // want "field other.done is read without holding other.mu"
}

// Only the goroutine writes n, thus it reads n without the lock.
type download struct {
	mu   sync.Mutex
	n    int
	size int
}

func start(size int) *download {
	d := &download{size: size}
	go d.fetch()
	return d
}

func startAgain() *download { return start(2) }

func (d *download) fetch() {
	for d.n < d.size {
		d.add(1)
	}
}

func (d *download) add(n int) {
	d.mu.Lock()
	d.n += n
	d.mu.Unlock()
}

func (d *download) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n
}

func (d *download) Left() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.size - d.n
}

// Other code writes n also.
type upload struct {
	mu   sync.Mutex
	n    int
	size int
}

func startUpload(size int) *upload {
	u := &upload{size: size}
	go u.send()
	return u
}

func (u *upload) send() {
	for u.n < u.size { // want "field upload.n is read without holding upload.mu"
		u.add(1)
	}
}

func (u *upload) add(n int) {
	u.mu.Lock()
	u.n += n
	u.mu.Unlock()
}

func (u *upload) Reset() {
	u.mu.Lock()
	u.n = 0
	u.mu.Unlock()
}

func (u *upload) Len() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.n
}

// Stop clears the network only after the scan ends.
type state struct {
	running bool
	network *string
}

type scanner struct {
	mu    sync.Mutex
	state state
	stop  chan bool
	done  chan bool
	wg    sync.WaitGroup
	name  *string
}

func (s *scanner) Start(network string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.running {
		return
	}
	s.state.running = true
	s.state.network = &network
	s.name = &network
	s.stop = make(chan bool)
	s.done = make(chan bool)
	s.wg.Add(1)
	go s.scan()
}

func (s *scanner) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.stop)
	go func() {
		<-s.done
		s.mu.Lock()
		defer s.mu.Unlock()
		s.state.running = false
		s.state.network = nil
	}()
}

func (s *scanner) Close() {
	s.wg.Wait()
	s.mu.Lock()
	s.name = nil
	s.mu.Unlock()
}

func (s *scanner) Network() *string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.running {
		return s.state.network
	}
	return s.name
}

func (s *scanner) Describe() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.state.network + *s.name
}

func (s *scanner) scan() {
	defer close(s.done)
	defer s.wg.Done()
	println(*s.state.network, *s.name)
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleUnlockedOutlier: true, report.RuleProtectedData: true}
	analysistest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
