package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSignalThroughStarter has goroutines that run their starter again. This
// run can signal on a channel of the first run only if it gets the channel.
func TestSignalThroughStarter(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleGoroutineRace, map[string]string{"starter/starter.go": `package starter

import (
	"context"
	"sync"
)

type S struct{ x int }

func (s *S) Close(done chan struct{}) {
	if done != nil {
		close(done)
		return
	}
	ch := make(chan struct{})
	go s.closeLater(ch)
	<-ch
	_ = s.x
}

func (s *S) closeLater(ch chan struct{}) { s.x = 1; s.Close(ch) }

func (s *S) Group(done *sync.WaitGroup) {
	if done != nil {
		done.Done()
		return
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { s.x = 1; s.Group(&wg) }()
	wg.Wait()
	_ = s.x
}

func (s *S) Cancel(stop context.CancelFunc) {
	if stop != nil {
		stop()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { s.x = 1; s.Cancel(cancel) }()
	<-ctx.Done()
	_ = s.x
}

// Peer waits in a second goroutine for the signal of the first one.
func (s *S) Peer(done chan struct{}) {
	if done != nil {
		close(done)
		return
	}
	ch := make(chan struct{})
	go s.peerLater(ch)
	go func() {
		<-ch
		_ = s.x
	}()
}

func (s *S) peerLater(ch chan struct{}) { s.x = 1; s.Peer(ch) }

// Own signals on a channel that no other run gets.
func (s *S) Own(n int) {
	ch := make(chan struct{}, 1)
	ch <- struct{}{}
	go func() {
		s.x = n
		if n > 0 {
			s.Own(n - 1)
		}
	}()
	<-ch
	_ = s.x // want "s.x is read here and written"
}

// Other starts a second goroutine that signals.
func (s *S) Other(n int) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		s.x = n
		if n > 0 {
			s.Own(n - 1)
		}
	}()
	go func() { wg.Done() }()
	wg.Wait()
	_ = s.x // want "s.x is read here and written"
}

func (s *S) OwnPeer(n int) {
	ch := make(chan struct{}, 1)
	go func() {
		s.x = n // want "s.x is written in the goroutine"
		if n > 0 {
			s.OwnPeer(n - 1)
		}
	}()
	go func() {
		<-ch
		_ = s.x
	}()
	ch <- struct{}{}
}
`}, "starter")
}
