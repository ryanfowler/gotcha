package positives

import (
	"context"
	"io"
	"sync"
)

// The goroutines of these functions signal only on objects that their
// function makes and keeps. No other wait can be a wait for them.

type audienceServer struct {
	ready chan struct{}
	mu    sync.Mutex
	n     int
}

func newAudienceServer() *audienceServer { return &audienceServer{ready: make(chan struct{})} }

func audienceUnknownCall(w io.Writer) int {
	var wg sync.WaitGroup
	n := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		n = 1
	}()
	w.Write(nil) // code that is not known cannot wait on wg
	m := n       // want `n is read here and written`
	wg.Wait()
	return m
}

func (s *audienceServer) audienceFieldChannel() int {
	done := make(chan struct{})
	n := 0
	go func() {
		n = 1
		close(done)
	}()
	<-s.ready // another object than done
	m := n    // want `n is read here and written`
	<-done
	return m
}

func (s *audienceServer) audienceContext(ctx context.Context) int {
	done := make(chan struct{})
	n := 0
	go func() {
		n = 1
		close(done)
	}()
	<-ctx.Done()
	m := n // want `n is read here and written`
	<-done
	return m
}

func audienceWaitInCallee(other chan struct{}) int {
	done := make(chan struct{})
	n := 0
	go func() {
		n = 1
		close(done)
	}()
	audienceWait(other) // the callee waits, but not on done
	m := n              // want `n is read here and written`
	<-done
	return m
}

func audienceWait(ch chan struct{}) { <-ch }

// The goroutine uses a mutex of its function. The lock of the field is
// another mutex.
func (s *audienceServer) audienceOtherMutex() int {
	var mu sync.Mutex
	var wg sync.WaitGroup
	n := 0
	wg.Go(func() {
		mu.Lock()
		n = 1
		mu.Unlock()
	})
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
	m := n // want `n is read here and written`
	wg.Wait()
	return m
}

// The second goroutine does not wait for the first one. Its signal on the
// field tells nothing about n.
func (s *audienceServer) audienceNoRelay() int {
	done := make(chan struct{})
	n := 0
	go func() {
		n = 1
		close(done)
	}()
	go func() { close(s.ready) }()
	<-s.ready
	m := n // want `n is read here and written`
	<-done
	return m
}
