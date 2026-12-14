package traps

import (
	"io"
	"sync"
)

// In these functions, code that the analysis does not see can wait for
// the goroutine, or the wait is one for the goroutine.

type audienceServer struct {
	ready chan struct{}
	done  chan struct{}
	wg    sync.WaitGroup
	n     int
}

type audienceWaiter interface{ Wait() }

// The interface can hold the wait group.
func audienceGroupInInterface(w func(audienceWaiter)) int {
	var wg sync.WaitGroup
	n := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		n = 1
	}()
	w(&wg)
	return n
}

// Unknown code runs the function literal, which waits.
func audienceLiteralInUnknownCode(run func(func())) int {
	var wg sync.WaitGroup
	n := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		n = 1
	}()
	run(func() { wg.Wait() })
	return n
}

// The goroutine signals on a field. Unknown code can wait on the field.
func (s *audienceServer) audienceSignalOnField(w io.Writer) int {
	n := 0
	go func() {
		n = 1
		close(s.done)
	}()
	w.Write(nil)
	return n
}

func (s *audienceServer) audienceFieldGroup(w io.Writer) int {
	n := 0
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		n = 1
	}()
	w.Write(nil)
	return n
}

// The second goroutine hears the first one and passes the signal on to
// the field.
func (s *audienceServer) audienceRelayToField() int {
	done := make(chan struct{})
	n := 0
	go func() {
		n = 1
		close(done)
	}()
	go func() {
		<-done
		close(s.ready)
	}()
	<-s.ready
	return n
}

// The second goroutine passes the signal on to another object of the
// function.
func audienceRelayToLocal() int {
	first := make(chan struct{})
	second := make(chan struct{})
	n := 0
	go func() {
		n = 1
		close(first)
	}()
	go func() {
		<-first
		close(second)
	}()
	<-second
	return n
}

// The callee waits on the object of the goroutine.
func audienceWaitInCallee() int {
	done := make(chan struct{})
	n := 0
	go func() {
		n = 1
		close(done)
	}()
	audienceWait(done)
	return n
}

func audienceWait(ch chan struct{}) { <-ch }

func audienceDeferredWaitInLiteral() (n int) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		n = 1
	}()
	func() {
		defer wg.Wait()
	}()
	return n
}

// The goroutine calls code that is not known. That code can signal.
func audienceUnknownSignal(notify func(), w io.Writer) int {
	var wg sync.WaitGroup
	n := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		n = 1
		notify()
	}()
	w.Write(nil)
	m := n
	wg.Wait()
	return m
}

// The channel goes to another goroutine through a channel.
func audienceChannelSent(out chan chan struct{}, w io.Writer) int {
	done := make(chan struct{})
	n := 0
	go func() {
		n = 1
		close(done)
	}()
	out <- done
	w.Write(nil)
	return n
}

// The call does not return.
func audienceCallNeverReturns() int {
	done := make(chan struct{})
	n := 0
	go func() {
		n = 1
		close(done)
	}()
	audienceForever()
	return n
}

func audienceForever() {
	for {
	}
}
