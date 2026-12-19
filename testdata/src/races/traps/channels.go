package traps

import (
	"errors"
	"sync"
	"time"
)

// The sender closes the channel.
func producer() int {
	ch := make(chan int)
	go func() {
		defer close(ch)
		for i := range 3 {
			ch <- i
		}
	}()
	n := 0
	for x := range ch {
		n += x
	}
	return n
}

// The close waits for all the senders.
func closeAfterSenders(items []int) int {
	ch := make(chan int)
	var wg sync.WaitGroup
	for _, x := range items {
		wg.Go(func() { ch <- x })
	}
	go func() {
		wg.Wait()
		close(ch)
	}()
	n := 0
	for x := range ch {
		n += x
	}
	return n
}

// The main goroutine receives the value before the close.
func closeAfterReceive() int {
	ch := make(chan int)
	go func() { ch <- 1 }()
	n := <-ch
	close(ch)
	return n
}

// The channel that closes is not the one that gets the value.
func twoChannels() {
	stop, out := make(chan struct{}), make(chan int, 1)
	go func() {
		out <- 1
		<-stop
	}()
	close(stop)
	<-out
}

// The starter sends, and then closes.
func workers() {
	jobs := make(chan int)
	for range 3 {
		go func() {
			for range jobs {
			}
		}()
	}
	for i := range 10 {
		jobs <- i
	}
	close(jobs)
}

var errSubscribeAgain = errors.New("again")

var checkSubscribe func() error

// subscribeOnce starts its goroutine only in a call that returns nil.
func subscribeOnce(ch chan<- int) error {
	if err := checkSubscribe(); err != nil {
		return err
	}
	go func() {
		defer close(ch)
		ch <- 1
	}()
	return nil
}

func retrySubscribe(f func() error) {
	for range 3 {
		if err := f(); !errors.Is(err, errSubscribeAgain) {
			return
		}
	}
}

// The loop calls subscribeOnce again only after a call that failed, and
// that call did not start a goroutine.
func retryUntilSubscribedSafe(ch chan<- int) (err error) {
	retrySubscribe(func() error {
		err = subscribeOnce(ch)
		return err
	})
	return err
}

func retryDirectlyUntilSubscribedSafe(ch chan<- int) {
	for range 3 {
		if err := subscribeOnce(ch); err == nil {
			return
		}
	}
}

type subscribeState struct{ err error }

// The loop keeps the result in a field and in a variable that a closure
// shares, and reads it from there.
func retryWithStoredResultSafe(ch chan<- int, st *subscribeState) func() error {
	var last error
	for range 3 {
		st.err = subscribeOnce(ch)
		last = st.err
		if st.err == nil {
			break
		}
	}
	return func() error { return last }
}

// batch is the form of the code that dataloaden generates. The flag closing,
// with the lock, selects the goroutine that closes the channel.
type batch struct {
	mu      sync.Mutex
	n       int
	closing bool
	done    chan struct{}
}

func (b *batch) add() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.n++
	if b.n == 1 {
		go b.startTimer()
	}
	if b.n == 10 {
		if !b.closing {
			b.closing = true
			go b.end()
		}
	}
}

func (b *batch) startTimer() {
	time.Sleep(time.Millisecond)
	b.mu.Lock()
	if b.closing {
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()
	b.end()
}

func (b *batch) end() { close(b.done) }
