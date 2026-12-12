package traps

import "sync"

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
