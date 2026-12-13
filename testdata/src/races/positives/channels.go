package positives

import "time"

func closeWithoutWait() {
	ch := make(chan int, 1)
	go func() { ch <- 1 }()
	time.Sleep(time.Millisecond)
	close(ch) // want `ch is closed here and sent to at channels.go:\d+ in the goroutine`
}

type watcher struct{ dests chan struct{} }

func (w *watcher) run() { defer close(w.dests) }

func newWatcher() *watcher {
	w := &watcher{dests: make(chan struct{})}
	go w.run()
	return w
}

func update() {
	w := newWatcher()
	w.dests <- struct{}{} // want `dests is sent to here and closed at`
}

// The sender can choose either case after the close.
func closeBoth() {
	out, done := make(chan int), make(chan struct{})
	go func() {
		for {
			select {
			case out <- 1:
			case <-done:
				return
			}
		}
	}()
	close(done)
	close(out) // want `out is closed here and sent to`
}

func closedByEach(items []int) {
	done := make(chan struct{})
	for range items {
		go func() { close(done) }() // want `done is closed by several goroutines`
	}
	<-done
}

var checkSubscribe func() error

func subscribeEach(ch chan<- int) error {
	if err := checkSubscribe(); err != nil {
		return err
	}
	go func() {
		defer close(ch) // want `ch is closed by several goroutines`
		ch <- 1
	}()
	return nil
}

// The loop does not look at the result, so it can repeat a call that
// started a goroutine.
func subscribeEachTime(ch chan<- int) {
	for range 3 {
		_ = subscribeEach(ch)
	}
}

// startsEachTime starts its goroutine in each call, also in a call that
// returns an error.
func startsEachTime(ch chan<- int) error {
	go func() {
		defer close(ch) // want `ch is closed by several goroutines`
		ch <- 1
	}()
	return checkSubscribe()
}

// The result does not tell the loop whether a goroutine started.
func retryStartsEachTime(ch chan<- int) {
	for range 3 {
		if err := startsEachTime(ch); err == nil {
			return
		}
	}
}

// Both branches run the next iteration: the result does not stop the loop.
func logsAndStartsAgain(ch chan<- int, report func(error)) {
	for range 3 {
		if err := subscribeLogged(ch); err != nil {
			report(err)
		}
	}
}

func subscribeLogged(ch chan<- int) error {
	if err := checkSubscribe(); err != nil {
		return err
	}
	go func() {
		defer close(ch) // want `ch is closed by several goroutines`
		ch <- 1
	}()
	return nil
}
