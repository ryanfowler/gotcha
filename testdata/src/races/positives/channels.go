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
