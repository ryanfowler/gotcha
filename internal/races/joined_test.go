package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestWaitOnEachRun has programs with a path that has no wait for the goroutine. In the correct ones, no run takes this path. The other ones
// have a run without the wait, or with a wait for a different signal.
func TestWaitOnEachRun(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleGoroutineRace, map[string]string{
		"joined/joined.go": `package joined

import (
	"context"
	"time"
)

func search(q string) []string { return []string{q} }

func start(n int) error { println(n); return context.Cause(context.TODO()) }

func Optional(on bool, q string) {
	var done chan struct{}
	var found []string
	if on {
		done = make(chan struct{})
		go func() { defer close(done); found = search(q) }()
	}
	if done != nil {
		<-done
	}
	println(len(found))
}

func OptionalOtherFlag(on, wait bool, q string) {
	var done chan struct{}
	var found []string
	if on {
		done = make(chan struct{})
		go func() { defer close(done); found = search(q) }()
	}
	if wait {
		<-done
	}
	println(len(found)) // want "found is read here and written"
}

func NextStarts(on bool, q string) {
	var done chan struct{}
	var found []string
	if on {
		done = make(chan struct{})
		go func() { defer close(done); found = search(q) }()
	}
	if done != nil {
		<-done
	}
	go func() { println(len(found)) }()
}

func NextStartsOtherFlag(on, wait bool, q string) {
	var done chan struct{}
	var found []string
	if on {
		done = make(chan struct{})
		go func() { defer close(done); found = search(q) }() // want "found is written in the goroutine"
	}
	if wait {
		<-done
	}
	go func() { println(len(found)) }()
}

// The next iteration needs an error, and only the goroutine gives one.
func Retry(quit chan int) {
	found := 0
	for {
		found++
		started := make(chan error, 1)
		go func() { started <- start(found) }()
		var err error
		select {
		case err = <-started:
		case <-quit:
			select {
			case err = <-started:
			case <-time.After(time.Second):
				err = context.Canceled
			}
			if err != nil {
				return
			}
		}
		if err == nil {
			break
		}
	}
}

func RetryAfterQuit(quit chan int) {
	found := 0
	for {
		found++ // want "found is written here and read"
		started := make(chan error, 1)
		go func() { started <- start(found) }()
		var err error
		select {
		case err = <-started:
		case <-quit:
			err = context.Canceled
		}
		if err == nil {
			break
		}
	}
}

func SignalBefore(on bool) (found int) {
	done := make(chan struct{}, 2)
	if on {
		done <- struct{}{}
		go func() { found = 1; done <- struct{}{} }()
	}
	if on {
		<-done
	}
	return found // want "found is read here and written"
}

func SignalOfOther(on bool) (found int) {
	done := make(chan struct{}, 2)
	if on {
		go func() { found = 1; done <- struct{}{} }()
		go func() { done <- struct{}{} }()
	}
	if on {
		<-done
	}
	return found // want "found is read here and written"
}

func NewChannel(on bool) (found int) {
	var done chan struct{}
	if on {
		done = make(chan struct{})
		go func(done chan struct{}) { defer close(done); found = 1 }(done)
		done = make(chan struct{})
		close(done)
	}
	if done != nil {
		<-done
	}
	return found // want "found is read here and written"
}

func Panics(on bool, step func()) {
	var done chan struct{}
	found := 0
	defer func() {
		_ = recover()
		println(found) // want "found is read here and written"
	}()
	if on {
		done = make(chan struct{})
		go func() { defer close(done); found = 1 }()
	}
	step()
	if done != nil {
		<-done
	}
}

func PanicsWithResult(on bool, step func()) (found int) {
	var done chan struct{}
	defer func() { _ = recover() }()
	if on {
		done = make(chan struct{})
		go func() { defer close(done); found = 1 }()
	}
	step()
	if done != nil {
		<-done
	}
	return found // want "found is read here and written"
}
`,
	}, "joined")
}
