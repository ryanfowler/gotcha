package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestWorkerShutdownLeaks(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleGoroutineLeak, `package p

import (
	"context"
	"errors"
	"time"
)

var errEarly = errors.New("early")

// --- Positives ---

// Worker blocked in select on local jobs + local done; early return closes neither.
func LeakSelectLocalChannels(fail bool) error {
	jobs := make(chan int)
	done := make(chan struct{})
	go func() {
		for {
			select { // want "goroutine started at.*waits forever"
			case j := <-jobs:
				println(j)
			case <-done:
				return
			}
		}
	}()
	if fail {
		return errEarly
	}
	close(done)
	return nil
}

// Multiple workers waiting on a single-receive channel; early return neither sends nor closes.
func LeakMultipleWorkersEarlyReturn(fail bool) error {
	stop := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() {
			<-stop // want "goroutine started at.*waits forever"
		}()
	}
	if fail {
		return errEarly
	}
	close(stop)
	return nil
}

// Looping select: sending a job does not terminate the worker; forgetting close(done) leaks.
func LeakLoopingSelectJobSentNoDone() {
	jobs := make(chan int, 1)
	done := make(chan struct{})
	go func() {
		for {
			select { // want "goroutine started at.*waits forever"
			case j := <-jobs:
				println(j)
			case <-done:
				return
			}
		}
	}()
	jobs <- 1
}

// Looping select: only a close ends the worker, and the caller sent a value.
func LeakClosedOnly(ctx context.Context, list []int) error {
	jobs := make(chan int)
	done := make(chan struct{})
	go func() {
		for {
			select { // want "waits forever for the channel .* without a close"
			case <-done:
				return
			case j, ok := <-jobs:
				if !ok {
					return
				}
				println(j)
			}
		}
	}()
	for _, j := range list {
		select {
		case jobs <- j:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	close(jobs)
	return nil
}

// --- Negatives ---

// Safe: a value can also end the worker.
func SafeEndValue(fail bool) error {
	jobs := make(chan int)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case j, ok := <-jobs:
				if !ok || j < 0 {
					return
				}
			}
		}
	}()
	jobs <- -1
	if fail {
		return errEarly
	}
	close(done)
	return nil
}

// Safe: one value is sufficient without a loop.
func SafeClosedOnce(fail bool) error {
	jobs := make(chan int)
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
		case j, ok := <-jobs:
			if ok {
				println(j)
			}
		}
	}()
	jobs <- 1
	if fail {
		return errEarly
	}
	close(done)
	return nil
}

// Safe: buffered non-blocking send on alternative channel unblocks single-shot select.
func SafeSelectBufferedNonBlockingSend() {
	a := make(chan int)
	b := make(chan int, 1)
	go func() {
		select {
		case <-a:
		case <-b:
		}
	}()
	select {
	case b <- 1:
	default:
	}
}

// Safe: buffered send on alternative channel precedes goroutine launch.
func SafeSelectBufferedSendBeforeLaunch() {
	a := make(chan int)
	b := make(chan int, 1)
	b <- 1
	go func() {
		select {
		case <-a:
		case <-b:
		}
	}()
}

// Safe: two workers receiving two buffered sends.
func SafeTwoWorkersTwoBufferedSends() {
	ch := make(chan int, 2)
	ch <- 1
	ch <- 2
	go func() { <-ch }()
	go func() { <-ch }()
}

// Safe: defer close(done) covers all return paths.
func SafeSelectDeferCloseDone(fail bool) error {
	jobs := make(chan int)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case j := <-jobs:
				println(j)
			case <-done:
				return
			}
		}
	}()
	if fail {
		return errEarly
	}
	return nil
}

// Safe: select has external context cancellation exit.
func SafeSelectExternalCtx(ctx context.Context, fail bool) error {
	jobs := make(chan int)
	go func() {
		for {
			select {
			case j := <-jobs:
				println(j)
			case <-ctx.Done():
				return
			}
		}
	}()
	if fail {
		return errEarly
	}
	close(jobs)
	return nil
}

// Safe: select has non-blocking default branch.
func SafeSelectNonBlocking(fail bool) error {
	jobs := make(chan int)
	go func() {
		select {
		case j := <-jobs:
			println(j)
		default:
			return
		}
	}()
	if fail {
		return errEarly
	}
	close(jobs)
	return nil
}

// Safe: select has timer exit.
func SafeSelectTimeout(fail bool) error {
	jobs := make(chan int)
	go func() {
		select {
		case j := <-jobs:
			println(j)
		case <-time.After(time.Second):
			return
		}
	}()
	if fail {
		return errEarly
	}
	close(jobs)
	return nil
}
`)
}

// TestSendAlternatives checks a goroutine that starts if one of two conditions is true, and a
// receive with the same conditions.
func TestSendAlternatives(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleGoroutineLeak, `package p

import "io"

func copyTo(out, errOut io.Writer) error { return nil }

func Good(out, errOut io.Writer, done chan bool) error {
	received := make(chan error)
	if out != nil || errOut != nil {
		go func() { received <- copyTo(out, errOut) }()
	}
	select {
	case err := <-received:
		return err
	case <-done:
		if out != nil || errOut != nil {
			return <-received
		}
	}
	return nil
}

func Bad(out, errOut io.Writer, done chan bool) error {
	received := make(chan error)
	if out != nil || errOut != nil {
		go func() { received <- copyTo(out, errOut) }() // want "blocks forever sending"
	}
	select {
	case err := <-received:
		return err
	case <-done:
		if out != nil {
			return <-received
		}
	}
	return nil
}
`)
}

// TestChanOriginResolvers checks channel resolution through engine.Origin for
// completion signals and local select alternatives.
func TestChanOriginResolvers(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleGoroutineLeak, `package p

func sendAndClose(ch chan int, done chan struct{}) {
	ch <- 1
	close(done)
}

// Safe: deferred closure closes a completion channel passed as a parameter.
func DeferredParamClose() {
	ch := make(chan int)
	done := make(chan struct{})
	go func(d chan struct{}) {
		defer func() {
			ch <- 1
			close(d)
		}()
	}(done)
	for {
		select {
		case <-ch:
		case <-done:
			return
		}
	}
}

// Safe: worker signals a completion channel that a closure also captures.
func CapturedCompletionChan() {
	ch := make(chan int)
	done := make(chan struct{})
	_ = func() int { return len(done) }
	go sendAndClose(ch, done)
	for {
		select {
		case <-ch:
		case <-done:
			return
		}
	}
}

// Leak: local select alternative stored in an outer variable assigned in a closure.
func NestedClosureAltChan(bad bool) {
	var done chan int
	func() {
		done = make(chan int)
		jobs := make(chan int)
		go func() { <-jobs }() // want "waits forever for the channel"
		go func() {
			select {
			case <-jobs:
			case <-done:
			}
		}()
		if bad {
			return
		}
		close(jobs)
	}()
}

var globalChanPtr *chan struct{}

func reg(p *chan struct{}) { _ = p }

// Safe: address of completion channel escapes to a call; goroutine captures it.
func EscapedCompletionChanReg(early bool) {
	ch := make(chan int)
	done := make(chan struct{})
	reg(&done)
	go func() {
		ch <- 1
		close(done)
	}()
	if early {
		<-done
		return
	}
	<-ch
	<-done
}

// Safe: address of completion channel escapes; goroutine receives it as a parameter.
func EscapedCompletionChanParam(early bool) {
	ch := make(chan int)
	done := make(chan struct{})
	reg(&done)
	go sendAndClose(ch, done)
	if early {
		<-done
		return
	}
	<-ch
	<-done
}

// Safe: address of completion channel escapes; goroutine closes it in a defer.
func EscapedCompletionChanDeferClose(early bool) {
	ch := make(chan int)
	done := make(chan struct{})
	reg(&done)
	go func() {
		defer close(done)
		ch <- 1
	}()
	if early {
		<-done
		return
	}
	<-ch
	<-done
}

// Safe: address of completion channel escapes to a package global.
func EscapedCompletionChanGlobal(early bool) {
	ch := make(chan int)
	done := make(chan struct{})
	globalChanPtr = &done
	go func() {
		ch <- 1
		close(done)
	}()
	if early {
		<-done
		return
	}
	<-ch
	<-done
}
`)
}
