package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSpinOnImpossibleCase checks a loop that receives from a context or a channel that never ends before the select statement. Each
// correct function has a similar function in which the end can come.
func TestSpinOnImpossibleCase(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleSpinAfterDone, `package p

import (
	"context"
	"log"
	"time"
)

func work(n int) {}

func GoodBackground(jobs chan int) {
	ctx := context.Background()
	for {
		select {
		case <-ctx.Done():
			break
		case n := <-jobs:
			work(n)
		}
	}
}

func BadTimeout(jobs chan int) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for {
		select {
		case <-ctx.Done(): // want "the loop sees the end of the context"
			break
		case n := <-jobs:
			work(n)
		}
	}
}

func GoodTODO(jobs chan int) {
	ctx := context.TODO()
	for {
		select {
		case <-ctx.Done():
			continue
		case n := <-jobs:
			work(n)
		}
	}
}

func GoodWithoutCancel(parent context.Context, jobs chan int) {
	ctx := context.WithoutCancel(parent)
	for {
		select {
		case <-ctx.Done():
			break
		case n := <-jobs:
			work(n)
		}
	}
}

func BadParent(parent context.Context, jobs chan int) {
	_ = context.WithoutCancel(parent)
	for {
		select {
		case <-parent.Done(): // want "the loop sees the end of the context"
			break
		case n := <-jobs:
			work(n)
		}
	}
}

type key struct{}

func GoodValue(jobs chan int) {
	ctx := context.WithValue(context.Background(), key{}, 1)
	for {
		select {
		case <-ctx.Done():
			break
		case n := <-jobs:
			work(n)
		}
	}
}

func BadValue(parent context.Context, jobs chan int) {
	ctx := context.WithValue(parent, key{}, 1)
	for {
		select {
		case <-ctx.Done(): // want "the loop sees the end of the context"
			break
		case n := <-jobs:
			work(n)
		}
	}
}

func GoodDeferred(jobs chan int) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			break
		case n := <-jobs:
			work(n)
		}
	}
}

func BadDeferredWithParent(parent context.Context, jobs chan int) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	for {
		select {
		case <-ctx.Done(): // want "the loop sees the end of the context"
			break
		case n := <-jobs:
			work(n)
		}
	}
}

func BadCancelInLoop(jobs chan int) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for {
		select {
		case <-ctx.Done(): // want "the loop sees the end of the context"
			break
		case n := <-jobs:
			if n == 0 {
				cancel()
			}
			work(n)
		}
	}
}

func BadCancelGiven(jobs chan int, start func(stop func())) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start(cancel)
	for {
		select {
		case <-ctx.Done(): // want "the loop sees the end of the context"
			break
		case n := <-jobs:
			work(n)
		}
	}
}

// The function that starts the goroutine cancels the context while the goroutine runs.
func BadGoroutine(jobs chan int) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			select {
			case <-ctx.Done(): // want "the loop sees the end of the context"
				break
			case n := <-jobs:
				work(n)
			}
		}
	}()
	time.Sleep(time.Second)
}

func GoodGoroutine(jobs chan int) {
	ctx := context.Background()
	go func() {
		for {
			select {
			case <-ctx.Done():
				break
			case n := <-jobs:
				work(n)
			}
		}
	}()
}

// The end of one case is impossible, but not the end of the other one.
func BadOtherCase(parent context.Context, jobs chan int) {
	ctx := context.Background()
	for {
		select {
		case <-ctx.Done():
			break
		case <-parent.Done(): // want "the loop sees the end of the context"
			break
		case n := <-jobs:
			work(n)
		}
	}
}

func GoodExamined(jobs chan int) {
	done := context.Background().Done()
	for {
		select {
		case _, ok := <-done:
			if !ok {
				continue
			}
			work(0)
		case n := <-jobs:
			work(n)
		}
	}
}

func BadExamined(parent context.Context, jobs chan int) {
	done := parent.Done()
	for {
		select {
		case _, ok := <-done: // want "the loop sees"
			if !ok {
				continue
			}
			work(0)
		case n := <-jobs:
			work(n)
		}
	}
}

func GoodLocalStop(jobs chan int) {
	stop := make(chan struct{})
	for {
		select {
		case <-stop:
			log.Print("stop")
		case n := <-jobs:
			work(n)
		}
	}
}

func BadLocalStop(jobs chan int) {
	stop := make(chan struct{})
	go func() {
		time.Sleep(time.Second)
		close(stop)
	}()
	for {
		select {
		case <-stop: // want "the loop sees the signal of stop"
			log.Print("stop")
		case n := <-jobs:
			work(n)
		}
	}
}
`)
}
