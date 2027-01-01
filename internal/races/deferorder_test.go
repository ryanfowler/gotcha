package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestOrderOfDeferredCalls has accesses in deferred calls. Deferred calls run in
// the reverse order of their statements, so only the calls of earlier
// statements can signal after the access, and only the ones of later statements
// can wait before it.
func TestOrderOfDeferredCalls(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleGoroutineRace, map[string]string{"deferred/deferred.go": `package deferred

import "sync"

func SignalFirst() int {
	var wg sync.WaitGroup
	x := 0
	wg.Add(1)
	go func() {
		defer func() { x = 1 }()
		defer wg.Done()
	}()
	wg.Wait()
	return x // want "x is read here and written"
}

func SignalLast() int {
	var wg sync.WaitGroup
	x := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { x = 1 }()
	}()
	wg.Wait()
	return x
}

func CloseFirst() int {
	done := make(chan struct{})
	x := 0
	go func() {
		defer func() { x = 1 }()
		defer close(done)
	}()
	<-done
	return x // want "x is read here and written"
}

func CloseLast() int {
	done := make(chan struct{})
	x := 0
	go func() {
		defer close(done)
		defer func() { x = 1 }()
	}()
	<-done
	return x
}

func UnlockLast(mu *sync.Mutex) int {
	x := 0
	go func() {
		mu.Lock()
		defer mu.Unlock()
		defer func() { x = 1 }()
	}()
	mu.Lock()
	defer mu.Unlock()
	return x
}

func LockFirst(mu *sync.Mutex) int {
	x := 0
	go func() {
		defer mu.Unlock()
		defer func() { x = 1 }()
		defer mu.Lock()
	}()
	mu.Lock()
	defer mu.Unlock()
	return x
}

// ConditionalFirst has a race, but the rule gives no finding for a deferred
// access if the function has a defer statement with a condition.
func ConditionalFirst(early bool) int {
	done := make(chan struct{})
	x := 0
	go func() {
		defer func() { x = 1 }()
		if early {
			defer close(done)
			return
		}
		close(done)
	}()
	<-done
	return x
}

func ConditionalLast(late bool) int {
	done := make(chan struct{}, 1)
	x := 0
	go func() {
		if late {
			defer close(done)
		} else {
			defer func() { done <- struct{}{} }()
		}
		defer func() { x = 1 }()
	}()
	<-done
	return x
}

func Loop(n int) int {
	var wg sync.WaitGroup
	x := 0
	wg.Add(n)
	go func() {
		for range n {
			defer func() { x = 1 }()
			defer wg.Done()
		}
	}()
	wg.Wait()
	return x
}

func BeforeLoop(n int) int {
	var wg sync.WaitGroup
	x := 0
	wg.Add(n)
	go func() {
		defer func() { x = 1 }()
		for range n {
			defer wg.Done()
		}
	}()
	wg.Wait()
	return x // want "x is read here and written"
}

func Three(log func(int)) int {
	done := make(chan struct{})
	x, y := 0, 0
	go func() {
		defer func() { x = 1 }()
		defer close(done)
		defer func() { y = 1 }()
	}()
	<-done
	return x + y // want "x is read here and written"
}

func SignalBetween() int {
	first, last := make(chan struct{}), make(chan struct{})
	x := 0
	go func() {
		defer close(last)
		defer func() { x = 1 }()
		defer close(first)
	}()
	<-first
	<-last
	return x
}

func WaitAfterRead() {
	var wg sync.WaitGroup
	x := 0
	wg.Add(1)
	defer wg.Wait()
	defer func() { println(x) }() // want "x is read here and written"
	go func() { x = 1; wg.Done() }()
}

func WaitBeforeRead() {
	var wg sync.WaitGroup
	x := 0
	wg.Add(1)
	defer func() { println(x) }()
	defer wg.Wait()
	go func() { x = 1; wg.Done() }()
}

func StartBeforeWait() {
	done := make(chan struct{})
	x := 0
	defer func() { println(x) }()
	defer func() { <-done }()
	defer func() { go func() { x = 1; close(done) }() }()
}
`}, "deferred")
}
