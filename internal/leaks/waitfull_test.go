package leaks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/leaks"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestWaitBeforeReceive checks a wait for goroutines that wait at a full channel.
func TestWaitBeforeReceive(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleWaitBeforeReceive, `package p

import (
	"sync"
	"sync/atomic"
)

func work(s string) error { return nil }

func BadOneSlot(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	for _, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := work(it); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait() // want "send to errs, but errs has room for only 1 value"
	close(errs)
	return <-errs
}

func BadNoRoom(item string) error {
	var wg sync.WaitGroup
	errs := make(chan error)
	wg.Add(1)
	go func() {
		errs <- work(item)
		wg.Done()
	}()
	wg.Wait() // want "errs has no room for a value"
	return <-errs
}

func send(wg *sync.WaitGroup, out chan<- string) {
	defer wg.Done()
	out <- "a"
}

func BadParameter() (all []string) {
	var wg sync.WaitGroup
	out := make(chan string, 1)
	wg.Add(2)
	go send(&wg, out)
	go send(&wg, out)
	wg.Wait() // want "has room for only 1 value"
	close(out)
	for s := range out {
		all = append(all, s)
	}
	return all
}

func BadMethodGo(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, it := range items {
		wg.Go(func() { errs <- work(it) })
	}
	wg.Wait() // want "errs has room for only 2 values"
	return <-errs
}

func BadManyValues(items []string) {
	var wg sync.WaitGroup
	out := make(chan string, 3)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, it := range items {
			out <- it
		}
	}()
	wg.Wait() // want "out has room for only 3 values"
	close(out)
	for range out {
	}
}

func GoodRoom(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, len(items))
	for _, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work(it)
		}()
	}
	wg.Wait()
	return <-errs
}

func GoodConstant() error {
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work("")
		}()
	}
	wg.Wait()
	return <-errs
}

func GoodLiteral() error {
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, it := range []string{"a", "b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work(it)
		}()
	}
	wg.Wait()
	return <-errs
}

func GoodWaitInGoroutine(items []string) (all []string) {
	var wg sync.WaitGroup
	out := make(chan string)
	for _, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out <- it
		}()
	}
	go func() {
		wg.Wait()
		close(out)
	}()
	for s := range out {
		all = append(all, s)
	}
	return all
}

func GoodReceiver(items []string) int {
	var wg sync.WaitGroup
	out := make(chan string)
	n := 0
	done := make(chan bool)
	go func() {
		for range out {
			n++
		}
		close(done)
	}()
	for _, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out <- it
		}()
	}
	wg.Wait()
	close(out)
	<-done
	return n
}

func GoodDefaultCase(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	for _, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case errs <- work(it):
			default:
			}
		}()
	}
	wg.Wait()
	return <-errs
}

func GoodFirstOnly(items []string) error {
	var wg sync.WaitGroup
	var once sync.Once
	var failed atomic.Bool
	errs := make(chan error, 1)
	first := make(chan error, 1)
	for _, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			once.Do(func() { errs <- work(it) })
			if failed.CompareAndSwap(false, true) {
				first <- work(it)
			}
		}()
	}
	wg.Wait()
	<-first
	return <-errs
}

func GoodDoneFirst(item string) error {
	var wg sync.WaitGroup
	errs := make(chan error)
	wg.Add(1)
	go func() {
		wg.Done()
		errs <- work(item)
	}()
	wg.Wait()
	return <-errs
}

func GoodReceiveFirst(item string) error {
	var wg sync.WaitGroup
	errs := make(chan error)
	wg.Add(1)
	go func() {
		defer wg.Done()
		errs <- work(item)
	}()
	err := <-errs
	wg.Wait()
	return err
}

func GoodEachItem(items []string) {
	for _, it := range items {
		var wg sync.WaitGroup
		errs := make(chan error, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := work(it); err != nil {
				errs <- err
				return
			}
			errs <- nil
		}()
		wg.Wait()
		<-errs
	}
}

func GoodOneCase(a bool) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	wg.Add(1)
	if a {
		go func() {
			defer wg.Done()
			errs <- work("a")
		}()
	} else {
		go func() {
			defer wg.Done()
			errs <- work("b")
		}()
	}
	wg.Wait()
	return <-errs
}

func GoodFromOne(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 1; i <= 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work("a")
		}()
	}
	wg.Wait()
	return <-errs
}

func GoodFromTen(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 10; i < 13; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work("a")
		}()
	}
	wg.Wait()
	return <-errs
}

func GoodDown(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 3; i > 0; i-- {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work("a")
		}()
	}
	wg.Wait()
	return <-errs
}

func GoodRange(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work("a")
		}()
	}
	wg.Wait()
	return <-errs
}

func GoodSteps(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 6; i += 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work("a")
		}()
	}
	wg.Wait()
	return <-errs
}

func BadFromOne(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 1; i <= 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work("a")
		}()
	}
	wg.Wait() // want "room for only 3 values"
	return <-errs
}

func BadDown(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 3; i >= 0; i-- {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work("a")
		}()
	}
	wg.Wait() // want "room for only 3 values"
	return <-errs
}

func BadRange(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- work("a")
		}()
	}
	wg.Wait() // want "room for only 3 values"
	return <-errs
}

func GoodTwoOfThree(first bool) error {
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if first {
			errs <- work("a")
		} else {
			errs <- work("b")
			errs <- work("c")
		}
	}()
	wg.Wait()
	return <-errs
}

func BadTwoOfThree(first bool) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if first {
			errs <- work("a")
		} else {
			errs <- work("b")
			errs <- work("c")
		}
	}()
	wg.Wait() // want "room for only 1 value"
	return <-errs
}

type list struct{}

func (*list) AddItem(string) bool { return true }

func GoodFirstAdd(items []string) error {
	var wg sync.WaitGroup
	var seen atomic.Bool
	var count atomic.Int32
	var all list
	errs := make(chan error, 1)
	for _, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if count.Add(1) == 1 {
				errs <- work(it)
			}
		}()
	}
	wg.Wait()
	_, _, _ = &seen, &count, &all
	return <-errs
}

func GoodFirstSwap(items []string) error {
	var wg sync.WaitGroup
	var seen atomic.Bool
	var count atomic.Int32
	var all list
	errs := make(chan error, 1)
	for _, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !seen.Swap(true) {
				errs <- work(it)
			}
		}()
	}
	wg.Wait()
	_, _, _ = &seen, &count, &all
	return <-errs
}

func BadAddItem(items []string) error {
	var wg sync.WaitGroup
	var seen atomic.Bool
	var count atomic.Int32
	var all list
	errs := make(chan error, 1)
	for _, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if all.AddItem(it) {
				errs <- work(it)
			}
		}()
	}
	wg.Wait() // want "room for only 1 value"
	_, _, _ = &seen, &count, &all
	return <-errs
}

func BadNotFirst(items []string) error {
	var wg sync.WaitGroup
	var seen atomic.Bool
	var count atomic.Int32
	var all list
	errs := make(chan error, 1)
	for _, it := range items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !seen.CompareAndSwap(false, true) {
				errs <- work(it)
			}
		}()
	}
	wg.Wait() // want "room for only 1 value"
	_, _, _ = &seen, &count, &all
	return <-errs
}

func GoodQuit(events, others <-chan string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	quit := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case e := <-events:
				close(quit)
				errs <- work(e)
			case o := <-others:
				close(quit)
				errs <- work(o)
			case <-quit:
				return
			}
		}
	}()
	wg.Go(func() {
		if e, ok := <-events; ok {
			close(quit)
			errs <- work(e)
		}
	})
	wg.Wait()
	return <-errs
}

func BadCloseEach(all []chan int) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, ch := range all {
			close(ch)
			errs <- work("a")
		}
	}()
	wg.Wait() // want "room for only 1 value"
	return <-errs
}

func GoodRoles(role string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	if role == "worker" {
		wg.Go(func() { errs <- work("a") })
	}
	if role == "api" || role == "server" {
		wg.Go(func() { errs <- work("b") })
	}
	wg.Wait()
	return <-errs
}

func BadTwoFlags(first, second bool) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	if first {
		wg.Go(func() { errs <- work("a") })
	}
	if second {
		wg.Go(func() { errs <- work("b") })
	}
	wg.Wait() // want "room for only 1 value"
	return <-errs
}

type worker struct{ done chan struct{} }

func BadTwoWorkers(a, b *worker) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	wg.Go(func() { close(a.done); errs <- work("a") })
	wg.Go(func() { close(b.done); errs <- work("b") })
	wg.Wait() // want "room for only 1 value"
	return <-errs
}

func GoodOneWorker(a *worker) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	wg.Go(func() { close(a.done); errs <- work("a") })
	wg.Go(func() { close(a.done); errs <- work("b") })
	wg.Wait()
	return <-errs
}

func BadTwoLoops(a, b chan struct{}) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	wg.Go(func() {
		for range 2 {
			close(a)
			errs <- work("a")
		}
		for range 2 {
			close(b)
			errs <- work("b")
		}
	})
	wg.Wait() // want "room for only 1 value"
	return <-errs
}

// GoodEnoughRoom has a channel with room for more values than the author expects.
func GoodEnoughRoom(items []string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for _, item := range items {
		wg.Go(func() { errs <- work(item) })
	}
	wg.Wait()
	return <-errs
}

func GoodMap() error {
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for name := range map[string]int{"a": 1, "b": 2} {
		wg.Go(func() { errs <- work(name) })
	}
	wg.Wait()
	return <-errs
}

func BadMap() error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	for name := range map[string]int{"a": 1, "b": 2} {
		wg.Go(func() { errs <- work(name) })
	}
	wg.Wait() // want "room for only 1 value"
	return <-errs
}

func GoodCaptured() error {
	var wg sync.WaitGroup
	
	errs := make(chan error, 2)
	for i := byte(1); i < 3; i++ {
		wg.Go(func() { errs <- work(string(rune(i))) })
	}
	wg.Wait()
	return <-errs
}

func BadCaptured() error {
	var wg sync.WaitGroup
	
	errs := make(chan error, 2)
	for i := byte(1); i < 4; i++ {
		wg.Go(func() { errs <- work(string(rune(i))) })
	}
	wg.Wait() // want "room for only 2 values"
	return <-errs
}

func GoodMade() error {
	var wg sync.WaitGroup
	all := make([]int, 8, 9)
	errs := make(chan error, 8)
	for i := range all {
		wg.Go(func() { errs <- work(string(rune(i))) })
	}
	wg.Wait()
	return <-errs
}

func BadMade() error {
	var wg sync.WaitGroup
	all := make([]int, 8)
	errs := make(chan error, 2)
	for i := range all {
		wg.Go(func() { errs <- work(string(rune(i))) })
	}
	wg.Wait() // want "room for only 2 values"
	return <-errs
}
`)
}

// TestWaitBeforeReceiveClosesBeforeDeterministic checks that multiple closes in
// different blocks before sends in a select loop give a deterministic result.
func TestWaitBeforeReceiveClosesBeforeDeterministic(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"p/p.go": `package p

import "sync"

func work(s string) error { return nil }

func GoodTwoCloses(events, others <-chan string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	q1 := make(chan struct{})
	q2 := make(chan struct{})
	wg.Go(func() {
		for {
			select {
			case e := <-events:
				close(q1)
				if e == "" {
					println("x")
				}
				close(q2)
				errs <- work(e)
			case o := <-others:
				close(q1)
				if o == "" {
					println("x")
				}
				close(q2)
				errs <- work(o)
			case <-q1:
				return
			}
		}
	})
	wg.Wait()
	return <-errs
}

func GoodTwoClosesReversed(events, others <-chan string) error {
	var wg sync.WaitGroup
	errs := make(chan error, 1)
	q1 := make(chan struct{})
	q2 := make(chan struct{})
	wg.Go(func() {
		for {
			select {
			case e := <-events:
				close(q1)
				if e == "" {
					println("x")
				}
				close(q2)
				errs <- work(e)
			case o := <-others:
				close(q2)
				if o == "" {
					println("x")
				}
				close(q1)
				errs <- work(o)
			case <-q1:
				return
			}
		}
	})
	wg.Wait()
	return <-errs
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := leaks.NewAnalyzer(leaks.Config{Rules: map[string]bool{report.RuleWaitBeforeReceive: true}})
	for range 20 {
		analyzertest.Run(t, dir, a, "p")
	}
}
