package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestBusyWait(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleBusyWait, `package p

import (
	"context"
	"runtime"
	"sync"
	"time"
)

func BadDefault(done chan bool, jobs chan int) {
	for {
		select { // want "if no case is ready, the loop runs the default case again and again"
		case <-done:
			return
		case n := <-jobs:
			println(n)
		default:
		}
	}
}

func GoodAfterFault() {
	_ = *(*byte)(nil) // stops the program
	for {
	}
}

func BadDefaultContinue(ctx context.Context, jobs chan int) {
	for ctx.Err() == nil {
		select { // want "if no case is ready"
		case n := <-jobs:
			println(n)
		default:
			continue
		}
	}
}

func BadLabel(tick *time.Ticker, done chan bool) {
loop:
	for {
		select { // want "if no case is ready"
		case <-tick.C:
			println("tick")
		case <-done:
			break loop
		default:
		}
	}
	println("end")
}

type worker struct {
	mu    sync.Mutex
	ready bool
	queue []int
}

func (w *worker) BadLock() {
	for {
		w.mu.Lock() // want "the loop takes the lock again and again"
		if w.ready {
			w.mu.Unlock()
			return
		}
		w.mu.Unlock()
	}
}

func (w *worker) BadLockSelect(done chan bool) {
	for {
		select { // want "the loop takes the lock again and again"
		case <-done:
			return
		default:
		}
		w.mu.Lock()
		ready := w.ready
		w.mu.Unlock()
		if ready {
			return
		}
	}
}

func (w *worker) BadFlag() {
	for !w.ready { // want "the loop does nothing in each iteration"
	}
}

func (w *worker) BadLen() {
	for len(w.queue) > 0 { // want "the loop does nothing in each iteration"
	}
}

func BadForever() {
	go println("serve")
	for { // want "the loop does nothing in each iteration"
	}
}

func GoodLoad(n int) {
	for range n {
		go func() {
			for {
			}
		}()
	}
}

func BadForeverOnce(x bool) {
	if x {
		for { // want "the loop does nothing in each iteration"
		}
	}
	return
	for {
	}
}

func BadForeverAfterDeadIfFalse() {
	if false {
		for {
		}
	}
	go println("serve")
	for { // want "the loop does nothing in each iteration"
	}
}

func BadForeverAfterDeadElse() {
	if true {
		go println("serve")
	} else {
		for {
		}
	}
	for { // want "the loop does nothing in each iteration"
	}
}

func BadForeverAfterDeadReturn(x bool) {
	if x {
		return
		for {
		}
	}
	for { // want "the loop does nothing in each iteration"
	}
}

func BadForeverContinue(x bool) {
	if x {
		for { // want "the loop does nothing in each iteration"
			continue
		}
	}
	return
	for {
	}
}

// A deadlock, and not a loop that spins.
func (w *worker) GoodNoUnlock() {
	for {
		w.mu.Lock()
	}
}

// Correct: the default case does work, waits, or stops.
func GoodWork(done chan bool, w *worker) {
	for {
		select {
		case <-done:
			return
		default:
		}
		w.step()
	}
}

func (w *worker) step() { println(len(w.queue)) }

func GoodSleep(done chan bool) {
	for {
		select {
		case <-done:
			return
		default:
			time.Sleep(time.Second)
		}
	}
}

func GoodGosched(done chan bool) {
	for {
		select {
		case <-done:
			return
		default:
			runtime.Gosched()
		}
	}
}

func GoodDrain(jobs chan int) {
	for {
		select {
		case <-jobs:
		default:
			return
		}
	}
}

func GoodDrainLabel(jobs chan int) {
drain:
	for {
		select {
		case <-jobs:
		default:
			break drain
		}
	}
	println("empty")
}

// Correct: the loop stops after n iterations.
func GoodCount(jobs chan int, n int) {
	for i := 0; i < n; i++ {
		select {
		case jobs <- i:
		default:
		}
	}
}

func GoodRange(all []chan int) {
	for _, ch := range all {
		select {
		case ch <- 1:
		default:
		}
	}
}

func GoodRangeMap(all map[chan int]bool) {
	for ch := range all {
		select {
		case ch <- 1:
		default:
		}
	}
}

// Correct: the other condition decides if the loop does work.
func (w *worker) GoodCondition(done chan bool) {
	for {
		select {
		case <-done:
			return
		default:
		}
		if len(w.queue) > 0 {
			w.step()
		}
	}
}

// Correct: the loop changes the state itself.
func (w *worker) GoodSkip(items []int) (n int) {
	for n < len(items) && items[n] == 0 {
		n++
	}
	return n
}

func (w *worker) GoodShrink() {
	for len(w.queue) > 0 {
		w.queue = w.queue[1:]
	}
}

func GoodBlock() { select {} }

func GoodReceive(jobs chan int) {
	for {
		<-jobs
	}
}

func GoodNested(all [][]int, done chan bool) (sum int) {
	for {
		for _, x := range all[0] {
			sum += x
		}
		select {
		case <-done:
			return sum
		default:
		}
	}
}

// GoodDrainBoth stops if no channel has a value.
func GoodDrainBoth(a, b chan int) (sum int) {
	for {
		progress := false
		if a != nil {
			select {
			case v, ok := <-a:
				if !ok {
					a = nil
				} else {
					sum += v
					progress = true
				}
			default:
			}
		}
		if b != nil {
			select {
			case v, ok := <-b:
				if !ok {
					b = nil
				} else {
					sum += v
					progress = true
				}
			default:
			}
		}
		if !progress {
			return sum
		}
	}
}

// GoodLabels is as the code of a generated lexer. Its loops never run.
func GoodLabels(state int) int {
start:
	switch state {
	case 1:
		state = 2
		goto start
	}
end:
	if false {
		goto end
	}
	if false {
		goto start
	}
	return state
}

// GoodRest takes the values that the channel has.
func GoodRest(values chan int) (sum int) {
	for len(values) > 0 {
		select {
		case v := <-values:
			sum += v
		default:
		}
	}
	return sum
}

type state struct{ latest chan int }

// GoodLatest replaces the old value in the channel.
func (s *state) GoodLatest(v int) {
	for {
		select {
		case s.latest <- v:
			return
		default:
			select {
			case <-s.latest:
			default:
			}
		}
	}
}

func BadSend(out chan<- int, v int) {
	for {
		select { // want "if no case is ready, the loop runs the default case again and again"
		case out <- v:
			return
		default:
		}
	}
}

type control struct{ order sync.Mutex }

type registry struct {
	mu      sync.RWMutex
	byID    map[string]*control
	current *control
}

// GoodNewValue starts again only if a different goroutine changed the entry between the two reads.
func (r *registry) GoodNewValue(id string, c *control) {
	for {
		r.mu.RLock()
		old := r.byID[id]
		r.mu.RUnlock()
		if old != nil {
			old.order.Lock()
		}
		r.mu.Lock()
		if r.byID[id] != old {
			r.mu.Unlock()
			if old != nil {
				old.order.Unlock()
			}
			continue
		}
		r.byID[id] = c
		r.mu.Unlock()
		return
	}
}

// BadSameValue waits until a different goroutine changes the value.
func (r *registry) BadSameValue() {
	for {
		r.mu.RLock() // want "the loop takes the lock again and again"
		old := r.current
		r.mu.RUnlock()
		r.mu.RLock()
		same := r.current == old
		r.mu.RUnlock()
		if !same {
			return
		}
	}
}
`)
}
