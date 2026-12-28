package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUnrelatedWait has pairs of programs. In the first one, the wait between the two accesses is for something else. In the second one,
// the wait is for the goroutine, or possibly for it.
func TestUnrelatedWait(t *testing.T) {
	t.Parallel()
	runConfig(t, map[string]string{
		"other/other.go": `package other

import "sync"

var mu sync.Mutex
var made = map[string]int{}

// Register takes a lock that no other package can use.
func Register(name string, id int) int {
	mu.Lock()
	defer mu.Unlock()
	made[name] = id
	return id
}

var ended = make(chan struct{})

type Queue struct {
	mu   sync.Mutex
	name string
}

func NewQueue(name string) *Queue { return &Queue{name: name} }

func (q *Queue) Open() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return nil
}

func (q *Queue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
}

func Do(f func()) { f() }

func End()        { close(ended) }
func Wait(id int) { <-ended }
`,
		"unrelated/unrelated.go": `package unrelated

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"other"
)

type T struct {
	n     int
	mu    sync.Mutex
	done  chan struct{}
	other chan int
	ready atomic.Bool
	wg    sync.WaitGroup
	inner struct{ wg sync.WaitGroup }
}

func use(int) {}

var ids atomic.Int64

func nextID() int { return int(ids.Add(1)) }

// 1. A constructor, as in OpenTelemetry. The goroutine reads the field after each tick.

func NewLate() *T {
	t := &T{done: make(chan struct{})}
	go t.run()
	t.n = other.Register("late", nextID()) // want "n is written here and read"
	return t
}

func NewEarly() *T {
	t := &T{done: make(chan struct{})}
	t.n = other.Register("early", nextID())
	go t.run()
	return t
}

func (t *T) run() {
	defer close(t.done)
	tick := time.NewTicker(time.Second)
	for {
		select {
		case <-tick.C:
			use(t.n)
			other.Register("run", 1)
		case <-t.other:
			return
		}
	}
}

// 2. A function of a different package that waits.

func ForeignLock(t *T) {
	go func() {
		use(t.n)
		other.Register("a", 1)
	}()
	other.Register("b", 1)
	t.n = 1 // want "n is written here and read"
}

func ForeignWait(t *T) {
	go func() {
		use(t.n)
		other.End()
	}()
	other.Wait(1)
	t.n = 1
}

// 3. The same channel through a field and through a local variable.

func OtherChannel(t *T, numbers chan int) {
	done := make(chan struct{})
	t.done = done
	go func() {
		use(t.n)
		close(t.done)
	}()
	<-numbers
	t.n = 1 // want "n is written here and read"
}

func FieldAndVariable(t *T) {
	done := make(chan struct{})
	t.done = done
	go func() {
		use(t.n)
		close(t.done)
	}()
	<-done
	t.n = 1
}

// 4. A channel that a function gets.

func GivesOther(t *T) {
	first, second := make(chan int), make(chan int)
	go func() { second <- 1 }()
	go func() {
		use(t.n)
		send(first)
	}()
	<-second
	t.n = 1 // want "n is written here and read"
	<-first
}

func GivesSame(t *T) {
	first := make(chan int)
	go func() {
		use(t.n)
		send(first)
	}()
	<-first
	t.n = 1
}

func send(ch chan int) { ch <- 1 }

// 5. A signal before the access, as in moby, and after it.

func StartedOnly(t *T) {
	started := make(chan error)
	go func() {
		started <- nil
		use(t.n)
		close(t.done)
	}()
	if err := <-started; err != nil {
		return
	}
	t.n = 1 // want "n is written here and read"
}

func Ended(t *T) {
	ended := make(chan error)
	go func() {
		use(t.n)
		ended <- nil
		close(t.done)
	}()
	if err := <-ended; err != nil {
		return
	}
	t.n = 1
}

// 6. A closed channel.

func ClosesOther(t *T) {
	a, b := make(chan int), make(chan int)
	go func() {
		use(t.n)
		close(a)
	}()
	go close(b)
	for range b {
	}
	t.n = 1 // want "n is written here and read"
	<-a
}

func ClosesSame(t *T) {
	a := make(chan int)
	go func() {
		use(t.n)
		close(a)
	}()
	for range a {
	}
	t.n = 1
}

// 7. A buffered channel: a send does not wait while the buffer has room. A full buffer waits for the receive.

func Buffered(t *T) {
	jobs := make(chan int, 2)
	go func() {
		use(t.n)
		<-jobs
	}()
	jobs <- 1
	t.n = 1 // want "n is written here and read"
}

func Unbuffered(t *T) {
	jobs := make(chan int)
	go func() {
		use(t.n)
		<-jobs
	}()
	jobs <- 1
	t.n = 1
}

// 8. A select statement with several cases.

func SelectOther(t *T, stop chan bool) {
	done := make(chan struct{})
	numbers := make(chan int, 1)
	go func() {
		use(t.n)
		close(done)
	}()
	select {
	case <-stop:
	case <-numbers:
	}
	t.n = 1 // want "n is written here and read"
	<-done
}

func SelectSame(t *T, stop chan bool) {
	done := make(chan struct{})
	go func() {
		use(t.n)
		close(done)
	}()
	select {
	case <-stop:
		return
	case <-done:
	}
	t.n = 1
}

// 9. A context of the starter. The goroutine that ends the context can also give an order.

func ContextOther(ctx context.Context, t *T, numbers chan int) {
	go func() {
		use(t.n)
		numbers <- 1
	}()
	<-ctx.Done()
	t.n = 1 // want "n is written here and read"
}

func ContextSame(ctx context.Context, t *T) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		use(t.n)
		cancel()
	}()
	<-ctx.Done()
	t.n = 1
}

// 10. A wait group in a different struct.

func OtherGroup(t, u *T) {
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		use(t.n)
	}()
	u.inner.wg.Wait()
	t.n = 1 // want "n is written here and read"
}

// u can be t.
func SameField(t, u *T) {
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		use(t.n)
	}()
	u.wg.Wait()
	t.n = 1
}

// 11. A deferred signal, and a deferred access.

func DeferredAccess(t *T, numbers chan int) {
	defer func() {
		t.n = 1 // want "n is written here and read"
	}()
	go func() {
		defer close(t.done)
		use(t.n)
	}()
	<-numbers
}

func DeferredWait(t *T) {
	defer func() {
		<-t.done
		t.n = 1
	}()
	go func() {
		defer close(t.done)
		use(t.n)
	}()
}

// 12. A loop that starts the goroutine again.

func LoopOther(t *T, numbers chan int) {
	done := make(chan bool)
	for range 3 {
		go func() {
			use(t.n)
			done <- true
		}()
		<-numbers
		t.n = 1 // want "n is written here and read"
	}
}

func LoopSame(t *T, numbers chan int) {
	done := make(chan bool)
	for range 3 {
		go func() {
			use(t.n)
			done <- true
		}()
		<-numbers
		<-done
		t.n = 1
	}
}

// 13. A timer that starts the function.

func Timer(t *T, numbers chan int) {
	time.AfterFunc(time.Second, func() {
		use(t.n)
		close(t.done)
	})
	<-numbers
	t.n = 1 // want "n is written here and read"
}

func TimerWaits(t *T) {
	time.AfterFunc(time.Second, func() {
		use(t.n)
		close(t.done)
	})
	<-t.done
	t.n = 1
}

// 14. Two objects of the same type. The names cannot show if two parameters are different, but they show it for two new objects.

func TwoObjects() {
	var a, b sync.WaitGroup
	t := &T{}
	a.Add(1)
	b.Add(1)
	go b.Done()
	go func() {
		use(t.n)
		a.Done()
	}()
	b.Wait()
	t.n = 1 // want "n is written here and read"
	a.Wait()
}

func OneObject() {
	var a sync.WaitGroup
	t := &T{}
	a.Add(1)
	go func() {
		use(t.n)
		a.Done()
	}()
	a.Wait()
	t.n = 1
}

// 15. A third goroutine that hears the first one and signals on a different channel.

func NoRelay(t *T) {
	a, b := make(chan int), make(chan bool)
	go func() {
		use(t.n)
		a <- 1
	}()
	go func() {
		b <- true
		<-a
	}()
	<-b
	t.n = 1
}

func Relay(t *T) {
	a, b := make(chan int), make(chan bool)
	go func() {
		use(t.n)
		a <- 1
	}()
	go func() {
		<-a
		b <- true
	}()
	<-b
	t.n = 1
}

// 16. A lock that the goroutine does not use, and a lock that it uses to tell that it is ready.

func OtherLock(t *T, mu *sync.Mutex, numbers chan int) {
	go func() {
		use(t.n)
		numbers <- 1
	}()
	t.mu.Lock()
	t.n = 1 // want "n is written here and read"
	t.mu.Unlock()
}

func LockedFlag(t *T, ended *bool) {
	go func() {
		use(t.n)
		t.mu.Lock()
		*ended = true
		t.mu.Unlock()
	}()
	for {
		t.mu.Lock()
		stop := *ended
		t.mu.Unlock()
		if stop {
			break
		}
	}
	t.n = 1
}

// 17. An atomic value that decides nothing for the goroutine, and one that does.

func OtherAtomic(t *T) {
	go func() {
		use(t.n)
		t.ready.Store(true)
	}()
	if nextID() > 3 {
		t.n = 1 // want "n is written here and read"
	}
}

func SameAtomic(t *T) {
	go func() {
		use(t.n)
		t.ready.Store(true)
	}()
	for !t.ready.Load() {
	}
	t.n = 1
}

// 18. The goroutine waits before its access, for the starter or for something else.

func GoroutineWaits(t *T) {
	go func() {
		<-t.done
		use(t.n)
	}()
	other.Register("c", 1)
	t.n = 1
	close(t.done)
}

func GoroutineTakesLock(t *T) {
	t.mu.Lock()
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
	}()
	t.n = 1
	t.mu.Unlock()
}

// 19. An object that the function makes after the start, and one that the goroutine has.

type Holder struct{ q *other.Queue }

func NewQueue(t *T) {
	go func() {
		use(t.n)
		other.Do(t.Close)
	}()
	q := other.NewQueue("q")
	if q.Open() != nil {
		return
	}
	t.n = 1 // want "n is written here and read"
}

func SharedQueue(t *T, h *Holder) {
	go func() {
		use(t.n)
		other.Do(h.q.Close)
	}()
	q := other.NewQueue("q")
	h.q = q // want "q is written here and read"
	if q.Open() != nil {
		return
	}
	t.n = 1
}

func (t *T) Close() {}

// 20. Two goroutines of one function.

func TwoGoroutines(t *T, a, b chan bool) {
	jobs, texts := make(chan int), make(chan string)
	go func() {
		<-jobs
		t.n = 1 // want "n is written in the goroutine"
		b <- true
	}()
	go func() {
		<-texts
		use(t.n)
		a <- true
	}()
	jobs <- 1
	texts <- ""
}

func SecondWaits(t *T) {
	jobs, texts := make(chan int), make(chan string)
	go func() {
		<-jobs
		t.n = 1
		texts <- ""
	}()
	go func() {
		<-texts
		use(t.n)
	}()
	jobs <- 1
}

func StarterRelays(t *T) {
	jobs, texts, ended := make(chan int), make(chan string), make(chan bool)
	go func() {
		<-jobs
		t.n = 1
		ended <- true
	}()
	go func() {
		<-texts
		use(t.n)
	}()
	jobs <- 1
	<-ended
	texts <- ""
}

// 21. A lock that the caller holds.

func (t *T) set() {
	go func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		use(t.n)
	}()
	other.Register("d", 1)
	t.n = 1
}

func (t *T) Set() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.set()
}
`,
	}, races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}}, "unrelated")
}
