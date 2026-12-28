package races_test

import (
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUnrelatedWait has pairs of programs. In the first one, the wait between the two accesses is for something else. In the second one,
// the wait is for the goroutine, or possibly for it.
func TestUnrelatedWait(t *testing.T) {
	t.Parallel()
	runConfig(t, map[string]string{
		"other/other.go": `package other

import (
	"context"
	"sync"
)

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

func End()                 { close(ended) }
func Wait(id int)          { <-ended }
func Ended() chan struct{} { return ended }

func WaitFor(done chan struct{})     { <-done }
func Signal(done chan struct{})      { close(done) }
func WaitGroup(wg *sync.WaitGroup)   { wg.Wait() }
func WaitContext(ctx context.Context) { <-ctx.Done() }
`,
		"unrelated/unrelated.go": `package unrelated

import (
	"context"
	"io"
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

// 2. A function of a different package that waits. The search does not know for what, so the finding has an assumption.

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
	t.n = 1 // want "n is written here and read"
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

func NoRelayOfTwo(t *T) {
	a, b, c, d := make(chan int), make(chan bool), make(chan string), make(chan float64)
	go func() {
		use(t.n)
		a <- 1
	}()
	go func() {
		<-b
		c <- ""
	}()
	go func() {
		<-a
		d <- 1
	}()
	go func() {
		b <- true
	}()
	<-c
	t.n = 1 // want "n is written here and read"
}

// The relay that ends the wait hears the other relay, which is later in the code.
func RelayOfTwo(t *T) {
	a, b, c := make(chan int), make(chan bool), make(chan string)
	go func() {
		use(t.n)
		a <- 1
	}()
	go func() {
		<-b
		c <- ""
	}()
	go func() {
		<-a
		b <- true
	}()
	<-c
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

// 19. A method of an object of a different package. The search cannot follow the method.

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
	t.n = 1 // want "n is written here and read"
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

// The callers of this function are not known.
func (t *T) Restart() {
	go func() {
		t.mu.Lock()
		t.mu.Unlock()
		use(t.n)
		other.Register("f", 0)
	}()
	other.Register("f", 1)
	t.n = 1 // want "n is written here and read"
}

// 22. A call that the search cannot follow, and that gets the object of the signal.

func CallsUnknown(t *T, wait func()) {
	go func() {
		use(t.n)
		close(t.done)
	}()
	wait()
	t.n = 1 // want "n is written here and read"
}

func CallsWithOtherChannel(t *T, ended chan struct{}) {
	numbers := make(chan int)
	go func() {
		use(t.n)
		numbers <- 1
	}()
	other.WaitFor(ended)
	t.n = 1 // want "n is written here and read"
	<-numbers
}

func CallsWithChannel(t *T) {
	go func() {
		use(t.n)
		close(t.done)
	}()
	other.WaitFor(t.done)
	t.n = 1
}

func CallsWithGroup(t *T) {
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		use(t.n)
	}()
	other.WaitGroup(&t.wg)
	t.n = 1
}

func CallsWithContext(ctx context.Context, t *T) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		defer cancel()
		use(t.n)
	}()
	other.WaitContext(ctx)
	t.n = 1
}

func CallsLocal(t *T) {
	go func() {
		use(t.n)
		close(t.done)
	}()
	waitIn(t.done)
	t.n = 1
}

func waitIn(done chan struct{}) { other.WaitFor(done) }

// 23. The goroutine gives the signal in a call that the search cannot follow.

func SignalsOther(t *T, numbers chan int, ended chan struct{}) {
	go func() {
		use(t.n)
		other.Signal(ended)
	}()
	<-numbers
	t.n = 1 // want "n is written here and read"
}

func SignalsInCall(t *T) {
	go func() {
		use(t.n)
		other.Signal(t.done)
	}()
	<-t.done
	t.n = 1
}

// 24. A channel of a different package, and one that the callers of the function can close.

func NewWatched() *T {
	t := &T{done: make(chan struct{})}
	go func() {
		<-other.Ended()
		use(t.n)
	}()
	t.n = 1 // want "n is written here and read"
	return t
}

func NewStopped() *T {
	t := &T{done: make(chan struct{})}
	go func() {
		<-t.done
		use(t.n)
	}()
	t.n = 1
	return t
}

// 25. A function of a different package that calls the code with the access. A sync.Once also waits.

func InCallback(t *T) {
	go func() {
		use(t.n)
		close(t.done)
	}()
	other.Wait(1)
	other.Do(func() {
		t.n = 1 // want "n is written here and read"
	})
}

// io.ReadAll reads from the pipe until the goroutine closes it.
func Pipe() error {
	var err error
	r, w := io.Pipe()
	go func() {
		_, err = w.Write([]byte("x"))
		w.Close()
	}()
	io.ReadAll(r)
	return err
}

type stepper interface{ Step() }

type innerWait struct{ ch chan struct{} }

func (w *innerWait) Step() { <-w.ch }

type innerNoop struct{}

func (innerNoop) Step() {}

// One of the methods waits, but the other one does not.
func Implementations(o stepper) {
	x := 0
	go func() {
		o.Step()
		println(x)
	}()
	x = 1 // want "x is written here and read"
}

func waitsAndNot(wait bool) {
	var o stepper = innerNoop{}
	ch := make(chan struct{})
	if wait {
		o = &innerWait{ch}
	}
	x := 0
	go func() {
		o.Step()
		println(x)
	}()
	x = 1 // want "x is written here and read"
	close(ch)
}

func PollsContext(ctx context.Context, t *T) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		use(t.n)
		cancel()
	}()
	for ctx.Err() == nil {
	}
	t.n = 1
}

func InOnce(t *T, once *sync.Once) {
	go once.Do(func() {
		use(t.n)
		other.End()
	})
	once.Do(func() { other.End() })
	t.n = 1
}
`,
	}, races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}}, "unrelated")
}

// TestUnrelatedWaitText checks that the assumptions of a finding are the same in each run. The search leaves a loop that has calls of
// different functions, and one of them surely waits for the other goroutine.
func TestUnrelatedWaitText(t *testing.T) {
	t.Parallel()
	dir := analyzertest.WriteFiles(t, map[string]string{
		"ext/ext.go": `package ext

import "sync"

var mu sync.Mutex

func First(f func())  { mu.Lock(); mu.Unlock(); f() }
func Second(f func()) { mu.Lock(); mu.Unlock(); f() }
func Third(f func())  { mu.Lock(); mu.Unlock(); f() }
`,
		"loop/loop.go": `package loop

import "ext"

func Loop(n int, f func()) {
	x := 0
	ch := make(chan int)
	go func() {
		ext.First(f)
		for i := 0; i < n; i++ {
			println(x)
			if i == 1 {
				ext.Second(f)
			}
			wait(ch, f)
			if i == 2 {
				ext.Third(f)
			}
		}
	}()
	x = 1 // want "x is written here and read"
	close(ch)
}

func wait(ch chan int, f func()) {
	<-ch
	f()
}
`,
	})
	a := diagOnly(races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}}))
	texts := make(map[string]bool)
	for range 30 {
		for _, f := range analyzertest.Run(t, dir, a, "loop")[0].Result.(*races.Result).Findings {
			texts[strings.Join(f.Impact.Assumptions, " ")] = true
		}
	}
	if len(texts) != 1 {
		t.Errorf("30 runs give %d different texts: %v", len(texts), texts)
	}
}

// TestOrderInLibrary has waits and signals of a different package on an object that the two goroutines use. The first program of each pair
// has an order, and the second one has a race.
func TestOrderInLibrary(t *testing.T) {
	t.Parallel()
	runConfig(t, map[string]string{
		"workers/workers.go": `package workers

import (
	"io"
	"sync"
)

type Group struct {
	slots chan struct{}
	ended chan struct{}
	wg    sync.WaitGroup
}

func New() *Group { return &Group{slots: make(chan struct{}, 4), ended: make(chan struct{})} }

func (g *Group) Take() { g.slots <- struct{}{}; g.wg.Add(1) }
func (g *Group) Give() { <-g.slots; g.wg.Done() }
func (g *Group) Wait() { g.wg.Wait() }

func (g *Group) End() { close(g.ended) }

// Receive gives the group to a different function.
func (g *Group) Receive() { receive(g) }

func receive(g *Group) { <-g.ended }

// Poll does not wait for the end.
func (g *Group) Poll() bool {
	<-paused
	select {
	case <-g.ended:
		return true
	default:
		return false
	}
}

// Watch waits for the end in a goroutine.
func (g *Group) Watch() {
	<-paused
	go func() {
		<-g.ended
		println()
	}()
}

// Start adds the work that it ends.
func (g *Group) Start(works []func()) {
	g.wg.Add(len(works))
	for _, f := range works {
		go func() {
			defer g.wg.Done()
			f()
		}()
	}
}

type reader struct{ from io.Reader }

func (r *reader) Read(b []byte) (int, error) { return r.from.Read(b) }

func Wrap(r io.Reader) io.Reader { return &reader{r} }
func Both(r, other io.Reader) io.Reader { return &reader{r} }

var paused = make(chan struct{})
`,
		"uses/uses.go": `package uses

import (
	"encoding/json"
	"io"

	"workers"
)

type T struct {
	n int
	g *workers.Group
}

func use(int) {}

// 1. A group.

func SameGroup(t *T) {
	g := workers.New()
	g.Take()
	go func() {
		use(t.n)
		g.Give()
	}()
	g.Wait()
	t.n = 1
}

func OtherGroup(t *T) {
	var a, b workers.Group
	a.Take()
	go func() {
		use(t.n)
		a.Give()
	}()
	b.Wait()
	t.n = 1 // want "n is written here and read"
}

func GroupInField(t *T) {
	t.g.Take()
	go t.run()
	t.wait()
	t.n = 1
}

func (t *T) run() {
	use(t.n)
	t.g.Give()
}

func (t *T) wait() { t.g.Wait() }

// 2. A goroutine that adds its own work too late.

func AddsLater(t *T) {
	g := workers.New()
	go func() {
		use(t.n)
		g.Start(nil)
	}()
	g.Wait()
	t.n = 1 // want "n is written here and read"
}

// 3. A channel, and functions that do not stop for it.

func Receive(t *T) {
	g := workers.New()
	go func() {
		use(t.n)
		g.End()
	}()
	g.Receive()
	t.n = 1
}

func Poll(t *T) {
	g := workers.New()
	go func() {
		use(t.n)
		g.End()
	}()
	g.Poll()
	t.n = 1 // want "n is written here and read"
}

func Watch(t *T) {
	g := workers.New()
	go func() {
		use(t.n)
		g.End()
	}()
	g.Watch()
	t.n = 1 // want "n is written here and read"
}

// 4. A pipe that a function gets as an interface.

func Decode(t *T) error {
	r, w := io.Pipe()
	go func() {
		use(t.n)
		w.Close()
	}()
	var v int
	err := json.NewDecoder(workers.Wrap(r)).Decode(&v)
	t.n = 1
	return err
}

func Copy(t *T) {
	r, w := io.Pipe()
	go func() {
		use(t.n)
		w.Close()
	}()
	discard(r)
	t.n = 1
}

func discard(r io.Reader) { io.Copy(io.Discard, r) }

func AfterClose(t *T) {
	r, w := io.Pipe()
	go func() {
		w.Close()
		use(t.n)
	}()
	discard(r)
	t.n = 1 // want "n is written here and read"
}

// 5. Readers that come from themselves, and many readers.

func Loop(t *T, r io.Reader, n int) {
	go func() {
		use(t.n)
		workers.New().End()
	}()
	for range n {
		r = workers.Both(r, r)
	}
	io.Copy(io.Discard, r)
	t.n = 1 // want "n is written here and read"
}

func Deep(t *T, r io.Reader) {
	go func() {
		use(t.n)
		workers.New().End()
	}()
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	r = workers.Both(r, r)
	io.Copy(io.Discard, r)
	t.n = 1 // want "n is written here and read"
}
`,
	}, races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}}, "uses")
}
