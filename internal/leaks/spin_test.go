package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSpinAfterDone checks a loop that sees the end of a context and continues.
func TestSpinAfterDone(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleSpinAfterDone, `package p

import (
	"context"
	"log"
	"net/http"
	"time"
)

func work(n int) {}

func BadBreak(ctx context.Context, jobs chan int) {
	for {
		select {
		case <-ctx.Done(): // want "the loop sees the end of the context, and then continues"
			log.Print("stop")
			break
		case n := <-jobs:
			work(n)
		}
	}
}

type server struct {
	ctx  context.Context
	jobs chan int
}

func (s *server) BadField() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done(): // want "the loop sees the end of the context"
		case n, ok := <-s.jobs:
			if !ok {
				return
			}
			work(n)
		case <-t.C:
			work(0)
		}
	}
}

func BadRequest(w http.ResponseWriter, r *http.Request, jobs chan int) {
	for {
		select {
		case <-r.Context().Done(): // want "the loop sees the end of the context"
			continue
		case n := <-jobs:
			work(n)
		}
	}
}

func BadDefault(ctx context.Context) {
	for {
		select {
		case <-ctx.Done(): // want "the loop sees the end of the context"
			break
		default:
			work(1)
		}
	}
}

func BadClosed(quit chan int, jobs chan int) {
	for {
		select {
		case n, ok := <-jobs: // want "the loop sees the close of the channel, and then continues"
			if !ok {
				log.Print("closed")
				continue
			}
			work(n)
		case <-quit:
			return
		}
	}
}

func BadClosedReceive(jobs chan int) {
	for {
		n, ok := <-jobs // want "the loop sees the close of the channel"
		if ok {
			work(n)
		}
	}
}

// Correct: no code closes the channel of a ticker or of a timer.
func GoodTicker(ticker *time.Ticker, timer *time.Timer, jobs chan int) {
	for {
		select {
		case _, ok := <-ticker.C:
			if ok {
				work(1)
			}
		case _, ok := <-timer.C:
			if ok {
				work(2)
			}
		}
	}
}

type queue struct{ names, open chan string }

func newQueue() *queue { return &queue{make(chan string), make(chan string)} }

func (q *queue) add(name string) { q.names <- name }

// Correct: only this package can use the channel, and it does not close it.
func (q *queue) GoodRun() {
	for {
		name, ok := <-q.names
		if ok {
			work(len(name))
		}
	}
}

// Correct: the select statement does not use the channel again.
func GoodClosedNil(quit chan int, jobs chan int) {
	for {
		select {
		case n, ok := <-jobs:
			if !ok {
				jobs = nil
				continue
			}
			work(n)
		case <-quit:
			return
		}
	}
}

type importer struct{ quit, in chan int }

func (i *importer) stop() {
	close(i.quit)
	close(i.in)
}

// Correct: a different case stops the loop at the same time.
func (i *importer) GoodTogether() {
	for {
		select {
		case <-i.quit:
			return
		case n, ok := <-i.in:
			if !ok {
				continue
			}
			work(n)
		}
	}
}

type stream interface {
	Context() context.Context
	Recv() (int, error)
}

// Correct: connect makes a new stream.
func GoodConnect(dial func() stream) {
	var s stream
	connect := func(n int) { s = dial() }
	connect(1)
	go func() {
		for {
			select {
			case <-s.Context().Done():
				connect(2)
			default:
				s.Recv()
			}
		}
	}()
}

// Correct: the loop ends when the channels are closed.
func GoodClosedCount(a, b chan int) {
	for open := 2; open > 0; {
		select {
		case _, ok := <-a:
			if !ok {
				open--
			}
		case _, ok := <-b:
			if !ok {
				return
			}
		}
	}
}

func GoodFailNow(ctx context.Context, t interface{ FailNow() }, jobs chan int) {
	for {
		select {
		case <-ctx.Done():
			t.FailNow()
		case n := <-jobs:
			work(n)
		}
	}
}

func GoodReturn(ctx context.Context, jobs chan int) {
	for {
		select {
		case <-ctx.Done():
			return
		case n := <-jobs:
			work(n)
		}
	}
}

func GoodLabel(ctx context.Context, jobs chan int) {
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case n := <-jobs:
			work(n)
		}
	}
}

// Correct: the condition stops the loop.
func GoodCondition(ctx context.Context, jobs chan int) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case n := <-jobs:
			work(n)
		}
	}
}

// Correct: the loop does not look at the channel again.
func GoodNil(ctx context.Context, jobs chan int) {
	done := ctx.Done()
	for {
		select {
		case <-done:
			done = nil
		case n, ok := <-jobs:
			if !ok {
				return
			}
			work(n)
		}
	}
}

// Correct: each iteration has a new context.
func GoodNew(jobs chan int) {
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		select {
		case <-ctx.Done():
			log.Print("timeout")
		case n := <-jobs:
			work(n)
		}
		cancel()
	}
}

func (s *server) renew() { s.ctx = context.Background() }

// Correct: the loop gets a new context.
func (s *server) GoodRenew() {
	for {
		select {
		case <-s.ctx.Done():
			s.renew()
		case n := <-s.jobs:
			work(n)
		}
	}
}

type reader struct{ cancel context.CancelFunc }

func (r *reader) close() { r.cancel() }

// Correct: the end of the first context ends the second one, which stops the loop.
func GoodSecond(ctx context.Context, jobs chan int) *reader {
	inner, cancel := context.WithCancel(context.Background())
	r := &reader{cancel}
	go func() {
		for {
			select {
			case <-ctx.Done():
				r.close()
			case <-inner.Done():
				return
			}
		}
	}()
	return r
}

type instance struct {
	ctx    context.Context
	update chan int
}

func (i *instance) stop() {
	log.Print("stop")
	close(i.update)
}

func (i *instance) BadClose() {
	for {
		select {
		case _, ok := <-i.update:
			if !ok {
				return
			}
		case <-i.ctx.Done():
			i.stop() // want "the loop closes a channel after the end of the context, and then continues; it can come here again, and the second close panics"
		}
	}
}

func BadCloseLocal(ctx context.Context, out chan int, done chan int) {
	for {
		select {
		case <-ctx.Done():
			close(out) // want "the second close panics"
		case <-done:
			return
		}
	}
}

// Correct: each iteration closes the channel of a different object.
func GoodOther(ctx context.Context, all []*instance, done chan int) {
	next := 0
	for {
		select {
		case <-ctx.Done():
			all[next].stop()
			next++
		case <-done:
			return
		}
	}
}

func (i *instance) stopAndWait(done chan int) {
	close(i.update)
	<-done
}

// The function waits. A different case can then stop the loop.
func (i *instance) GoodWait(ended, done chan int) {
	for {
		select {
		case <-i.ctx.Done():
			i.stopAndWait(ended)
		case <-done:
			return
		}
	}
}

func (i *instance) restart() {
	close(i.update)
	i.update = make(chan int)
}

// Correct: the other goroutine sends the signal, and the loop continues until the other channel is closed.
func GoodAbort(jobs chan int, abort <-chan struct{}) (aborted bool) {
	for {
		select {
		case n, ok := <-jobs:
			if !ok {
				return aborted
			}
			work(n)
		case _, ok := <-abort:
			if ok {
				aborted = true
			}
		}
	}
}

func BadAbort(jobs chan int, abort <-chan struct{}) {
	for {
		select {
		case n := <-jobs:
			work(n)
		case _, ok := <-abort: // want "the loop sees the close of the channel"
			if !ok {
				continue
			}
			work(1)
		}
	}
}

// Correct: the loop makes a new channel.
func (i *instance) GoodRestart(done chan int) {
	for {
		select {
		case <-i.ctx.Done():
			i.restart()
		case <-done:
			return
		}
	}
}

func produce(ctx context.Context) (<-chan int, error) { return nil, nil }

// Correct: the end of the context also ends the source of the other channel.
func GoodSource(ctx context.Context) {
	in, _ := produce(ctx)
	for {
		select {
		case <-ctx.Done():
		case n, ok := <-in:
			if !ok {
				return
			}
			work(n)
		}
	}
}

type holder interface {
	Context() context.Context
	Renew()
}

// Correct: the object gets a new context.
func GoodHolder(h holder, jobs chan int) {
	for {
		select {
		case <-h.Context().Done():
			h.Renew()
		case n := <-jobs:
			work(n)
		}
	}
}

// Correct: the server stops, and then the other case stops the loop.
func GoodShutdown(ctx context.Context, srv *http.Server, done chan int) {
	for {
		select {
		case <-ctx.Done():
			srv.Shutdown(context.Background())
		case <-done:
			return
		}
	}
}

// Correct: the call of stop can end the loop.
func GoodStop(ctx context.Context, stop func(), done chan int) {
	for {
		select {
		case <-ctx.Done():
			stop()
		case <-done:
			return
		}
	}
}

// Correct: the loop waits, and does not run without a pause.
func GoodPause(ctx context.Context, jobs chan int) {
	for {
		select {
		case <-ctx.Done():
			time.Sleep(time.Second)
		case n := <-jobs:
			work(n)
		}
	}
}

// Correct: the loop ends when the last job is complete.
func GoodDrain(ctx context.Context, jobs chan int, n int) {
	for {
		select {
		case <-ctx.Done():
			if n == 0 {
				return
			}
		case <-jobs:
			n--
		}
	}
}

func BadSignal(stopCh <-chan struct{}, jobs chan int) {
	for {
		select {
		case <-stopCh: // want "the loop sees the signal of stopCh, and then continues; it does not stop, and if the channel is closed, it runs without a pause"
			log.Println("stop", 1)
			break
		case n := <-jobs:
			work(n)
		}
	}
}

func BadCaptured(jobs chan int) func() {
	quit := make(chan struct{})
	go func() {
		for {
			select {
			case n := <-jobs:
				work(n)
			case <-quit: // want "the signal of quit"
				break
			}
		}
	}()
	return func() { close(quit) }
}

func BadClosedByWorker(jobs chan int) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		work(1)
	}()
	for {
		select {
		case <-done: // want "the signal of done"
			log.Println("done")
		case n := <-jobs:
			work(n)
		}
	}
}

func BadSentByOuter(jobs chan int) {
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done: // want "the signal of done"
				break
			case n := <-jobs:
				work(n)
			}
		}
	}()
	work(1)
	done <- struct{}{}
}

// Correct: the goroutine sends one event, and the loop has other work.
func GoodEvent(jobs chan int) {
	done := make(chan struct{})
	go func() {
		work(1)
		done <- struct{}{}
	}()
	for {
		select {
		case <-done:
			log.Println("done")
		case n := <-jobs:
			work(n)
		}
	}
}

// Correct: the loop counts the workers that are complete.
func GoodCount(done chan bool, jobs chan int) {
	running := 3
	for running > 0 {
		select {
		case <-done:
			running--
		case n := <-jobs:
			work(n)
		}
	}
}

// Correct: the name does not show that the loop must stop.
func GoodWake(wake chan bool, jobs chan int) {
	for {
		select {
		case <-wake:
		case n := <-jobs:
			work(n)
		}
	}
}

func GoodSignal(stopCh <-chan struct{}, jobs chan int) {
	for {
		select {
		case <-stopCh:
			return
		case n := <-jobs:
			work(n)
		}
	}
}

type hub struct {
	Tasks chan func()
	Lines chan []string
}

func newHub(start func(chan func())) *hub {
	s := &hub{Tasks: make(chan func()), Lines: make(chan []string)}
	start(s.Tasks)
	return s
}

func (s *hub) stop() { close(s.Lines) }

// Correct: the package makes the channel, and does not close it.
func (s *hub) goodTasks(jobs chan int) {
	for {
		select {
		case task, ok := <-s.Tasks:
			if !ok {
				continue
			}
			task()
		case n := <-jobs:
			work(n)
		}
	}
}

func (s *hub) badLines(jobs chan int) {
	for {
		select {
		case line, ok := <-s.Lines: // want "the close of the channel"
			if !ok {
				continue
			}
			log.Println(line[0])
		case n := <-jobs:
			work(n)
		}
	}
}
`)
}

// TestSpinOnClosedChannel checks that the code, and not the name of a channel, tells that the package only closes it.
func TestSpinOnClosedChannel(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleSpinAfterDone, `package p

import "log"

type worker struct {
	over   chan struct{}
	events chan struct{}
	alias  chan struct{}
	given  chan struct{}
	Public chan struct{}
	first  chan struct{}
	jobs   chan int
}

var early = &worker{first: make(chan struct{}, 1)}

var _ = sendFirst(early.first)

func sendFirst(ch chan struct{}) int { ch <- struct{}{}; return 0 }

func start(given chan struct{}) *worker {
	alias := make(chan struct{})
	w := &worker{over: make(chan struct{}), events: make(chan struct{}), alias: alias, given: given, Public: make(chan struct{}), jobs: make(chan int)}
	go func() { alias <- struct{}{} }()
	send(w.events)
	receive(w.over)
	return w
}

func send(ch chan struct{}) { ch <- struct{}{} }

func receive(ch chan struct{}) {
	select {
	case <-ch:
	default:
	}
}

func (w *worker) stop() {
	close(w.over)
	close(w.events)
	close(w.alias)
	close(w.given)
	close(w.Public)
	close(w.first)
}

func (w *worker) bad() {
	for {
		select {
		case <-w.over: // want "."
			log.Print("over")
		case n := <-w.jobs:
			println(n)
		}
	}
}

func (w *worker) good() {
	for {
		select {
		case <-w.events:
			log.Print("event")
		case <-w.alias:
			log.Print("alias")
		case <-w.given:
			log.Print("given")
		case <-w.first:
			log.Print("first")
		case <-w.Public:
			log.Print("public")
		case n := <-w.jobs:
			println(n)
		}
	}
}
`)
}

// TestSpinOnWatcher checks the channels of a watcher, which only its method Close closes.
func TestSpinOnWatcher(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleSpinAfterDone, map[string]string{
		"github.com/fsnotify/fsnotify/fsnotify.go": `package fsnotify

type Watcher struct{ Events, Errors chan int }

func NewWatcher() (*Watcher, error) { return &Watcher{}, nil }

func (w *Watcher) Close() error { return nil }
`,
		"p/p.go": `package p

import "github.com/fsnotify/fsnotify"

func GoodDeferred() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer watcher.Close()
	for {
		select {
		case e, ok := <-watcher.Events:
			if ok {
				println(e)
			}
		}
	}
}

func GoodCaller() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	go func() {
		defer func() {
			if err := watcher.Close(); err != nil {
				println(err)
			}
		}()
		handle(watcher)
	}()
	return nil
}

func handle(watcher *fsnotify.Watcher) {
	for {
		select {
		case e, ok := <-watcher.Events:
			if !ok {
				continue
			}
			println(e)
		}
	}
}

// BadStarted closes the watcher at its return, but the goroutine continues.
func BadStarted(done chan int) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer watcher.Close()
	go func() {
		for {
			select {
			case e, ok := <-watcher.Events: // want "the loop sees the close of the channel"
				if !ok {
					break
				}
				println(e)
			}
		}
	}()
	<-done
	return nil
}

func BadOther(done chan int) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer watcher.Close()
	go func() {
		<-done
		watcher.Close()
	}()
	for {
		select {
		case e, ok := <-watcher.Events: // want "the loop sees the close of the channel"
			if ok {
				println(e)
			}
		}
	}
}

func BadStartedCall(done chan int) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer watcher.Close()
	go handleStarted(watcher)
	<-done
	return nil
}

func handleStarted(watcher *fsnotify.Watcher) {
	for {
		select {
		case e, ok := <-watcher.Events: // want "the loop sees the close of the channel"
			if !ok {
				continue
			}
			println(e)
		}
	}
}
`,
	}, "p")
}
