package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestMissingSignal(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleMissingSignal, `package p

import (
	"errors"
	"log"
	"net/http"
	"os"
	"sync"
)

func work() (int, error) { return 0, errors.New("x") }

func BadSend() int {
	ch := make(chan int)
	go func() {
		n, err := work()
		if err != nil {
			return // want "can return here without a value on ch, and the wait at p.go:22 then blocks forever"
		}
		ch <- n
	}()
	return <-ch
}

func GoodAdd() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		if _, err := work(); err != nil {
			wg.Add(-1)
			return
		}
		wg.Done()
	}()
	wg.Wait()
}

func BadAdd() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		if _, err := work(); err != nil {
			wg.Add(1)
			return // want "can return here without WaitGroup.Done"
		}
		wg.Done()
	}()
	wg.Wait()
}

func BadExamine(fail bool) int {
	ch := make(chan int)
	go func() {
		if ch != nil && len(ch) == 0 && fail {
			return // want "can return here without a value on ch"
		}
		ch <- 1
	}()
	return <-ch
}

func GoodSend() int {
	ch := make(chan int)
	go func() {
		n, err := work()
		if err != nil {
			ch <- -1
			return
		}
		ch <- n
	}()
	return <-ch
}

func GoodDeferClose() int {
	ch := make(chan int)
	go func() {
		defer close(ch)
		n, err := work()
		if err != nil {
			return
		}
		ch <- n
	}()
	return <-ch
}

// The process ends.
func GoodFatal() int {
	ch := make(chan int)
	go func() {
		n, err := work()
		if err != nil {
			log.Fatal(err)
		}
		if n == 1 {
			os.Exit(1)
		}
		ch <- n
	}()
	return <-ch
}

func GoodSelect(stop chan int) int {
	ch := make(chan int)
	go func() {
		n, err := work()
		if err != nil {
			return
		}
		ch <- n
	}()
	select {
	case n := <-ch:
		return n
	case <-stop:
		return 0
	}
}

// The first iteration always gives the signal.
func GoodLoop() {
	ch := make(chan int)
	go func() {
		for i := 0; i < 3; i++ {
			if i == 0 {
				close(ch)
			}
			_, _ = work()
		}
	}()
	<-ch
}

func BadRange() (sum int) {
	ch := make(chan int)
	go func() {
		for range 3 {
			n, err := work()
			if err != nil {
				return // want "can return here without the close of ch"
			}
			ch <- n
		}
		close(ch)
	}()
	for n := range ch {
		sum += n
	}
	return sum
}

// The condition that starts the wait can be the one that the goroutine checks.
func GoodCondition(ok bool) int {
	ch := make(chan int)
	go func() {
		if !ok {
			return
		}
		ch <- 1
	}()
	if ok {
		return <-ch
	}
	return 0
}

func BadDone(xs []int) {
	var wg sync.WaitGroup
	for range xs {
		wg.Add(1)
		go func() {
			if _, err := work(); err != nil {
				return // want "can return here without WaitGroup.Done"
			}
			wg.Done()
		}()
	}
	wg.Wait()
}

func GoodDone(xs []int) {
	var wg sync.WaitGroup
	for range xs {
		wg.Add(1)
		go func() {
			if _, err := work(); err != nil {
				wg.Done()
				return
			}
			wg.Done()
		}()
	}
	wg.Wait()
}

type S struct{ wg sync.WaitGroup }

func (s *S) fail(err error) {
	log.Print(err)
	s.wg.Done()
}

func (s *S) GoodHelper() {
	s.wg.Add(1)
	go func() {
		if _, err := work(); err != nil {
			s.fail(err)
			return
		}
		s.wg.Done()
	}()
}

func (s *S) run() {
	if _, err := work(); err != nil {
		return // want "can return here without WaitGroup.Done"
	}
	s.wg.Done()
}

func (s *S) Start() {
	s.wg.Add(1)
	go s.run()
}

// Each job has its own call of Done.
func GoodJobs(jobs chan int) {
	var wg sync.WaitGroup
	wg.Add(cap(jobs))
	go func() {
		for range jobs {
			wg.Done()
		}
	}()
	wg.Wait()
}

// The caller can give no group, and then no code waits.
func GoodOptionalGroup(wg *sync.WaitGroup) {
	go func() {
		if wg != nil {
			defer wg.Done()
		}
		_, _ = work()
	}()
}

func BadOptionalGroup(wg *sync.WaitGroup) {
	go func() {
		if _, err := work(); err != nil {
			return // want "can return here without WaitGroup.Done"
		}
		if wg != nil {
			wg.Done()
		}
	}()
}

func (s *S) GoodAddsSometimes(ctx *S) {
	if ctx != nil {
		s.wg.Add(1)
	}
	go func() {
		if ctx != nil {
			defer s.wg.Done()
		}
		_, _ = work()
	}()
}

// The field holds a pointer, which only a test sets.
type T struct{ wg *sync.WaitGroup }

func (t *T) run() {
	if t.wg != nil {
		defer t.wg.Done()
	}
	_, _ = work()
}

func (t *T) GoodOptionalField() {
	if t.wg != nil {
		t.wg.Add(1)
	}
	go t.run()
}

// A server that is closed does not call Add, and thus not Done.
func (t *T) handle(closed bool) {
	if closed {
		return
	}
	t.wg.Add(1)
	defer t.wg.Done()
	_, _ = work()
}

func (t *T) GoodAddInside(closed bool) {
	go t.handle(closed)
}

// The call of Add in the starter needs a call of Done.
// More workers start from a worker, and each one counts itself.
func (t *T) GoodStartsItself(closed, more bool) {
	if closed {
		return
	}
	t.wg.Add(1)
	defer t.wg.Done()
	if more {
		go t.GoodStartsItself(closed, false)
	}
}

func (t *T) BadAddTwice(closed bool) {
	t.wg.Add(1)
	go func() {
		if closed {
			return // want "can return here without WaitGroup.Done"
		}
		t.wg.Add(1)
		defer t.wg.Done()
		_, _ = work()
	}()
}

func (t *T) BadField() {
	t.wg.Add(1)
	go func() {
		if _, err := work(); err != nil {
			return // want "can return here without WaitGroup.Done"
		}
		t.wg.Done()
	}()
}

func (s *S) serve() {
	if s == nil {
		return
	}
	defer s.wg.Done()
	_, _ = work()
}

func (s *S) tryServe() {
	if s == nil {
		return
	}
	if _, err := work(); err != nil {
		return // want "can return here without WaitGroup.Done"
	}
	s.wg.Done()
}

// The receiver is not nil.
func GoodNewObject() *S {
	s := &S{}
	s.wg.Add(1)
	go s.serve()
	return s
}

func BadNewObject() *S {
	s := &S{}
	s.wg.Add(1)
	go s.tryServe()
	return s
}

type options struct{ wg *sync.WaitGroup }

var kept *options

func keep(o *options) { kept = o }

func GoodInOptions() {
	wg := &sync.WaitGroup{}
	wg.Add(1)
	go func(wg *sync.WaitGroup) {
		if _, err := work(); err != nil {
			wg.Done()
			return
		}
		o := options{wg: wg}
		keep(&o)
	}(wg)
	wg.Wait()
}

func BadLocalOptions() {
	wg := &sync.WaitGroup{}
	wg.Add(1)
	go func(wg *sync.WaitGroup) {
		if _, err := work(); err != nil {
			wg.Done()
			return
		}
		_ = options{wg: wg} // want "can return here without WaitGroup.Done"
	}(wg)
	wg.Wait()
}

func BadOtherInOptions() {
	wg, other := &sync.WaitGroup{}, &sync.WaitGroup{}
	wg.Add(1)
	go func(wg *sync.WaitGroup) {
		if _, err := work(); err != nil {
			wg.Done()
			return
		}
		o := options{wg: other}
		keep(&o) // want "can return here without WaitGroup.Done"
	}(wg)
	wg.Wait()
}

func produce(hosts []string, out chan<- string) {
	if len(hosts) == 0 {
		if out != nil {
			close(out)
		}
		return
	}
	for _, h := range hosts {
		if out != nil {
			out <- h
		}
	}
	if out != nil {
		close(out)
	}
}

func GoodOptionalChannel(hosts []string) {
	out := make(chan string)
	go produce(hosts, out)
	for h := range out {
		_ = h
	}
}

func BadOtherGroup(other, wg *sync.WaitGroup, more bool) {
	if more {
		other.Add(1)
	}
	go func() {
		if _, err := work(); err != nil {
			return // want "can return here without WaitGroup.Done"
		}
		wg.Done()
	}()
}

func BadAddsOnEachPath(fast bool) {
	var wg sync.WaitGroup
	if fast {
		wg.Add(1)
	} else {
		wg.Add(1)
	}
	go func() {
		if _, err := work(); err != nil {
			return // want "can return here without WaitGroup.Done"
		}
		wg.Done()
	}()
	wg.Wait()
}

func check(err error, what string) {
	if err != nil {
		log.Fatalf("%s: %v", what, err)
	}
}

func logError(err error) {
	if err != nil {
		log.Print(err)
	}
}

func GoodCheck() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		var err error
		for i := 0; i < 3; i++ {
			if _, err = work(); err == nil {
				wg.Done()
				return
			}
		}
		check(err, "work")
	}()
	wg.Wait()
}

func BadCheck() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		var err error
		for i := 0; i < 3; i++ {
			if _, err = work(); err == nil {
				wg.Done()
				return
			}
		}
		logError(err) // want "can return here without WaitGroup.Done"
	}()
	wg.Wait()
}

type service struct {
	wg      sync.WaitGroup
	running bool
}

func (s *service) loop() {
	if s.running {
		defer s.wg.Done()
	}
	if _, err := work(); err != nil {
		return
	}
	work()
}

func (s *service) GoodFlag() {
	s.running = true
	s.wg.Add(1)
	go s.loop()
}

func (s *service) BadLaterFlag(stop bool) {
	s.running = true
	if stop {
		s.running = false
	}
	s.wg.Add(1)
	go s.badLoop()
}

func (s *service) badLoop() {
	if s.running {
		defer s.wg.Done()
	}
	if _, err := work(); err != nil {
		return // want "can return here without WaitGroup.Done"
	}
	work()
}

func BadOtherFlag(a, b *service) {
	a.running = true
	b.wg.Add(1)
	go b.otherLoop()
}

func (s *service) otherLoop() {
	if s.running {
		defer s.wg.Done()
	}
	if _, err := work(); err != nil {
		return // want "can return here without WaitGroup.Done"
	}
	work()
}

type nested struct {
	wg    sync.WaitGroup
	inner struct{ running bool }
}

func (n *nested) loop() {
	if n.inner.running {
		defer n.wg.Done()
	}
	if _, err := work(); err != nil {
		return // want "can return here without WaitGroup.Done"
	}
	work()
}

func BadNestedFlag(a, b *nested) {
	a.inner.running = true
	b.wg.Add(1)
	go b.loop()
}

func BadReassigned(a, b *service) {
	s := a
	s.running = true
	s = b
	s.wg.Add(1)
	go func() {
		if s.running {
			defer s.wg.Done()
		}
		if _, err := work(); err != nil {
			return // want "can return here without WaitGroup.Done"
		}
		work()
	}()
}

func BadNilCheck() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		_, err := work()
		if err != nil {
			wg.Done()
			return
		}
		check(err, "work") // want "can return here without WaitGroup.Done"
	}()
	wg.Wait()
}

type node struct {
	mu     sync.Mutex
	work   sync.WaitGroup
	closed bool
}

func (n *node) begin() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return errors.New("closed")
	}
	n.work.Add(1)
	return nil
}

// goodBegin calls Add for its own call of Done.
func (n *node) goodBegin() {
	if n.begin() != nil {
		return
	}
	defer n.work.Done()
	work()
}

func (n *node) Start() {
	go n.goodBegin()
}

// badBegin has two calls of Add on one path: one of its own, and one of StartBad.
func (n *node) badBegin(again bool) {
	if again {
		return // want "can return here without WaitGroup.Done"
	}
	n.begin()
	defer n.work.Done()
	work()
}

func (n *node) StartBad(again bool) {
	if n.begin() != nil {
		return
	}
	go n.badBegin(again)
}

type worker struct {
	wg      sync.WaitGroup
	running bool
}

func (w *worker) loop() {
	if w.running {
		defer w.wg.Done()
	}
	if _, err := work(); err != nil {
		return // want "can return here without WaitGroup.Done"
	}
	work()
}

func (w *worker) BadFlag() {
	w.wg.Add(1)
	go w.loop()
}

type persistOptions struct{ wg *sync.WaitGroup }

func persist(opts ...func(*persistOptions)) {
	o := &persistOptions{}
	for _, opt := range opts {
		opt(o)
	}
	if o.wg != nil {
		defer o.wg.Done()
	}
	if _, err := work(); err != nil {
		return
	}
	work()
}

func GoodGroupInOptions() {
	go persist()
}

// GoodServer starts a server, which always gives an error when it returns.
func GoodServer(h http.Handler) {
	end := make(chan bool)
	var err error
	go func() {
		err = http.ListenAndServe(":80", h)
		if err != nil {
			end <- true
		}
	}()
	<-end
	log.Print(err)
}

type pool struct {
	wg    sync.WaitGroup
	items []int
}

// GoodPool counts the items of the pool, and not the goroutines.
func (p *pool) GoodPool() {
	p.wg.Add(1)
	go func() {
		n, err := work()
		if err != nil {
			p.wg.Done()
			return
		}
		p.items = append(p.items, n)
	}()
}

func (p *pool) Remove() {
	p.items = p.items[1:]
	p.wg.Done()
}

type looper struct{ wg sync.WaitGroup }

func (s *looper) BadWorker() {
	s.wg.Add(1)
	go func() {
		if _, err := work(); err != nil {
			return // want "can return here without WaitGroup.Done"
		}
		s.wg.Done()
	}()
}

// Loop runs as a goroutine of a different package.
func (s *looper) Loop() {
	defer s.wg.Done()
	work()
}

// GoodOptional has a group only if the caller gives one.
func GoodOptional(f func(), wg ...*sync.WaitGroup) {
	if len(wg) > 0 && wg[0] != nil {
		wg[0].Add(1)
	}
	go func() {
		if len(wg) > 0 && wg[0] != nil {
			defer wg[0].Done()
		}
		f()
	}()
}

func BadElement(wg []*sync.WaitGroup) {
	wg[0].Add(1)
	go func() {
		if _, err := work(); err != nil {
			return // want "can return here without WaitGroup.Done"
		}
		wg[0].Done()
	}()
}
`)
}
