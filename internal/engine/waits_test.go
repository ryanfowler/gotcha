package engine

import (
	"strings"
	"sync"
	"testing"

	"golang.org/x/tools/go/ssa"
)

const waitsSrc = `package p

import (
	"context"
	"sync"
)

func mark() {}

type sem struct{}

func (sem) Acquire(context.Context) {}

func receive(c chan int)  { <-c; mark() }
func after(c chan int)    { mark(); <-c }
func loop(c chan int)     { for { <-c; mark() } }
func mutex(m *sync.Mutex) { m.Lock(); mark() }
func group(g *sync.WaitGroup) { g.Wait(); mark() }
func acquire(s sem)       { s.Acquire(nil); mark() }

func send(c chan int)     { c <- 1; mark() }
func sendLoop(c chan int) { for { c <- 1; mark() } }
func sema(c chan int)     { for { c <- 1; mark(); <-c } }
func semaField(s *store)  { s.c <- 1; mark(); <-s.c }
func token(c chan int)    { for { <-c; mark(); c <- 1 } }
func released(c chan int) { for { free := func() { <-c }; c <- 1; mark(); free() } }
func deferred(s *store)   { s.c <- 1; defer func() { <-s.c }(); mark() }
func other(c chan int, b bool) { if b { defer func() { <-c }(); return }; for { c <- 1; mark() } }
func started(c chan int)  { for { go func() { <-c }(); c <- 1; mark() } }
func two(c, d chan int)   { for { c <- 1; mark(); <-d } }
func retry(c chan int)    { for x := range c { if x == 0 { c <- x }; mark() } }
func choice(c, d chan int) { select { case <-c: case <-d: }; mark() }
func received(c, d chan int) { select { case <-c: case <-d: return }; mark() }
func notify(c chan int)   { select { case c <- 1: default: }; mark() }
func try(c chan int)      { select { case c <- 1: default: return }; mark(); <-c }
func tryLoop(c chan int)  { for { select { case c <- 1: mark(); <-c; default: } } }
func through(c chan int)  { select { case c <- 1: default: }; mark(); <-c }
func drain(c chan int)    { for { select { case <-c: default: mark() }; c <- 1 } }
func enter(s *store)      { if s.c != nil { s.c <- 1 } }
func entered(s *store)    { enter(s); mark() }

type store struct{ c chan int }

func wait(c chan int)     { <-c }
func maybe(c chan int)    { if c != nil { <-c } }
func helper(c chan int)   { wait(c); mark() }
func maybeHelper(c chan int) { maybe(c); mark() }

func d4(c chan int) { <-c }
func d3(c chan int) { d4(c) }
func d2(c chan int) { d3(c) }
func d1(c chan int) { d2(c) }
func depth3(c chan int) { d2(c); mark() }
func depth4(c chan int) { d1(c); mark() }

type waiter interface{ pass(chan int) }

func (s *store) pass(c chan int) { c <- 1 }
func apply[T any](v T, f func(T)) { f(v) }

func dynamic(w waiter, c chan int) { w.pass(c); mark() }
func method(s *store, c chan int)   { f := s.pass; f(c); mark() }
func generic(c chan int)            { apply(c, func(c chan int) { c <- 1 }); mark() }
func once(o *sync.Once, m *sync.Mutex) { o.Do(func() { m.Lock() }); mark() }
func onceBoth(o *sync.Once, m *sync.Mutex) { o.Do(func() { m.Lock(); m.Unlock() }); mark() }
func plain(m *sync.Mutex)           { m.Lock() }
func plainLock(m *sync.Mutex)       { plain(m); mark() } // the lock sets show it
func afterLoop(c chan int)          { for range 3 { c <- 1 }; mark() }
func listed(c chan int)             { apply(c, func(chan int) { for range list() {} }); mark() }
func list() chan int                { return nil }

type guard interface { lock(); unlock() }

func pair(g guard)                  { g.lock(); defer g.unlock() }
func pairs(g guard)                 { apply(g, pair); mark() }
func single(g guard)                { apply(g, func(g guard) { g.lock() }); mark() }
func own(n int)                     { apply(n, func(int) { var g sync.WaitGroup; g.Wait() }); mark() }
func shared(g *sync.WaitGroup)      { apply(g, func(g *sync.WaitGroup) { g.Wait() }); mark() }

var _ waiter = (*store)(nil)

func recursive() { recursive(); mark() }

func end(stop chan int) {
	done := make(chan int)
	go func() { close(done) }()
	for {
		select {
		case <-done:
			mark()
			return
		case <-stop:
		}
	}
}

func event(a, b chan int) {
	for {
		select {
		case <-a:
			mark()
			return
		case <-b:
		}
	}
}
`

func TestWaitsBefore(t *testing.T) {
	prog := buildProgram(t, waitsSrc)
	// Several analyzers use one Program at the same time.
	var wg sync.WaitGroup
	defer wg.Wait()
	for name, want := range map[string]Wait{
		"receive": Waits, "after": NoWait, "loop": NoWait, "mutex": NoWait, "group": Waits, "acquire": Waits,
		"helper": Waits, "maybeHelper": MayWait, "depth3": Waits, "depth4": MayWait, "recursive": NoWait,
		"end": Waits, "event": MayWait,
		"send": MayWait, "sendLoop": NoWait, "sema": Waits, "semaField": Waits, "token": Waits, "released": Waits,
		"deferred": Waits, "other": NoWait, "started": NoWait, "two": NoWait, "retry": NoWait,
		"choice": MayWait, "received": Waits, "notify": NoWait, "try": Waits, "tryLoop": Waits, "through": NoWait,
		"dynamic": MayWait, "method": MayWait, "generic": MayWait, "once": MayWait, "onceBoth": NoWait, "plainLock": NoWait,
		"afterLoop": MayWait, "listed": NoWait, "pairs": NoWait, "single": MayWait, "own": NoWait, "shared": MayWait,
		"drain": NoWait, "entered": MayWait,
	} {
		at, ok := findInstr(srcFunc(t, prog.SSA, name), func(c *ssa.Call) bool {
			callee := c.Call.StaticCallee()
			return callee != nil && callee.Name() == "mark"
		})
		if !ok {
			t.Fatalf("%s: no call of mark", name)
		}
		for range 2 {
			wg.Go(func() { prog.TakesTurn(at.Parent()); prog.MayWait(at.Parent()) })
			wg.Go(func() {
				if got := prog.WaitsBefore(at); got != want {
					t.Errorf("%s: got %v, want %v", name, got, want)
				}
			})
		}
	}
}

// TestWaitsBeforeManyDefers checks that a function with very many deferred calls and returns does not need a walk of its blocks for each
// pair of them. With such a walk, the test does not end in 40 seconds.
func TestWaitsBeforeManyDefers(t *testing.T) {
	t.Parallel()
	const count = 250
	prog := buildProgram(t, `package p

import "sync"

func open() (func(), error)

func f(wg *sync.WaitGroup) error {
`+strings.Repeat(`	if c, err := open(); err != nil {
		return err
	} else {
		defer c()
	}
`, count)+`	wg.Wait()
	return nil
}
`)
	fn, defers := findTestFunc(t, prog, "f"), 0
	AnyInstr(fn, func(instr ssa.Instruction) bool {
		if _, ok := instr.(*ssa.Defer); ok {
			want := NoWait // a return without the wait follows
			if defers++; defers == count {
				want = Waits
			}
			if got := prog.WaitsBefore(instr); got != want {
				t.Errorf("WaitsBefore = %v for the deferred call %d, want %v", got, defers, want)
			}
		}
		return false
	})
	if defers != count {
		t.Errorf("got %d deferred calls, want %d", defers, count)
	}
}
