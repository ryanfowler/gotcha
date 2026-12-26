package engine

import (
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
func token(c chan int)    { for { <-c; mark(); c <- 1 } }
func released(c chan int) { for { free := func() { <-c }; c <- 1; mark(); free() } }
func two(c, d chan int)   { for { c <- 1; mark(); <-d } }
func choice(c, d chan int) { select { case <-c: case <-d: }; mark() }
func notify(c chan int)   { select { case c <- 1: default: }; mark() }
func try(c chan int)      { select { case c <- 1: default: return }; mark(); <-c }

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
	for name, want := range map[string]bool{
		"receive": true, "after": false, "loop": false, "mutex": false, "group": true, "acquire": true,
		"helper": true, "maybeHelper": false, "depth3": true, "depth4": false, "recursive": false,
		"end": true, "event": false,
		"send": true, "sendLoop": false, "sema": true, "token": true, "released": true, "two": false,
		"choice": true, "notify": false, "try": true,
	} {
		at, ok := findInstr(srcFunc(t, prog.SSA, name), func(c *ssa.Call) bool {
			callee := c.Call.StaticCallee()
			return callee != nil && callee.Name() == "mark"
		})
		if !ok {
			t.Fatalf("%s: no call of mark", name)
		}
		for range 2 {
			wg.Go(func() {
				if got := prog.WaitsBefore(at); got != want {
					t.Errorf("%s: got %v, want %v", name, got, want)
				}
			})
		}
	}
}
