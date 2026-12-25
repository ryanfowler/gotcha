package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestStoppedTicker checks the goroutines that wait for a ticker that other code stops.
func TestStoppedTicker(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleGoroutineLeak, `package p

import (
	"sync"
	"time"
)

func poll() {}

type server struct {
	tick   *time.Ticker
	paused *time.Ticker
	done   chan bool
}

func (s *server) Start() {
	s.tick = time.NewTicker(time.Second)
	go func() {
		for range s.tick.C { // want "Stop at p.go:25 stops the ticker but does not close its channel"
			poll()
		}
	}()
}

func (s *server) Close() { s.tick.Stop() }

func BadLocal(done chan bool) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	go func() {
		for {
			<-t.C // want "Stop at p.go:29 stops the ticker"
			poll()
		}
	}()
	<-done
}

func loop(c <-chan time.Time) {
	for range c { // want "Stop at p.go:49 stops the ticker"
		poll()
	}
}

func BadParameter(done chan bool) {
	t := time.NewTicker(time.Second)
	go loop(t.C)
	<-done
	t.Stop()
}

func start() *time.Ticker {
	t := time.NewTicker(time.Second)
	go func() {
		for range t.C { // want "Stop at p.go:63 stops the ticker"
			poll()
		}
	}()
	return t
}

func BadResult(done chan bool) {
	defer start().Stop()
	<-done
}

func BadTimer(f func() error) error {
	t := time.NewTimer(time.Second)
	go func() {
		<-t.C // want "Stop at p.go:73 stops the timer"
		poll()
	}()
	if t.Stop() {
		return nil
	}
	return nil
}

// The loop can end after an error, but Close usually runs before that.
type sender struct{ t *time.Ticker }

func (s *sender) run(send func() error) {
	for range s.t.C { // want "Stop at p.go:92 stops the ticker"
		if send() != nil {
			return
		}
	}
}

func (s *sender) Start(send func() error) { go s.run(send) }

func (s *sender) Close() { s.t.Stop() } 

func GoodSelect(done chan bool) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	go func() {
		for {
			select {
			case <-t.C:
				poll()
			case <-done:
				return
			}
		}
	}()
	<-done
}

func GoodSame() {
	t := time.NewTicker(time.Second)
	go func() {
		defer t.Stop()
		for range t.C {
			poll()
		}
	}()
}

func GoodCount() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		n := 0
		for range t.C {
			if n++; n == 3 {
				return
			}
		}
	}()
	wg.Wait()
}

func (s *server) GoodPause(on bool) {
	go func() {
		for range s.paused.C {
			poll()
		}
	}()
	s.paused.Stop()
	if on {
		s.paused.Reset(time.Second)
	}
}

func GoodDrain() {
	t := time.NewTimer(time.Second)
	if !t.Stop() {
		<-t.C
	}
}
`)
}

// TestStoppedTickerInMain checks that a ticker that lives as long as the program is correct.
func TestStoppedTickerInMain(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleGoroutineLeak, `package main

import "time"

func handle(key string, f func()) {}

func main() {
	run := func() {
		t := time.NewTicker(time.Second)
		handle("q", func() { t.Stop() })
		go func() {
			for range t.C {
				println("tick")
			}
		}()
	}
	run()
}
`)
}
