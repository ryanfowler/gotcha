package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestDoubledValues has functions that use each value two times for the next one. Each test is for one search.
func TestDoubledValues(t *testing.T) {
	t.Parallel()
	for name, code := range map[string]string{
		"condition of a timer function": `
import "time"

type S struct{ t *time.Timer }

func (s *S) run(n int) {
	n += n // 30 times
	if n == 7 {
		s.t.Reset(time.Second)
	}
}

func New(n int) *S {
	s := &S{}
	s.t = time.AfterFunc(time.Second, func() { s.run(n) }) // want "s.t is written here after the timer starts"
	return s
}`,
		"condition of the next start": `
import "time"

func run(int) error { return nil }

func Safe(stop chan struct{}) {
	var n int
	ended := make(chan error)
	start := func() {
		n++
		go func() { ended <- run(n) }()
	}
	start()
	var retry <-chan time.Time
	for i := 0; ; i++ {
		m := i
		m += m // 30 times
		select {
		case <-ended:
			retry = time.After(time.Second)
		case <-retry:
			if m != 7 {
				start()
			}
		case <-stop:
			return
		}
	}
}`,
		"append of a list to itself": `
func Add() {
	var array [8]int
	s := array[:0]
	s = append(s, s...) // 30 times
	list := s
	go func() { _ = append(list, 1) }()
	_ = append(list, 2) // want "is written here and written"
}`,
		"condition before the start": `
import "os"

type T struct{ n int }

func (t *T) count() {
	x := 0
	n := t.n
	n += n // 30 times
	if n > 5 {
		println(n)
	}
	go func() { x++ }()
	if t.n > 6 {
		println(2)
	}
	if t.n > 8 {
		x++ // want "x is written here"
	}
}

func Count() {
	t := &T{}
	t.n = len(os.Args)
	t.count()
}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runFiles(t, report.RuleGoroutineRace, map[string]string{"p/p.go": analyzertest.RepeatLines("package p\n" + code + "\n")}, "p")
		})
	}
}
