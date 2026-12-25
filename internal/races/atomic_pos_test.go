package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestMixedAtomicRange has a range loop that copies structs. The load of an element
// has no position of its own.
func TestMixedAtomicRange(t *testing.T) {
	runFiles(t, report.RuleMixedAtomic, map[string]string{
		"p/a.go": `package p

import "sync/atomic"

type Elem struct{ total int64 }

func (e *Elem) Add(n int64) { atomic.AddInt64(&e.total, n) }

func (e Elem) get() int64 { return e.total }

type Histogram [4]Elem

func (h *Histogram) Sum() (n int64) {
	for _, e := range h[:] { // want "is read without sync/atomic"
		n += e.get()
	}
	return n
}
`,
	}, "p")
}

func TestMixedAtomicGlobalsAndInit(t *testing.T) {
	runFiles(t, report.RuleMixedAtomic, map[string]string{
		"p/main.go": `package main

import "sync/atomic"

var count int64

func init() { setup() }

func setup() { count = 1 }

type state int32

var cur state

func setState(s state) { atomic.StoreInt32((*int32)(&cur), int32(s)) }
func getState() state  { return cur } // want "is read without sync/atomic"

type Box struct{ n int64 }

var box Box

func initBox() {
	var b Box
	box = b
}

func init() { initBox() }

func main() {
	count = 2
	go func() {
		atomic.AddInt64(&count, 1)
		atomic.AddInt64(&box.n, 1)
	}()
	count = 3 // want "is written without sync/atomic"
	_ = getState()
	setState(1)
}
`,
	}, "p")
}
