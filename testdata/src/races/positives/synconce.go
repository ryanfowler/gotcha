package positives

import "sync"

// One sync.Once starts both goroutines.
func onceStartsTwo(once *sync.Once, n *int) {
	once.Do(func() {
		go func() { *n = 1 }()
		go func() { *n = 2 }() // want `n is written in the goroutine`
	})
}

// Each iteration has its own sync.Once.
func onceInEachIteration() {
	n := 0
	for range 3 {
		var once sync.Once
		once.Do(func() {
			go func() { n++ }() // want `n is written by several goroutines`
		})
	}
}

type onceWorker struct{ first, second sync.Once }

// Two sync.Once values do not exclude each other.
func onceTwoGuards(w *onceWorker, n *int) {
	w.first.Do(func() { go func() { *n = 1 }() })
	w.second.Do(func() { go func() { *n = 2 }() }) // want `n is written in the goroutine`
}
