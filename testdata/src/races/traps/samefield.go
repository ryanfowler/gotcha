package traps

import "sync"

// The functions are exported: the analysis then assumes that a caller
// holds no lock, and only the locks in the function count.

type oneMutex struct {
	mu sync.Mutex
	n  int
}

func SameFieldOfParameter(p *oneMutex) int {
	go func() {
		p.mu.Lock()
		p.n = 1
		p.mu.Unlock()
	}()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

// An index that is not constant can select any element. Thus two elements
// can be one lock.

func ElementsOfArrayParameter(p *[4]oneMutex, i int) int {
	n := 0
	go func() {
		p[i].mu.Lock()
		n = 1
		p[i].mu.Unlock()
	}()
	p[0].mu.Lock()
	defer p[0].mu.Unlock()
	return n
}

func ElementsOfSliceParameter(s []oneMutex, i int) int {
	n := 0
	go func() {
		s[i].mu.Lock()
		n = 1
		s[i].mu.Unlock()
	}()
	s[0].mu.Lock()
	defer s[0].mu.Unlock()
	return n
}

func TwoElementsOfSliceParameter(s []oneMutex, i, j int) int {
	n := 0
	go func() {
		s[i].mu.Lock()
		n = 1
		s[i].mu.Unlock()
	}()
	s[j].mu.Lock()
	defer s[j].mu.Unlock()
	return n
}

func ElementsOfLocalSlice(i int) int {
	s := []oneMutex{{}, {}}
	n := 0
	go func() {
		s[i].mu.Lock()
		n = 1
		s[i].mu.Unlock()
	}()
	s[0].mu.Lock()
	defer s[0].mu.Unlock()
	return n
}
