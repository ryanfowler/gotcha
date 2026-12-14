package positives

import "sync"

// A function returns the same object each time. Two calls name the same
// memory.

type registryT struct {
	mu    sync.Mutex
	count int
}

var theRegistry registryT

func registry() *registryT { return &theRegistry }

func singletonGetter() int {
	go func() { registry().count++ }()
	return registry().count // want `count is read here and written`
}

var sharedStats = &statsT{}

type statsT struct {
	hits int
}

func stats() *statsT { return sharedStats }

func singletonPointer() int {
	go func() { stats().hits++ }()
	return stats().hits // want `hits is read here and written`
}

type serverT struct {
	st *statsT
}

func newServerT() *serverT { return &serverT{st: &statsT{}} }

// stat returns the pointer of a field that never changes.
func (s *serverT) stat() *statsT { return s.st }

func accessorOfField(s *serverT) int {
	go func() { s.stat().hits++ }()
	return s.stat().hits // want `hits is read here and written`
}

// The accessor and the field name the same object.
func accessorAndField(s *serverT) int {
	go func() { s.stat().hits++ }()
	return s.st.hits // want `hits is read here and written`
}
