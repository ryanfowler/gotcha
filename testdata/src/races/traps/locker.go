package traps

import "sync"

type ownMutex interface {
	Lock()
	Unlock()
}

// Two names can be one lock. The analysis cannot tell two such locks
// apart, so each access below can hold the lock of the other.

type ownPair struct {
	a, b ownMutex
	n    int
}

func sameOwnMutexTwoFields(m ownMutex) int {
	p := &ownPair{a: m, b: m}
	go func() {
		p.a.Lock()
		p.n = 1
		p.a.Unlock()
	}()
	p.b.Lock()
	defer p.b.Unlock()
	return p.n
}

type lockerPair struct {
	a, b sync.Locker
	n    int
}

func sameLockerTwoFields(m sync.Locker) int {
	p := &lockerPair{a: m, b: m}
	go func() {
		p.a.Lock()
		p.n = 1
		p.a.Unlock()
	}()
	p.b.Lock()
	defer p.b.Unlock()
	return p.n
}

type pointerPair struct {
	a, b *sync.Mutex
	n    int
}

func samePointerTwoFields() int {
	m := &sync.Mutex{}
	p := &pointerPair{a: m, b: m}
	go func() {
		p.a.Lock()
		p.n = 1
		p.a.Unlock()
	}()
	p.b.Lock()
	defer p.b.Unlock()
	return p.n
}

var lockerTotal int

func sameMutexTwoParameters(a, b *sync.Mutex) int {
	go func() {
		a.Lock()
		lockerTotal = 1
		a.Unlock()
	}()
	b.Lock()
	defer b.Unlock()
	return lockerTotal
}

func sameMutexTwoFieldsOfParameter(p *pointerPair) int {
	go func() {
		p.a.Lock()
		p.n = 1
		p.a.Unlock()
	}()
	p.b.Lock()
	defer p.b.Unlock()
	return p.n
}
