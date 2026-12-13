package traps

import (
	"context"
	"sync"
	"sync/atomic"
)

func localAtomicSyncNoRace() int {
	var ready atomic.Bool
	x := 0
	go func() {
		x = 1
		ready.Store(true)
	}()
	for !ready.Load() {
	}
	return x
}

func localAtomicRelayNoRace() int {
	var a, b atomic.Bool
	x := 0
	go func() {
		x = 1
		a.Store(true)
	}()
	go func() {
		for !a.Load() {
		}
		b.Store(true)
	}()
	for !b.Load() {
	}
	return x
}

type fieldSyncTrap struct {
	wg    sync.WaitGroup
	ready atomic.Bool
	x     int
}

func (o *fieldSyncTrap) fieldWGSyncNoRace() int {
	o.wg.Go(func() {
		o.x = 1
	})
	o.wg.Wait()
	return o.x
}

func (o *fieldSyncTrap) fieldAtomicSyncNoRace() int {
	go func() {
		o.x = 1
		o.ready.Store(true)
	}()
	for !o.ready.Load() {
	}
	return o.x
}

func (o *fieldSyncTrap) fieldAtomicRelayNoRace() int {
	ch := make(chan struct{})
	go func() {
		o.x = 1
		close(ch)
	}()
	go func() {
		<-ch
		o.ready.Store(true)
	}()
	for !o.ready.Load() {
	}
	return o.x
}

var registeredHooks sync.Map

func registerHook(f func()) { registeredHooks.Store("k", f) }

func (o *fieldSyncTrap) nestedClosureAtomicRelayNoRace() int {
	ch := make(chan struct{})
	go func() {
		o.x = 1
		close(ch)
	}()
	registerHook(func() {
		<-ch
		o.ready.Store(true)
	})
	for !o.ready.Load() {
	}
	return o.x
}

func (o *fieldSyncTrap) nestedClosureWGRelayNoRace() int {
	ch := make(chan struct{})
	o.wg.Add(1)
	go func() {
		o.x = 1
		close(ch)
	}()
	registerHook(func() {
		<-ch
		o.wg.Done()
	})
	o.wg.Wait()
	return o.x
}

func ctxErrPollingRelayNoRace() int {
	ctx, cancel := context.WithCancel(context.Background())
	var ready atomic.Bool
	x := 0
	go func() {
		x = 1
		cancel()
	}()
	go func() {
		for ctx.Err() == nil {
		}
		ready.Store(true)
	}()
	for !ready.Load() {
	}
	return x
}
