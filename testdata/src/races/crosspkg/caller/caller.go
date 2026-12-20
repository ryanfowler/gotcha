package caller

import (
	"races/crosspkg/helper"
	"sync/atomic"
)

func CrossPkgAsyncRace() int {
	b := &helper.Box{}
	helper.IncAsync(b)
	return b.N // want `Box\.N is read here and written`
}

func CrossPkgLockedSafe() {
	b := &helper.Box{}
	go helper.IncLocked(b)
	helper.IncLocked(b)
}

func CrossPkgWaitSafe() int {
	n := 0
	done := make(chan struct{})
	helper.WriteAndSignal(&n, done)
	helper.WaitDone(done)
	return n
}

func CrossPkgGoRace() int {
	b := &helper.Box{}
	go helper.IncLocked(b)
	return b.N // want `Box\.N is read here and written`
}

func CrossPkgReturnedObjectRace() int {
	b := helper.StartWorker()
	return b.N // want `Box\.N is read here and written`
}

func CrossPkgPoolRace() int {
	var p helper.Pool
	n := 0
	p.Go(func() { n++ })
	p.Go(func() { n++ }) // want `n is written in the goroutine`
	p.Wait()
	return n
}

func CrossPkgPoolSafe() int {
	var p helper.Pool
	n := 0
	p.Go(func() { n = 1 })
	p.Wait()
	return n
}

func CrossPkgMixedAtomicRace(a *helper.AtomicBox) int64 {
	return a.Count // want `field AtomicBox\.Count is read without sync/atomic, but it is accessed atomically in races/crosspkg/helper`
}

func CrossPkgMixedAtomicSafe(a *helper.AtomicBox) int64 {
	return atomic.LoadInt64(&a.Count)
}

func CrossPkgReverseMixedAtomicRace(p *helper.PlainBox) int64 {
	return atomic.LoadInt64(&p.Count) // want `field PlainBox\.Count is read atomically here, but it is accessed without sync/atomic in races/crosspkg/helper`
}

func CrossPkgPtrConfigCallbackRace() int {
	x := 0
	helper.StartWithConfig(&helper.Config{OnEvent: func() { x = 1 }})
	return x // want `x is read here and written`
}

func CrossPkgValConfigCallbackRace() int {
	x := 0
	helper.StartWithValueConfig(helper.Config{OnEvent: func() { x = 1 }})
	return x // want `x is read here and written`
}

func CrossPkgSyncConfigCallbackSafe() int {
	x := 0
	helper.RunSyncConfig(helper.Config{OnEvent: func() { x = 1 }})
	return x
}

func resetLocalConfig(cfg *helper.Config) {
	cfg.OnEvent = func() {}
}

func CrossPkgConfigResetBeforeStartSafe() int {
	x := 0
	cfg := &helper.Config{OnEvent: func() { x = 1 }}
	resetLocalConfig(cfg)
	helper.StartWithConfig(cfg)
	return x
}

func CrossPkgConfigStoreAfterStartSafe() int {
	x := 0
	cfg := &helper.Config{}
	helper.StartWithConfig(cfg)
	cfg.OnEvent = func() { x = 1 }
	return x
}

func CrossPkgConfigStoreUnreachedBranchSafe(b bool) int {
	x := 0
	cfg := &helper.Config{}
	if b {
		cfg.OnEvent = func() { x = 1 }
		return 0
	}
	helper.StartWithConfig(cfg)
	return x
}

func ringGrowVsCap(r *helper.Ring) int {
	go func() { r.Grow(4) }()
	return r.Cap() // want `r\.buf is read here and written`
}

// Trim does not write on each path, thus the call is no evidence.
func ringTrimVsCap(r *helper.Ring) int {
	go func() { r.Trim() }()
	return r.Cap()
}

// Only one of the calls runs the function that writes l.done and starts the
// goroutine.
func CrossPkgOnceSafe() {
	l := &helper.Lazy{}
	l.Use()
	l.Close()
}
