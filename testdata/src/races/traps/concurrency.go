package traps

import "sync"

type shadowInner struct {
	x int
}

func (in *shadowInner) inc() { in.x++ }

type shadowOuter struct {
	shadowInner
	x int // shadows shadowInner.x
}

type shadowRunner interface {
	inc()
}

func promotedWrapperShadowingNoRace() int {
	o := &shadowOuter{}
	var r shadowRunner = o
	go r.inc()
	return o.x
}

func startDeferredWait(p *int) {
	defer func() {
		var wg sync.WaitGroup
		wg.Go(func() { *p = 1 })
		wg.Wait()
	}()
}

func deferredSpawnWaitNoRace() int {
	x := 0
	startDeferredWait(&x)
	return x
}

func startSeparateDeferWGWait(p *int) {
	var wg sync.WaitGroup
	defer wg.Wait()
	defer func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			*p = 1
		}()
	}()
}

func separateDeferWGWaitNoRace() int {
	x := 0
	startSeparateDeferWGWait(&x)
	return x
}

func startSeparateDeferChanWait(p *int) {
	done := make(chan struct{})
	defer func() { <-done }()
	defer func() {
		go func() {
			*p = 1
			close(done)
		}()
	}()
}

func separateDeferChanWaitNoRace() int {
	x := 0
	startSeparateDeferChanWait(&x)
	return x
}
