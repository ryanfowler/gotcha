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

func wgAddBeforeGoSafe() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
	}()
	wg.Wait()
}

func wgAddNestedFanOutSafe() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		wg.Add(1)
		go func() {
			defer wg.Done()
		}()
	}()
	wg.Wait()
}

func wgGoNestedAddSafe() {
	var wg sync.WaitGroup
	wg.Go(func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
		}()
	})
	wg.Wait()
}

func wgAddHandshakeSafe() {
	var wg sync.WaitGroup
	started := make(chan struct{})
	go func() {
		wg.Add(1)
		close(started)
		defer wg.Done()
	}()
	<-started
	wg.Wait()
}

func startWGHelper(wg *sync.WaitGroup) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		wg.Add(1)
		go func() { defer wg.Done() }()
	}()
}

func wgAddInHelperSafe() {
	var wg sync.WaitGroup
	startWGHelper(&wg)
	wg.Wait()
}

func wgGoInHelper(wg *sync.WaitGroup) {
	wg.Go(func() {
		wg.Add(1)
		go func() { defer wg.Done() }()
	})
}

func wgGoHelperSafe() {
	var wg sync.WaitGroup
	wgGoInHelper(&wg)
	wg.Wait()
}

func wgAddAfterGoGatedSafe() {
	var wg sync.WaitGroup
	gate := make(chan struct{})
	go func() {
		<-gate
		wg.Add(1)
		go func() { defer wg.Done() }()
		wg.Done()
	}()
	wg.Add(1)
	close(gate)
	wg.Wait()
}

func wgOtherGoroutineHoldsCountSafe() {
	var wg sync.WaitGroup
	jobs := make(chan int)
	wg.Go(func() {
		for range jobs {
		}
	})
	go func() {
		wg.Add(1)
		jobs <- 1
		close(jobs)
		wg.Done()
	}()
	wg.Wait()
}
