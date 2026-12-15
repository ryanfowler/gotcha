package traps

import "sync"

// A loop starts a goroutine only while a local flag is false, and sets the
// flag in the same branch. The loop starts at most one goroutine.

func onceInLoop(wg *sync.WaitGroup) {
	done := make(chan struct{})
	started := false
	for {
		if !started {
			started = true
			go func() { wg.Wait(); close(done) }()
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

func onceInLoopSetAfter(wg *sync.WaitGroup) {
	done := make(chan struct{})
	started := false
	for {
		if !started {
			go func() { wg.Wait(); close(done) }()
			started = true
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

// A closure that the loop calls sets the flag and starts the goroutine.
func onceInLoopClosure(wg *sync.WaitGroup, tick func() bool) {
	done := make(chan struct{})
	stopping := false
	beginStop := func() {
		stopping = true
		go func() { wg.Wait(); close(done) }()
	}
	for {
		if !stopping && tick() {
			beginStop()
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

func onceInLoopClosureGuard(wg *sync.WaitGroup, tick func() bool) {
	done := make(chan struct{})
	stopping := false
	beginStop := func() {
		stopping = true
		go func() { wg.Wait(); close(done) }()
	}
	for {
		if !stopping {
			if tick() {
				beginStop()
			}
		}
		select {
		case <-done:
			return
		default:
		}
	}
}
