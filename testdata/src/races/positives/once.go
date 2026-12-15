package positives

import "sync"

// The flag does not limit the loop to one goroutine.

// The branch sets the flag only on some paths.
func onceSetOnSomePaths(wg *sync.WaitGroup, cond func() bool) {
	done := make(chan struct{})
	started := false
	for {
		if !started {
			go func() { wg.Wait(); close(done) }() // want `done is closed by several goroutines`
			if cond() {
				started = true
			}
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

// The loop resets the flag.
func onceReset(wg *sync.WaitGroup, cond func() bool) {
	done := make(chan struct{})
	started := false
	for {
		if !started {
			started = true
			go func() { wg.Wait(); close(done) }() // want `done is closed by several goroutines`
		}
		if cond() {
			started = false
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

// A closure resets the flag.
func onceResetInClosure(wg *sync.WaitGroup, cond func() bool) {
	done := make(chan struct{})
	stopping := false
	reset := func() { stopping = false }
	for {
		if !stopping {
			stopping = true
			go func() { wg.Wait(); close(done) }() // want `done is closed by several goroutines`
		}
		if cond() {
			reset()
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

// Each pass of the loop makes a new flag.
func onceNewFlagEachPass(wg *sync.WaitGroup, cond func() bool) {
	done := make(chan struct{})
	for {
		var stopping bool
		stop := func() { stopping = true }
		if !stopping {
			stop()
			go func() { wg.Wait(); close(done) }() // want `done is closed by several goroutines`
		}
		if cond() {
			return
		}
	}
}

// The closure sets the flag only on some paths.
func onceClosureSetsSometimes(wg *sync.WaitGroup, cond func() bool) {
	done := make(chan struct{})
	stopping := false
	stop := func() {
		if cond() {
			stopping = true
		}
	}
	for {
		if !stopping {
			stop()
			go func() { wg.Wait(); close(done) }() // want `done is closed by several goroutines`
		}
		select {
		case <-done:
			return
		default:
		}
	}
}
