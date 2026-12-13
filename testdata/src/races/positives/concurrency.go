package positives

import "sync"

type promotedInner struct {
	x int
}

func (in *promotedInner) inc() { in.x++ }

type promotedOuter struct {
	promotedInner
}

type promotedRunner interface {
	inc()
}

func promotedWrapperRace() int {
	o := &promotedOuter{}
	var r promotedRunner = o
	go r.inc()
	return o.x // want `promotedOuter\.promotedInner\.x is read here and written`
}

func startDeferredSpawn(p *int) {
	defer func() {
		go func() { *p = 1 }()
	}()
}

func deferredSpawnCallerRace() int {
	x := 0
	startDeferredSpawn(&x)
	return x // want `x is read here and written`
}

func wgAddInGoroutineRace() {
	var wg sync.WaitGroup
	go func() {
		wg.Add(1)
		defer wg.Done()
	}()
	wg.Wait() // want `wg\.Add is called at .* in the goroutine that starts at .* and wg\.Wait can run here before Add`
}

func wgAddInLoopGoroutineRace() {
	var wg sync.WaitGroup
	for range 3 {
		go func() {
			wg.Add(1)
			defer wg.Done()
		}()
	}
	wg.Wait() // want `wg\.Add is called at .* in the goroutine that starts at .* and wg\.Wait can run here before Add`
}
