package caller

import "races/crosspkg/helper"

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
