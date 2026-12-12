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
