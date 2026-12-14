package traps

import "sync"

// The accesses below do not run on each path. No call is evidence.

type lazyBuf struct {
	mu   sync.Mutex
	buf  []byte
	done bool
	n    int
}

// fill writes b.buf in one branch only.
func (b *lazyBuf) fill(n int) {
	if b.done {
		return
	}
	if n > 0 {
		b.buf = make([]byte, n)
	}
}

func oneBranchWrites(b *lazyBuf) int {
	go func() { b.fill(8) }()
	return len(b.buf)
}

// tryFill writes b.buf if it returns true.
func (b *lazyBuf) tryFill(n int) bool {
	if b.done {
		return false
	}
	b.buf = make([]byte, n)
	return true
}

// The slow path does not write, thus the call can leave b.buf alone.
func fastPathOnly(b *lazyBuf) int {
	go func() {
		if !b.tryFill(8) {
			b.n++
		}
	}()
	return len(b.buf)
}

// mixed branches on a value that is not always the result of tryFill.
func (b *lazyBuf) mixed(n int) {
	ok := b.tryFill(n)
	if !ok {
		ok = b.n > 0
	}
	if !ok {
		b.buf = nil
	}
}

// The branch does not tell what the call of tryFill did.
func resultMixedWithState(b *lazyBuf) int {
	go func() { b.mixed(8) }()
	return len(b.buf)
}

// twice calls tryFill two times and branches on the first result.
func (b *lazyBuf) twice(n int) {
	first := b.tryFill(n)
	b.done = true
	second := b.tryFill(n)
	if !first && second {
		b.buf = nil
	}
}

func resultOfEarlierCall(b *lazyBuf) int {
	go func() { b.twice(8) }()
	return len(b.buf)
}

// lockedOrNot writes b.n in both branches, but one branch holds the lock.
func (b *lazyBuf) lockedOrNot(fast bool) {
	if !fast {
		b.n++
	} else {
		b.mu.Lock()
		b.n++
		b.mu.Unlock()
	}
}

// The reader holds the lock. If the writer always takes the locked
// branch, there is no race.
func oneBranchLocks(b *lazyBuf) int {
	go func() { b.lockedOrNot(true) }()
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.n
}

// recovered returns without the write when the check panics.
func (b *lazyBuf) recovered(n int) {
	defer func() { _ = recover() }()
	if n < 0 {
		panic("negative")
	}
	b.n = n
}

func recoverSkipsWrite(b *lazyBuf) int {
	go func() { b.recovered(-1) }()
	return b.n
}

// loopWrites writes b.buf only if the loop runs.
func (b *lazyBuf) loopWrites(items []int) {
	for range items {
		if b.done {
			b.buf = nil
		} else {
			b.buf = b.buf[:0]
		}
	}
}

func loopCanSkip(b *lazyBuf) int {
	go func() { b.loopWrites(nil) }()
	return len(b.buf)
}

// condDefer writes b.n at the end only if the defer statement ran.
func (b *lazyBuf) condDefer(on bool) {
	if on {
		defer func() { b.n = 1 }()
	}
	if b.done {
		return
	}
}

func deferCanSkip(b *lazyBuf) int {
	go func() { b.condDefer(false) }()
	return b.n
}

// setN panics for a bad value before it writes.
func (b *lazyBuf) setN(n int) {
	if n < 0 {
		panic("negative")
	}
	if b.done {
		b.n = n
	} else {
		b.n = -n
	}
}

// The caller recovers the panic. The goroutine never writes b.n.
func callerRecovers(b *lazyBuf) int {
	go func() {
		defer func() { _ = recover() }()
		b.setN(-1)
	}()
	return b.n
}
