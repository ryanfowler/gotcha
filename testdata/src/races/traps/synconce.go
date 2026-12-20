package traps

import "sync"

type closer interface{ Close() error }

// onceConn stops its provider in a goroutine that a sync.Once guards. Only
// one such goroutine exists, however often and wherever shutdown runs.
type onceConn struct {
	once    sync.Once
	stopped chan struct{}
	proc    closer
	n       int
}

func (c *onceConn) shutdown() {
	c.once.Do(func() {
		go func() {
			_ = c.proc.Close()
			c.n++
			close(c.stopped)
		}()
	})
}

type onceClient struct{ conn *onceConn }

func onceShutdownTwice(c *onceClient) {
	go c.conn.shutdown()
	c.conn.shutdown()
}

func onceShutdownLoop(c *onceClient) {
	for range 3 {
		c.conn.shutdown()
	}
}

func onceShutdownDeferred(c *onceClient) {
	defer c.conn.shutdown()
	c.conn.shutdown()
}

// The second call of setup does not run the function again, so it does not
// write done beside the goroutine of the first call.
type onceLazy struct {
	once sync.Once
	done chan struct{}
}

func (l *onceLazy) setup() {
	l.once.Do(func() {
		l.done = make(chan struct{})
		go func() { defer close(l.done) }()
	})
}

func onceSetupTwice() {
	l := &onceLazy{}
	l.setup()
	l.setup()
	<-l.done
}

// Two functions of one sync.Once: only one of them runs.
func onceEitherFunction(c *onceConn, early bool) {
	if early {
		c.once.Do(func() { go func() { c.n = 1 }() })
	}
	c.once.Do(func() { go func() { c.n = 2 }() })
}

// The package variable guards the start from each caller.
var (
	onceStart sync.Once
	onceCount int
)

func onceStartGlobal() {
	onceStart.Do(func() { go func() { onceCount++ }() })
}

func onceStartGlobalTwice() {
	onceStartGlobal()
	onceStartGlobal()
}
