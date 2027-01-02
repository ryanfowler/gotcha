package callers

import "sync"

// Restart waits for the end of the old goroutine.
type Joined struct {
	mu   sync.Mutex
	done chan struct{}
	l    *Listener
}

func (d *Joined) Restart() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if old := d.l; old != nil {
		old.Close()
		<-d.done
	}
	d.done = make(chan struct{})
	d.l = &Listener{}
	go d.serve()
}

func (d *Joined) serve() {
	defer close(d.done)
	d.l.Serve()
}

// The wait uses a WaitGroup.
type JoinedGroup struct {
	mu sync.Mutex
	wg sync.WaitGroup
	l  *Listener
}

func (d *JoinedGroup) Restart() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if old := d.l; old != nil {
		old.Close()
		d.wg.Wait()
	}
	d.wg.Add(1)
	d.l = &Listener{}
	go d.serve()
}

func (d *JoinedGroup) serve() {
	defer d.wg.Done()
	d.l.Serve()
}

// One way to the new value has no wait.
type JoinedSometimes struct {
	mu   sync.Mutex
	done chan struct{}
	l    *Listener
}

func (d *JoinedSometimes) Restart() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if old := d.l; old != nil {
		old.Close()
		if old.n > 0 {
			<-d.done
		}
	}
	d.done = make(chan struct{})
	d.l = &Listener{}
	go d.serve()
}

func (d *JoinedSometimes) serve() {
	defer close(d.done)
	d.l.Serve() // want `this goroutine reads callers.JoinedSometimes.l, but Restart replaces it`
}

// The wait is for something else.
type JoinedOther struct {
	mu   sync.Mutex
	done chan struct{}
	stop chan struct{}
	l    *Listener
}

func (d *JoinedOther) Restart() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if old := d.l; old != nil {
		old.Close()
		<-d.stop
	}
	d.done = make(chan struct{})
	d.l = &Listener{}
	go d.serve()
}

func (d *JoinedOther) serve() {
	defer close(d.done)
	d.l.Serve() // want `this goroutine reads callers.JoinedOther.l, but Restart replaces it`
}

// The goroutine gives the signal before it reads the field.
type JoinedEarly struct {
	mu   sync.Mutex
	done chan struct{}
	l    *Listener
}

func (d *JoinedEarly) Restart() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if old := d.l; old != nil {
		old.Close()
		<-d.done
	}
	d.done = make(chan struct{})
	d.l = &Listener{}
	go d.serve()
}

func (d *JoinedEarly) serve() {
	close(d.done)
	d.l.Serve() // want `this goroutine reads callers.JoinedEarly.l, but Restart replaces it`
}

// Two calls can wait at the same time.
type JoinedFree struct {
	mu   sync.Mutex
	done chan struct{}
	l    *Listener
}

func (d *JoinedFree) Restart() {
	if old := d.l; old != nil {
		old.Close()
		<-d.done
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.done = make(chan struct{})
	d.l = &Listener{}
	go d.serve()
}

func (d *JoinedFree) serve() {
	defer close(d.done)
	d.l.Serve() // want `this goroutine reads callers.JoinedFree.l, but Restart replaces it`
}

// Stop removes the old value, but the goroutine still runs.
type JoinedCleared struct {
	mu   sync.Mutex
	done chan struct{}
	l    *Listener
}

func (d *JoinedCleared) Restart() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if old := d.l; old != nil {
		old.Close()
		<-d.done
	}
	d.done = make(chan struct{})
	d.l = &Listener{}
	go d.serve()
}

func (d *JoinedCleared) serve() {
	defer close(d.done)
	d.l.Serve() // want `this goroutine reads callers.JoinedCleared.l, but Restart replaces it`
}

func (d *JoinedCleared) Stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.l.Close()
	d.l = nil
}

// The goroutine is a function literal.
type JoinedLiteral struct {
	mu   sync.Mutex
	done chan struct{}
	l    *Listener
}

func (d *JoinedLiteral) Restart() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if old := d.l; old != nil {
		old.Close()
		<-d.done
	}
	d.done = make(chan struct{})
	d.l = &Listener{}
	go func() {
		defer close(d.done)
		d.l.Serve()
	}()
}

// The starter releases the lock after the wait. A second call can then replace the data first.
type JoinedReleased struct {
	mu   sync.Mutex
	done chan struct{}
	l    *Listener
}

func (d *JoinedReleased) Restart() {
	d.mu.Lock()
	if old := d.l; old != nil {
		old.Close()
		<-d.done
		d.mu.Unlock()
		d.mu.Lock()
	}
	d.done = make(chan struct{})
	d.l = &Listener{}
	go d.serve()
	d.mu.Unlock()
}

func (d *JoinedReleased) serve() {
	defer close(d.done)
	d.l.Serve() // want `this goroutine reads callers.JoinedReleased.l, but Restart replaces it`
}

// The starter waits without the lock.
type JoinedUnlocked struct {
	mu   sync.Mutex
	done chan struct{}
	l    *Listener
}

func (d *JoinedUnlocked) Restart() {
	d.mu.Lock()
	if old := d.l; old != nil {
		old.Close()
		d.mu.Unlock()
		<-d.done
		d.mu.Lock()
	}
	d.done = make(chan struct{})
	d.l = &Listener{}
	go d.serve()
	d.mu.Unlock()
}

func (d *JoinedUnlocked) serve() {
	defer close(d.done)
	d.l.Serve() // want `this goroutine reads callers.JoinedUnlocked.l, but Restart replaces it`
}

// The starter reads the old value before it takes the lock.
type JoinedStale struct {
	mu   sync.Mutex
	done chan struct{}
	l    *Listener
}

func (d *JoinedStale) Restart() {
	old := d.l
	d.mu.Lock()
	if old != nil {
		old.Close()
		<-d.done
	}
	d.done = make(chan struct{})
	d.l = &Listener{}
	go d.serve()
	d.mu.Unlock()
}

func (d *JoinedStale) serve() {
	defer close(d.done)
	d.l.Serve() // want `this goroutine reads callers.JoinedStale.l, but Restart replaces it`
}

// Only a way that does not replace the data releases the lock.
type JoinedFailure struct {
	mu   sync.Mutex
	done chan struct{}
	l    *Listener
}

func (d *JoinedFailure) Restart() {
	d.mu.Lock()
	if old := d.l; old != nil {
		old.Close()
		<-d.done
		if old.n > 0 {
			d.mu.Unlock()
			return
		}
	}
	d.done = make(chan struct{})
	d.l = &Listener{}
	go d.serve()
	d.mu.Unlock()
}

func (d *JoinedFailure) serve() {
	defer close(d.done)
	d.l.Serve()
}
