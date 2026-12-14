package callers

import "sync"

type Listener struct{ n int }

func (l *Listener) Serve() {}
func (l *Listener) Close() {}

var listener *Listener

// Each run replaces the listener, also while an old goroutine starts.
func Restart() {
	old := listener
	defer func() {
		if old != nil {
			old.Close()
		}
	}()
	listener = &Listener{}
	go func() {
		listener.Serve() // want `this goroutine reads callers.listener, but Restart replaces it`
	}()
}

type Daemon struct {
	l  *Listener
	mu sync.Mutex
	m  *Listener
}

func (d *Daemon) Restart() {
	if d.l != nil {
		d.l.Close()
	}
	d.l = &Listener{}
	go d.run()
}

func (d *Daemon) run() {
	d.l.Serve() // want `this goroutine reads callers.Daemon.l, but Restart replaces it`
}

// The goroutine gets the value.
func (d *Daemon) RestartWithValue() {
	if d.l != nil {
		d.l.Close()
	}
	l := &Listener{}
	d.l = l
	go func() { l.Serve() }()
}

// Both sides hold the lock.
func (d *Daemon) RestartLocked() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m != nil {
		d.m.Close()
	}
	d.m = &Listener{}
	go func() {
		d.mu.Lock()
		m := d.m
		d.mu.Unlock()
		m.Serve()
	}()
}

var jobs chan int

// The function must run one time only.
func StartJobs() {
	if jobs != nil {
		println("the jobs run already")
	}
	jobs = make(chan int)
	go func() {
		for range jobs {
		}
	}()
}

var probe *Listener

// The goroutine ends before the function does.
func Probe() {
	if probe != nil {
		probe.Close()
	}
	probe = &Listener{}
	done := make(chan bool)
	go func() {
		probe.Serve()
		close(done)
	}()
	<-done
}

type Config struct {
	name string
	n    *int
}

// Start uses the old configuration, but it runs one time only.
type Starter struct{ cfg *Config }

func (s *Starter) Start() {
	c := *s.cfg
	s.cfg = &c
	go func() { println(s.cfg.name) }()
}
