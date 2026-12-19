package helper

import (
	"sync"
	"sync/atomic"
)

type Box struct {
	Mu sync.Mutex
	N  int
}

func IncAsync(b *Box) {
	go func() {
		b.N++
	}()
}

func IncLocked(b *Box) {
	b.Mu.Lock()
	b.N++
	b.Mu.Unlock()
}

func WriteAndSignal(p *int, done chan struct{}) {
	go func() {
		*p = 1
		close(done)
	}()
}

func WaitDone(done chan struct{}) {
	<-done
}

func StartWorker() *Box {
	b := &Box{}
	go func() {
		b.N++
	}()
	return b
}

type Pool struct {
	wg sync.WaitGroup
}

func (p *Pool) Go(f func()) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		f()
	}()
}

func (p *Pool) Wait() {
	p.wg.Wait()
}

type AtomicBox struct {
	Count int64
}

func (a *AtomicBox) Inc() {
	atomic.AddInt64(&a.Count, 1)
}

type PlainBox struct {
	Count int64
}

func (p *PlainBox) IncPlain() {
	p.Count++
}

type Config struct {
	OnEvent func()
}

func StartWithConfig(cfg *Config) {
	go cfg.OnEvent()
}

func StartWithValueConfig(cfg Config) {
	go cfg.OnEvent()
}

func RunSyncConfig(cfg Config) {
	cfg.OnEvent()
}

// Ring grows in a fast path or in a slow path.
type Ring struct {
	buf []int
	n   int
}

func (r *Ring) tryGrow(n int) bool {
	if n <= cap(r.buf)-len(r.buf) {
		r.buf = r.buf[:len(r.buf)+n]
		return true
	}
	return false
}

// Grow writes r.buf on each path.
func (r *Ring) Grow(n int) {
	if !r.tryGrow(n) {
		r.buf = append(r.buf, make([]int, n)...)
	}
}

// Trim writes r.buf only if the ring holds items.
func (r *Ring) Trim() {
	if r.n > 0 {
		r.buf = r.buf[:r.n]
	}
}

// Cap reads r.buf.
func (r *Ring) Cap() int { return cap(r.buf) }

// Lazy starts its worker one time, from the method that runs first.
type Lazy struct {
	once sync.Once
	done chan struct{}
}

func (l *Lazy) start() {
	l.once.Do(func() {
		l.done = make(chan struct{})
		go func() { defer close(l.done) }()
	})
}

func (l *Lazy) Use()   { l.start() }
func (l *Lazy) Close() { l.start(); <-l.done }
