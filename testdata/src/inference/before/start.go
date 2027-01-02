package before

import (
	"net/http"
	"sync"
)

// Start reads the field before the only goroutine that writes it starts.
type Work struct {
	mu sync.Mutex
	n  int
}

func (w *Work) Start() int {
	if w.n == 0 {
		return 0
	}
	go w.run()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func (w *Work) run() {
	w.step()
}

func (w *Work) step() {
	w.mu.Lock()
	w.n++
	w.mu.Unlock()
}

// A different function also writes the field.
type Shared struct {
	mu sync.Mutex
	n  int
}

func (w *Shared) Start() int {
	if w.n == 0 { // want `field Shared.n is read before the function locks Shared.mu`
		return 0
	}
	go w.run()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func (w *Shared) run() {
	w.mu.Lock()
	w.n++
	w.mu.Unlock()
}

func (w *Shared) Set(n int) {
	w.mu.Lock()
	w.n = n
	w.mu.Unlock()
}

// The goroutine starts before the read.
type Early struct {
	mu sync.Mutex
	n  int
}

func (w *Early) Start() int {
	go w.run()
	if w.n == 0 { // want `field Early.n is read before the function locks Early.mu`
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func (w *Early) run() {
	w.mu.Lock()
	w.n++
	w.mu.Unlock()
}

// The goroutine of one iteration writes while the next one reads.
type Loop struct {
	mu sync.Mutex
	n  int
}

func (w *Loop) Start() (sum int) {
	for range 3 {
		if w.n == 0 { // want `field Loop.n is read before the function locks Loop.mu`
			return 0
		}
		go w.run()
		w.mu.Lock()
		sum += w.n
		w.mu.Unlock()
	}
	return sum
}

func (w *Loop) run() {
	w.mu.Lock()
	w.n++
	w.mu.Unlock()
}

// The package calls start two times.
type Twice struct {
	mu sync.Mutex
	n  int
}

func (w *Twice) Run() int { return w.start() + w.start() }

func (w *Twice) start() int {
	if w.n == 0 { // want `field Twice.n is read before the function locks Twice.mu`
		return 0
	}
	go w.run()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func (w *Twice) run() {
	w.mu.Lock()
	w.n++
	w.mu.Unlock()
}

// The goroutine of one request writes while another request reads.
type Handler struct {
	mu sync.Mutex
	n  int
}

func (w *Handler) ServeHTTP(http.ResponseWriter, *http.Request) {
	if w.n == 0 { // want `field Handler.n is read before the function locks Handler.mu`
		return
	}
	go w.run()
	w.mu.Lock()
	defer w.mu.Unlock()
	println(w.n)
}

func (w *Handler) run() {
	w.mu.Lock()
	w.n++
	w.mu.Unlock()
}

// Context and Router are like those of a web framework.
type Context struct{}

type Router interface {
	GET(path string, handle func(*Context))
}

// The package gives the method to a router, which can run it many times.
type Given struct {
	mu sync.Mutex
	n  int
}

func (w *Given) Register(r Router) { r.GET("/", w.Handle) }

func (w *Given) Handle(c *Context) {
	if w.n == 0 { // want `field Given.n is read before the function locks Given.mu`
		return
	}
	go w.run()
	w.mu.Lock()
	defer w.mu.Unlock()
	println(w.n)
}

func (w *Given) run() {
	w.mu.Lock()
	w.n++
	w.mu.Unlock()
}

// A function literal for the router calls the method.
type GivenLiteral struct {
	mu sync.Mutex
	n  int
}

func (w *GivenLiteral) Register(r Router) { r.GET("/", func(c *Context) { w.Handle(c) }) }

func (w *GivenLiteral) Handle(c *Context) {
	if w.n == 0 { // want `field GivenLiteral.n is read before the function locks GivenLiteral.mu`
		return
	}
	go w.run()
	w.mu.Lock()
	defer w.mu.Unlock()
	println(w.n)
}

func (w *GivenLiteral) run() {
	w.mu.Lock()
	w.n++
	w.mu.Unlock()
}

// The package does not give the method to other code.
type Exported struct {
	mu sync.Mutex
	n  int
}

func (w *Exported) Handle(c *Context) {
	if w.n == 0 {
		return
	}
	go w.run()
	w.mu.Lock()
	defer w.mu.Unlock()
	println(w.n)
}

func (w *Exported) run() {
	w.mu.Lock()
	w.n++
	w.mu.Unlock()
}
