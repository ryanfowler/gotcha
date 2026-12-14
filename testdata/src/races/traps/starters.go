package traps

import (
	"net/http"
	"sync"
)

// The handlers below are on different ServeMux values, or one request
// runs at a time. No two handlers run at the same time.

type lockedHandler struct {
	mu   sync.Mutex
	next http.Handler
}

func (o *lockedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.next.ServeHTTP(w, r)
}

type counters struct {
	mu sync.Mutex
	n  int
}

func (c *counters) show(mux *http.ServeMux) {
	mux.HandleFunc("/show", func(w http.ResponseWriter, r *http.Request) {
		_ = c.n
	})
}

func (c *counters) set(mux *http.ServeMux) {
	mux.HandleFunc("/set", func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.n++
		c.mu.Unlock()
	})
}

// The caller puts a handler around the ServeMux that takes a lock. The
// two handlers never run at the same time.
func serialized(c *counters) http.Handler {
	mux := http.NewServeMux()
	c.show(mux)
	c.set(mux)
	return &lockedHandler{next: mux}
}

// Each handler has its own ServeMux, and each server has its own lock.
func twoServers(c *counters) (http.Handler, http.Handler) {
	a := http.NewServeMux()
	b := http.NewServeMux()
	c.show(a)
	c.set(b)
	return &lockedHandler{next: a}, &lockedHandler{next: b}
}

// Both handlers take the lock.
func (c *counters) add(mux *http.ServeMux) {
	mux.HandleFunc("/add", func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.n += 2
		c.mu.Unlock()
	})
}

func (c *counters) bothLocked(mux *http.ServeMux) {
	c.set(mux)
	c.add(mux)
}

type twoSites struct {
	a, b *http.ServeMux
	n    int
}

func (t *twoSites) readOn(mux *http.ServeMux) {
	mux.HandleFunc("/read", func(w http.ResponseWriter, r *http.Request) {
		_ = t.n
	})
}

func (t *twoSites) readAlso(mux *http.ServeMux) {
	mux.HandleFunc("/also", func(w http.ResponseWriter, r *http.Request) {
		_ = t.n
	})
}

// The two handlers only read.
func (t *twoSites) readers() {
	t.readOn(t.a)
	t.readAlso(t.a)
}

// registerBoth does not know how its caller serves the ServeMux.
func registerBoth(c *counters, mux *http.ServeMux) {
	c.show(mux)
	c.set(mux)
}

func serializedByCaller(c *counters) http.Handler {
	mux := http.NewServeMux()
	registerBoth(c, mux)
	return &lockedHandler{next: mux}
}

type wrappedSite struct {
	mux *http.ServeMux
	mu  sync.Mutex
	n   int
}

func (s *wrappedSite) registerRead() {
	s.mux.HandleFunc("/r", func(w http.ResponseWriter, r *http.Request) {
		_ = s.n
	})
}

func (s *wrappedSite) registerWrite() {
	s.mux.HandleFunc("/w", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.n++
		s.mu.Unlock()
	})
}

// The ServeMux is in a field, and a handler with a lock is around it.
func serializedField() http.Handler {
	s := &wrappedSite{mux: http.NewServeMux()}
	s.registerRead()
	s.registerWrite()
	return &lockedHandler{next: s.mux}
}
