package reach

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
)

// TestFirst checks that two requests do not meet at code that only the first run gets to.
func TestFirst(t *testing.T) {
	const code = `package main

import (
	"net/http"
	"sync"
)

type server struct {
	mu   sync.Mutex
	once sync.Once
	done chan struct{}
	set  bool
	n    int
}

func (s *server) change() { s.n++ }

func (s *server) end() { s.change() }

func main() {
	http.HandleFunc("/", (&server{}).serve)
}

func (s *server) serve(http.ResponseWriter, *http.Request) {
`
	const start = `
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return
	}
	s.done = make(chan struct{})
	s.mu.Unlock()
`
	for _, tc := range []struct {
		name, code string
		meet       bool
	}{
		{"each request", "s.change() }", true},
		{"a sync.Once", "s.once.Do(func() { s.change() }) }", false},
		{"a function that a sync.Once calls", "s.once.Do(func() { s.end() }) }", false},
		{"a method that a sync.Once calls", "s.once.Do(s.end) }", false},
		{"a global sync.Once", "once.Do(func() { s.change() }) }\nvar once sync.Once", false},
		{"a sync.Once for each request", "var once sync.Once; once.Do(func() { s.change() }) }", true},
		{"a sync.Once for each element", "onces[0].Do(func() { s.change() }) }\nvar onces []sync.Once", true},
		{"a sync.Once that a request replaces", "s.once.Do(func() { s.change() }); s.once = sync.Once{} }", true},
		{"a goroutine that a sync.Once starts", "s.once.Do(func() { go s.end() }); s.change() }", true},
		{"after a sync.Once", "s.once.Do(func() {}); s.change() }", true},
		{"a field without a value", start + "s.change() }", false},
		{"a flag", "s.mu.Lock(); if s.set { s.mu.Unlock(); return }; s.set = true; s.mu.Unlock(); s.change() }", false},
		{"a different run clears the flag", "s.mu.Lock(); if s.set { s.mu.Unlock(); return }; s.set = true; s.mu.Unlock(); s.change() }\nfunc (s *server) reset() { s.mu.Lock(); s.set = false; s.mu.Unlock() }", true},
		{"a different run clears the field", start + "s.change() }\nfunc (s *server) reset() { s.mu.Lock(); s.done = nil; s.mu.Unlock() }", true},
		{"a different run replaces the object", start + "s.change() }\nfunc (s *server) reset() { *s = server{} }", true},
		{"a check without the lock", "if s.done != nil { return }; s.done = make(chan struct{}); s.change() }", true},
		{"a lock for the check and a lock for the change", "s.mu.Lock(); done := s.done; s.mu.Unlock(); if done != nil { return }; s.mu.Lock(); s.done = make(chan struct{}); s.mu.Unlock(); s.change() }", true},
		{"a change that a condition can prevent", "s.mu.Lock(); if s.done != nil { s.mu.Unlock(); return }; if s.set { s.done = make(chan struct{}) }; s.mu.Unlock(); s.change() }", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Join([]*Summary{analyzeSummary(t, map[string]string{"main/main.go": code + tc.code}, "main")})
			at := claim.Access{Place: claim.Place{Func: "(*main.server).change"}}
			meet := false
			for range p.meetings(at, at) {
				meet = true
			}
			if meet != tc.meet {
				t.Errorf("two requests meet: %v, want %v", meet, tc.meet)
			}
		})
	}
}
