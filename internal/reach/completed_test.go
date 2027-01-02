package reach

import (
	"slices"
	"testing"
)

// TestClosedChannels checks that a write has no race with itself if its function closes a channel that no code renews. One such channel is
// sufficient, because the second close of it panics.
func TestClosedChannels(t *testing.T) {
	t.Parallel()
	const done, tick = "s.done = make(chan int); ", "s.tick = make(chan int); "
	for _, tc := range []struct {
		name, closes, renews string
		want                 bool
	}{
		{"no channel", "", "", true},
		{"one channel", "close(s.done)", "", false},
		{"one new channel", "close(s.done)", done, true},
		{"two channels", "close(s.done); close(s.tick)", "", false},
		{"only the first one is new", "close(s.done); close(s.tick)", done, false},
		{"only the last one is new", "close(s.done); close(s.tick)", tick, false},
		{"two new channels", "close(s.done); close(s.tick)", done + tick, true},
		{"a helper closes one", "s.end(); close(s.tick)", tick, false},
		{"a helper closes one, and both are new", "s.end(); close(s.tick)", done + tick, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sum := analyzeSummary(t, map[string]string{"main/main.go": `package main

import (
	"net/http"
	"sync"
)

type server struct {
	mu         sync.Mutex
	done, tick chan int
	n          int
}

func (s *server) end() { close(s.done) }

func (s *server) stop(http.ResponseWriter, *http.Request) { s.mu.Lock(); ` + tc.closes + `; s.mu.Unlock(); s.n++ }

func (s *server) renew(http.ResponseWriter, *http.Request) { s.mu.Lock(); ` + tc.renews + `; s.mu.Unlock() }

func main() {
	s := &server{done: make(chan int), tick: make(chan int)}
	http.HandleFunc("/stop", s.stop)
	http.HandleFunc("/renew", s.renew)
}
`}, "main")
			got := slices.ContainsFunc(sum.Data, func(d datum) bool {
				return d.Name == "main.server.n" && slices.ContainsFunc(d.Uses, func(u use) bool { return u.Write })
			})
			if got != tc.want {
				t.Errorf("the write can have a race: %v, want %v", got, tc.want)
			}
		})
	}
}
