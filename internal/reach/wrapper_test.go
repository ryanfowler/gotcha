package reach

import (
	"runtime/debug"
	"strings"
	"testing"
)

// TestHandlerInCycle checks that the search for the calls of a handler ends if an object contains itself, and that it still follows
// each path of fields. A search without an end stops at the smaller limit of the stack, before it needs much memory.
func TestHandlerInCycle(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(8 << 20))
	sum := analyzeSummary(t, map[string]string{"p/p.go": `package p

import (
	"net/http"
	"sync"
)

var mu sync.Mutex

type server struct{ http http.Server }

func (s *server) ServeHTTP(http.ResponseWriter, *http.Request) {}

func newServer() *server {
	s := &server{}
	s.http = http.Server{Handler: s}
	return s
}

type node struct {
	handle http.HandlerFunc
	next   *node
}

func locked(http.ResponseWriter, *http.Request) {}
func open(http.ResponseWriter, *http.Request)   {}
func other(http.ResponseWriter, *http.Request)  {}

// The handler is in a list with an unknown length.
func list(w http.ResponseWriter, r *http.Request) {
	n := &node{handle: locked}
	for range 3 {
		n = &node{next: n}
	}
	mu.Lock()
	n.next.next.next.handle(w, r)
	mu.Unlock()
}

// The code stores the handler in the cycle after it reads the field.
func ring(w http.ResponseWriter, r *http.Request) {
	n := &node{}
	n.next = n
	last := n.next.next
	n.handle = open
	mu.Lock()
	last.handle(w, r)
	mu.Unlock()
	last.next.handle(w, r)
}

// No path leads from the call to the handler.
func apart(w http.ResponseWriter, r *http.Request) {
	n := &node{handle: other}
	n = &node{next: n}
	mu.Lock()
	n.handle(w, r)
	mu.Unlock()
}
`}, "p")

	type result struct {
		locked bool
		within string
	}
	got := make(map[string]result)
	for _, e := range sum.Entries {
		var within []string
		for _, c := range e.Within {
			within = append(within, c.Func)
		}
		got[e.Func] = result{e.Locked, strings.Join(within, " ")}
	}
	for fn, want := range map[string]result{
		"(*p.server).ServeHTTP": {},
		"p.locked":              {locked: true},
		"p.open":                {within: "p.ring"},
		"p.other":               {},
	} {
		if entry, ok := got[fn]; !ok || entry != want {
			t.Errorf("%s: got %+v (found: %t), want %+v", fn, entry, ok, want)
		}
	}
}
