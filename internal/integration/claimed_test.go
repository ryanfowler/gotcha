package integration

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestTurnFromResult tests accesses that run only if a function told the run that it has its turn.
func TestTurnFromResult(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{
		"gate/gate.go": `package gate

import "errors"

type Gate struct{ c chan bool }

func New() *Gate { return &Gate{make(chan bool, 1)} }

func (g *Gate) Enter() error {
	select {
	case g.c <- true:
		return nil
	default:
		return errors.New("busy")
	}
}

func (g *Gate) Leave() { <-g.c }
`,
		"main.go": `package main

import (
	"errors"
	"net/http"
	"sync"

	"example.com/demo/gate"
)

type buf struct{ n int }

type server struct {
	page *page
	leaf *leaf
	mu                                                          sync.Mutex
	busy, other                                                        bool
	cur, last                                                   *buf
	gate                                                        *gate.Gate
	inError, inState, inGate, inMiddle, refused, looked, two int
	done                                                        chan bool
}

func (s *server) begin() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy {
		return errors.New("busy")
	}
	s.busy = true
	return nil
}

func (s *server) end() { s.mu.Lock(); s.busy = false; s.mu.Unlock() }

func (s *server) start(b *buf) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil {
		return false
	}
	s.cur = b
	return true
}

func (s *server) isFree() bool { s.mu.Lock(); defer s.mu.Unlock(); return !s.busy }

// take gives each object to one caller.
func (s *server) take() *buf { s.mu.Lock(); defer s.mu.Unlock(); b := s.cur; s.cur = &buf{}; return b }

// peek gives one object to all callers.
func (s *server) peek() *buf {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = &buf{}
	}
	return s.last
}

// swap gives each object to one caller if the callers give different objects.
func (s *server) swap(next *page) *page { s.mu.Lock(); defer s.mu.Unlock(); b := s.page; s.page = next; return b }
func (s *server) turn(next *leaf) *leaf { s.mu.Lock(); defer s.mu.Unlock(); b := s.leaf; s.leaf = next; return b }

type (
	page struct{ n int }
	leaf struct{ n int }
)

var shared = &leaf{}

func (s *server) swapsNew(w http.ResponseWriter, r *http.Request)    { s.swap(&page{}).n++ }
func (s *server) swapsShared(w http.ResponseWriter, r *http.Request) { s.turn(shared).n++ }

func (s *server) only(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.begin() != nil {
			return
		}
		defer s.end()
		h(w, r)
	}
}

func (s *server) byError(w http.ResponseWriter, r *http.Request) {
	if err := s.begin(); err != nil {
		return
	}
	defer s.end()
	s.inError++
}

func (s *server) byState(w http.ResponseWriter, r *http.Request) {
	if s.start(&buf{}) {
		s.inState++
	}
}

func (s *server) byGate(w http.ResponseWriter, r *http.Request) {
	if s.gate.Enter() != nil {
		return
	}
	defer s.gate.Leave()
	s.inGate++
}

func (s *server) byMiddle(w http.ResponseWriter, r *http.Request) { s.inMiddle++ }

func (s *server) byRefused(w http.ResponseWriter, r *http.Request) {
	if s.begin() != nil {
		s.refused++
	}
}

func (s *server) byLook(w http.ResponseWriter, r *http.Request) {
	if s.isFree() {
		s.looked++
	}
}

func (s *server) taken(w http.ResponseWriter, r *http.Request)  { s.take().n++ }
func (s *server) peeked(w http.ResponseWriter, r *http.Request) { s.peek().n++ }

func (s *server) second() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.other {
		return errors.New("busy")
	}
	s.other = true
	return nil
}

func (s *server) one(w http.ResponseWriter, r *http.Request) {
	if s.begin() == nil {
		s.two++
	}
}

func (s *server) theOther(w http.ResponseWriter, r *http.Request) {
	if s.second() == nil {
		s.two++
	}
}

func (s *server) work() {
	if s.begin() != nil {
		return
	}
	close(s.done)
}

func main() {
	s := &server{gate: gate.New(), cur: &buf{}, done: make(chan bool), page: &page{}, leaf: &leaf{}}
	for range 3 {
		go func() { s.work() }()
	}
	http.HandleFunc("/error", s.byError)
	http.HandleFunc("/state", s.byState)
	http.HandleFunc("/gate", s.byGate)
	http.HandleFunc("/middle", s.only(s.byMiddle))
	http.HandleFunc("/refused", s.byRefused)
	http.HandleFunc("/look", s.byLook)
	http.HandleFunc("/taken", s.taken)
	http.HandleFunc("/peeked", s.peeked)
	http.HandleFunc("/new", s.swapsNew)
	http.HandleFunc("/shared", s.swapsShared)
	http.HandleFunc("/one", s.one)
	http.HandleFunc("/other", s.theOther)
	http.ListenAndServe(":80", nil)
}
`,
	})
	want := map[string]string{
		"request-race (*server).byState":     report.ConfidenceLikely,
		"request-race (*server).byGate":      report.ConfidenceLikely,
		"request-race (*server).byMiddle":    report.ConfidenceLikely,
		"request-race (*server).byRefused":   report.ConfidenceLikely, // only because of the condition that s is busy
		"goroutine-race main:s.refused":      report.ConfidenceLikely,
		"request-race (*server).byLook":      report.ConfidenceProven,
		"goroutine-race main:s.looked":       report.ConfidenceProven,
		"request-race (*server).peeked":      report.ConfidenceProven,
		"request-race (*server).swapsNew":    report.ConfidenceLikely,
		"request-race (*server).swapsShared": report.ConfidenceProven,
		"goroutine-race main:s.two":          report.ConfidenceLikely, // two different turns: only the values of the two flags are open
		"close-send-race main:s.done":        report.ConfidenceLikely,
	}
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=request-race,goroutine-race,close-send-race", "./...").Findings {
		key := f.Rule + " " + f.Symbol
		if want[key] != f.Confidence {
			t.Errorf("%s is %s, want %q: %s", key, f.Confidence, want[key], f.Assumptions)
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("no finding for %s", key)
	}
}
