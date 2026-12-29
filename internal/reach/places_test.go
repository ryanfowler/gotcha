package reach

import (
	"strings"
	"testing"
)

// TestPlacesOfCallbacks checks the doubts about the functions that a library runs in a goroutine. The code gives a function to the library
// with a call, with a store, or with a conversion to an interface. A run must get to this place, or the goroutine does not start.
func TestPlacesOfCallbacks(t *testing.T) {
	sum := analyzeSummary(t, map[string]string{
		"github.com/l/queue/queue.go": `package queue

import "time"

type Service interface{ Serve() }

type Supervisor struct{}

func (s *Supervisor) Add(service Service) {
	go func() {
		for {
			service.Serve()
			time.Sleep(time.Second)
		}
	}()
}

func Start(f func()) {
	go func() {
		for {
			f()
			time.Sleep(time.Second)
		}
	}()
}

type Handler interface{ Handle(message string) }

type Conn interface{ Receive() (string, error) }

type Server struct {
	Handler Handler
	Work    func()
	conn    Conn
}

func (s *Server) Run() {
	go func() {
		for {
			s.Work()
			time.Sleep(time.Second)
		}
	}()
	for {
		message, err := s.conn.Receive()
		if err != nil {
			return
		}
		go s.Handler.Handle(message)
	}
}
`,
		"github.com/m/app/app.go": `package app

import "github.com/l/queue"

type job func()

func repeat(turn chan bool, f job) {
	go func() {
		for {
			turn <- true
			f()
			<-turn
		}
	}()
}

type app struct{ n int }

func (a *app) Serve()        { a.n++ }
func (a *app) Handle(string) { a.n++ }
func (a *app) work()         { a.n++ }

// converted has two places for one entry: the conversion of work to job, and the call.
func (a *app) converted(on bool) {
	if on {
		repeat(make(chan bool, 1), a.work)
	}
}

func (a *app) boxed(on bool) {
	if on {
		new(queue.Supervisor).Add(a)
	}
}

func (a *app) stored(s *queue.Server, on bool) {
	if on {
		s.Work = a.work
	}
}

func (a *app) event(s *queue.Server, on bool) {
	if on {
		s.Handler = a
	}
}

func (a *app) always(s *queue.Server) {
	s.Work = a.work
	s.Handler = a
}
`,
	}, "github.com/m/app")
	sum.Examine(nil, nil, func(*Program) {})
	want := map[string]bool{"converted": true, "boxed": true, "stored": true, "event": true, "always": false}
	got := make(map[string]int)
	for _, e := range sum.Entries {
		in := e.In[strings.LastIndex(e.In, ".")+1:]
		got[in]++
		if doubt := e.Doubt != ""; doubt != want[in] {
			t.Errorf("the entry of %s in %s has the doubt %q, want one: %t", e.Func, in, e.Doubt, want[in])
		}
	}
	for in := range want {
		if got[in] == 0 {
			t.Errorf("%s has no entry", in)
		}
	}
}
