package reach

import (
	"slices"
	"testing"
)

// TestCallbacksOfLibraries checks the runs of the functions that a package gives to a library of another repository.
func TestCallbacksOfLibraries(t *testing.T) {
	sum := analyzeSummary(t, map[string]string{
		"github.com/l/queue/queue.go": `package queue

import "time"

type Handler interface{ Handle(message string) }

type HandlerFunc func(message string)

func (f HandlerFunc) Handle(message string) { f(message) }

type Conn interface{ Receive() (string, error) }

type Server struct {
	Handler Handler
	Closed  func()
	conn    Conn
}

func (s *Server) Run() {
	defer s.Closed()
	for {
		message, err := s.conn.Receive()
		if err != nil {
			return
		}
		go s.Handler.Handle(message)
	}
}

type Service interface{ Serve() }

type Supervisor struct{}

func (s *Supervisor) Add(service Service) { go service.Serve() }

func Every(f func()) { for { f(); time.Sleep(time.Second) } }

func Do(f func()) { f() }

func Keep(f func()) { kept = f }

var kept func()
`,
		"github.com/m/app/app.go": `package app

import "github.com/l/queue"

type app struct{ n int }

func (a *app) Handle(string)     { a.n++ }
func (a *app) message(string)    { a.n++ }
func (a *app) made() func(string) { return func(string) { a.n++ } }
func (a *app) closed()           { a.n++ }
func (a *app) Serve()            { for range make(chan int) { a.n++ } }
func (a *app) refresh()          { a.n++ }
func (a *app) write()            { a.n++ }

func (a *app) run() {
	s := &queue.Server{Handler: a, Closed: a.closed}
	s.Handler = queue.HandlerFunc(a.message)
	s.Handler = queue.HandlerFunc(a.made())
	new(queue.Supervisor).Add(a)
	go queue.Every(a.refresh)
	queue.Do(a.write)
	queue.Do(func() { a.write() })
	queue.Keep(func() { a.write() })
}
`}, "github.com/m/app")

	var got []string
	for _, e := range sum.Entries {
		kind := "goroutine"
		if e.Event {
			kind = "event"
		}
		got = append(got, kind+" "+shortName(e.Func)+" "+shortName(e.Frame[0].Type))
	}
	for _, c := range sum.Calls {
		if c.Caller != "(*github.com/m/app.app).run" || c.Callee == "" || c.Callee == "github.com/l/queue.Do" {
			continue
		}
		kind := "call"
		switch {
		case c.Async:
			kind = "start"
		case c.Kept:
			kind = "kept"
		}
		got = append(got, kind+" "+shortName(c.Callee))
	}
	slices.Sort(got)
	want := []string{
		"call (*app.app).made",
		"call (*app.app).run$1",
		"call (*app.app).write",
		"call (*queue.Supervisor).Add",
		"call queue.Keep",
		"event (*app.app).Handle app.app",
		"event (*app.app).made$1 app.app",
		"event (*app.app).message app.app",
		"event (queue.HandlerFunc).Handle ", // for each of the two functions
		"event (queue.HandlerFunc).Handle ",
		"goroutine (*app.app).refresh app.app",
		"kept (*app.app).run$2",
		"start (*app.app).Serve",
		"start (*app.app).refresh",
		"start queue.Every",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
