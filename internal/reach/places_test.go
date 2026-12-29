package reach

import (
	"strings"
	"testing"
)

// TestPlacesOfCallbacks checks the doubts about the functions that a library runs in a goroutine. The code gives a function to the library
// with a call, with a store, or with a conversion to an interface. A run must get to this place, or the goroutine does not start.
// A conversion alone gives nothing to the library.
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
		"google.golang.org/grpc/grpc.go": `package grpc

type Server struct{}
`,
		"github.com/m/pb/pb.go": `package pb

import "google.golang.org/grpc"

type StoreServer interface{ Get(key string) error }

func RegisterStoreServer(s *grpc.Server, impl StoreServer) {}
`,
		"github.com/m/app/app.go": `package app

import (
	"google.golang.org/grpc"

	"github.com/l/queue"
	"github.com/m/pb"
)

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

// early converts a before the condition, but the call is behind it.
func (a *app) early(on bool) {
	var service queue.Service = a
	if on {
		new(queue.Supervisor).Add(service)
	}
}

func (a *app) earlyWork(on bool) {
	work := job(a.work)
	if on {
		repeat(make(chan bool, 1), work)
	}
}

func (a *app) chosen(s *queue.Server, on bool) {
	var handler queue.Handler
	if on {
		handler = a
	}
	s.Handler = handler
}

func (a *app) captured(on bool) func() {
	var service queue.Service
	service = a
	return func() {
		if on {
			new(queue.Supervisor).Add(service)
		}
	}
}

func (a *app) twice(on bool) {
	var service queue.Service = a
	new(queue.Supervisor).Add(service)
	if on {
		new(queue.Supervisor).Add(service)
	}
}

func (a *app) Get(key string) error { a.n++; return nil }

func (a *app) register(s *grpc.Server) { pb.RegisterStoreServer(s, a) }

func (a *app) registerOn(s *grpc.Server, on bool) {
	var store pb.StoreServer = a
	if on {
		pb.RegisterStoreServer(s, store)
	}
}

func (a *app) always(s *queue.Server) {
	s.Work = a.work
	s.Handler = a
}
`,
	}, "github.com/m/app")
	sum.Examine(nil, nil, func(*Program) {})
	want := map[string]bool{"converted": true, "boxed": true, "stored": true, "event": true, "early": true, "earlyWork": true,
		"chosen": true, "captured": true, "twice": false, "register": false, "registerOn": true, "always": false}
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
