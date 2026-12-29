package races_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestNeverSetChannel has programs with an access after an operation on a channel. If no code sets the channel, the operation never ends, and
// the access never runs.
func TestNeverSetChannel(t *testing.T) {
	t.Parallel()
	runConfig(t, map[string]string{
		"never/never.go": `package never

import (
	"net/http"
	"time"
)

type server struct {
	http   *http.Server
	stop   chan struct{} // no code makes it
	closed chan struct{}
	quit   chan struct{}
	hook   chan struct{}
	ticks  <-chan time.Time
	Done   chan struct{}
}

var stopAll, startAll chan struct{}

func init() { startAll = make(chan struct{}) }

func newServer() *server { return &server{closed: make(chan struct{})} }

func setHook(s *server) { set(&s.hook) }

func set(ch *chan struct{}) { *ch = make(chan struct{}) }

func (s *server) closeAll() { close(s.closed); close(s.hook); close(s.quit); close(startAll) }

func (s *server) serve() {
	s.http = &http.Server{Addr: ":80"} // want "s.http is written in the goroutine .* and read in the goroutine"
	println(s.http.ListenAndServe())
}

func Field() {
	s := newServer()
	go s.serve()
	<-s.stop
	println(s.http.Addr)
}

func Variable() {
	s := newServer()
	go s.serve()
	<-stopAll
	println(s.http.Addr)
}

func Send() {
	s := newServer()
	go s.serve()
	s.stop <- struct{}{}
	println(s.http.Addr)
}

func Range() {
	s := newServer()
	go s.serve()
	for range s.ticks {
	}
	println(s.http.Addr)
}

func InGoroutine() {
	s := newServer()
	go func() {
		<-s.stop
		s.http = nil
	}()
	println(s.http.Addr)
}

func Started() {
	s := newServer()
	<-s.stop
	go s.serve()
	println(s.http.Addr)
}

func SetInConstructor() {
	s := newServer()
	go s.serve()
	<-s.closed
	println(s.http.Addr) // want "http is read here and written"
}

func SetVariable() {
	s := newServer()
	go s.serve()
	<-startAll
	println(s.http.Addr) // want "http is read here and written"
}

func SetThroughPointer() {
	s := newServer()
	setHook(s)
	go s.serve()
	<-s.hook
	println(s.http.Addr) // want "http is read here and written"
}

func Sometimes(wait bool) {
	s := newServer()
	go s.serve()
	if wait {
		<-s.stop
	}
	println(s.http.Addr) // want "http is read here and written"
}

func OtherCase() {
	s := newServer()
	go s.serve()
	select {
	case <-s.stop:
	case <-time.After(time.Second):
	}
	println(s.http.Addr) // want "http is read here and written"
}

func Before() {
	s := newServer()
	go s.serve()
	println(s.http.Addr) // want "http is read here and written"
	<-s.stop
}

// The deferred call runs if the operation before the wait panics.
func Deferred(work func()) {
	s := newServer()
	go s.serve()
	defer func() { println(s.http.Addr) }() // want "http is read here and written"
	work()
	<-s.stop
}

// Server has a channel that the code of a different package can set.
type Server struct {
	Addr string
	Stop chan struct{}
}

func (s *Server) Serve() {
	go func() { s.Addr = ":80"; println(http.ListenAndServe(s.Addr, nil)) }()
	<-s.Stop
	println(s.Addr) // want "s.Addr is read here and written"
}

type options struct{ stop chan struct{} }

type worker struct{ stop chan struct{} }

// The conversion sets the field.
func Converted(o options) {
	w := worker(o)
	addr := ""
	go func() { addr = ":80"; println(http.ListenAndServe(addr, nil)) }()
	<-w.stop
	println(addr) // want "addr is read here and written"
}

// Shutdown reads the field at the same time as the other goroutine sets it. The read after the wait never runs.
func Shutdown(end <-chan struct{}) {
	s := newServer()
	go func() {
		<-end
		println(s.http.Addr)
		s.stop <- struct{}{}
	}()
	go s.serve()
	<-s.stop
	println(s.http.Addr)
}
`,
	}, races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true, report.RuleUnrelatedWait: true}}, "never")
}
