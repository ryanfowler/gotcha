package callbacks

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// runsOf returns the runs of the slots and of the parameters of the package p that code declares, without the names of the
// package. exports tells whether the package has a fact.
func runsOf(t *testing.T, code string, exports bool) map[string]string {
	t.Helper()
	header := "package p\n"
	if exports {
		header = "package p // want package:`.`\n"
	}
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": header + code})
	out := make(map[string]string)
	for _, res := range analyzertest.Run(t, dir, Analyzer, "p") {
		runs := res.Result.(*Runs)
		for slot, run := range runs.slots {
			out[strings.TrimPrefix(slot, "p.")] = describe(run)
		}
		for _, param := range runs.ownParams() {
			out[strings.ReplaceAll(param.Func, "p.", "")] = describe(param.Run)
		}
	}
	return out
}

func describe(run facts.CallbackRun) string {
	var words []string
	for i, word := range []string{"", "goroutine", "again", "events", "locked"} {
		if word != "" && run.Has(1<<i) {
			words = append(words, word)
		}
	}
	return strings.Join(words, " ")
}

func TestRuns(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		want       map[string]string
	}{
		{"parameters", `
import ("sync"; "time"; "sort"; "context")

var mu sync.Mutex

func Do(f func())       { f() }
func Twice(f func())    { Do(f); Do(func() { f() }) }
func Locked(f func())   { mu.Lock(); defer mu.Unlock(); f() }
func Unlocked(f func()) { mu.Lock(); mu.Unlock(); f() }
func Go(f func())       { go f() }
func Later(f func())    { time.AfterFunc(time.Second, f) }
func Both(f func())     { f(); go f() }
func Joined(f func())   { var wg sync.WaitGroup; wg.Add(1); go func() { defer wg.Done(); f() }(); wg.Wait() }
func Until(f func(), stop chan bool) { for { f(); select { case <-stop: return; case <-time.After(time.Second): } } }
func GoUntil(f func(), stop chan bool) { go Until(f, stop) }
func Workers(f func())  { for range 4 { go f() } }
func Keep(f func())     { kept = append(kept, f) }
func Order(f func(a, b int) bool, x []int) { sort.Slice(x, f) }
func Default(f func())  { if f == nil { f = nothing }; f() }
func Context(ctx context.Context, f func(context.Context)) { f(ctx) }
func hidden(f func())   { f() }

func nothing() {}
var kept []func()
`, map[string]string{
			"Do": "", "Twice": "", "Locked": "locked", "Unlocked": "", "Go": "goroutine", "Later": "goroutine", "Until": "again",
			"GoUntil": "goroutine again", "Workers": "goroutine", "Order": "", "Default": "", "Context": "",
		}},
		{"a server with a table", `
import ("net"; "strings"; "sync")

type Msg struct{ name string }

type Handler interface{ Serve(m *Msg) }

type HandlerFunc func(m *Msg)

func (f HandlerFunc) Serve(m *Msg) { f(m) }

type Mux struct { mu sync.RWMutex; z map[string]Handler }

func (mux *Mux) match(name string) Handler {
	mux.mu.RLock()
	defer mux.mu.RUnlock()
	if mux.z == nil {
		return nil
	}
	var handler Handler
	for off, end := 0, false; !end; off, end = next(name, off) {
		if h, ok := mux.z[name[off:]]; ok {
			if name != "x" {
				return h
			}
			handler = h
		}
	}
	return handler
}

func next(name string, off int) (int, bool) { i := strings.Index(name[off:], "."); return off + i + 1, i < 0 }

func (mux *Mux) Handle(name string, h Handler) { mux.mu.Lock(); mux.z[name] = h; mux.mu.Unlock() }

func (mux *Mux) HandleFunc(name string, f func(*Msg)) { mux.Handle(name, HandlerFunc(f)) }

func (mux *Mux) Serve(m *Msg) {
	var h Handler
	if m.name != "" {
		h = mux.match(m.name)
	}
	if h != nil {
		h.Serve(m)
	}
}

type Server struct {
	Handler Handler
	Ready   func()
	Seen    func(net.Addr)
}

func (s *Server) Run(conn net.PacketConn) error {
	s.Ready()
	for {
		buf := make([]byte, 512)
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		go s.serve(buf[:n], addr)
	}
}

func (s *Server) serve(m []byte, addr net.Addr) {
	s.Seen(addr)
	s.Handler.Serve(&Msg{string(m)})
}
`, map[string]string{
			"Handler.Serve": "goroutine again events", "HandlerFunc": "goroutine again events", "(*Mux).HandleFunc": "goroutine again events",
			"Server.Seen": "goroutine again events",
		}},
		{"a session for each connection", `
import "net"

type Session interface{ Data(b []byte) }
type Backend interface{ NewSession() Session }

type conn struct { session Session; server *Server }

type Server struct { backend Backend; open map[string]Session; Hook func() }

func (s *Server) Start(l net.Listener) { go s.Run(l) }

func (s *Server) Run(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		session := s.backend.NewSession()
		s.open[c.RemoteAddr().String()] = session
		go s.handle(&conn{session, s}, c.RemoteAddr().String())
	}
}

func (s *Server) handle(c *conn, name string) {
	s.Hook()
	c.session.Data(nil)
	s.open[name].Data(nil)
}
`, map[string]string{"Server.Hook": "goroutine again events", "Backend.NewSession": "goroutine again"}},
		{"one goroutine", `
import "sync"

type Task func()

type Pool struct { mu sync.Mutex; tasks chan Task; OnIdle func(); OnStop func(); OnError func() }

func (p *Pool) Start() { go p.run() }

func (p *Pool) run() {
	for task := range p.tasks {
		task()
		p.mu.Lock()
		p.OnIdle()
		p.mu.Unlock()
		p.OnError()
	}
	p.OnStop()
}

func (p *Pool) Fail() { p.OnError() }
`, map[string]string{"Task": "goroutine again", "Pool.OnIdle": "goroutine again locked", "Pool.OnStop": "goroutine"}},
		{"services", `
import "context"

type Service interface{ Serve(ctx context.Context) error }

type Named interface{ Service; String() string }

type Supervisor struct { cancel map[string]func() }

func (s *Supervisor) Add(name string, service Service) {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel[name] = cancel
	go func() {
		defer cancel()
		service.Serve(ctx)
	}()
}

type service struct { run func(context.Context) error }

func (s *service) Serve(ctx context.Context) error { return s.run(ctx) }
func (s *service) String() string                 { return "" }

func AsService(run func(context.Context) error) Named { return &service{run} }
`, map[string]string{"Service.Serve": "goroutine", "service.run": "goroutine", "AsService": "goroutine"}},
		{"one connection at a time", `
import "net"

type Server struct { token chan bool; Handler func(net.Conn) }

func (s *Server) Run(l net.Listener) {
	one := make(chan bool, 1)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		one <- true
		go func() { s.Handler(c); <-one }()
	}
}
`, map[string]string{"Server.Handler": "goroutine again"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runsOf(t, tc.code, len(tc.want) > 0)
			if !maps.Equal(got, tc.want) {
				for _, name := range slices.Sorted(maps.Keys(got)) {
					t.Logf("%s: %q", name, got[name])
				}
				t.Errorf("got %v\nwant %v", got, tc.want)
			}
		})
	}
}
