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
	for i, word := range []string{"", "goroutine", "again", "events", "locked", "turn"} {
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
`, map[string]string{"Server.Hook": "goroutine again events", "Backend.NewSession": "goroutine again turn"}},
		{"sessions in a package variable", `
import "net"

type Session interface{ Data(b []byte) }

var open = map[string]Session{}
var last Session

func Run(l net.Listener, makes func() Session) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		id := c.RemoteAddr().String()
		open[id] = makes()
		go handle(id)
	}
}

func handle(id string) { open[id].Data(nil) }
`, map[string]string{"Run": "again"}},
		{"a field that a later function changes", `
import "net"

type Hook interface{ Run() }

type Server struct { hook Hook; makes func() Hook }

func (s *Server) Run(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) { s.use(s.hook); s.next() }
func (s *Server) use(h Hook)        { h.Run() }
func (s *Server) next()             { s.hook = s.makes() }
`, map[string]string{"Server.makes": "goroutine again events"}},
		{"a semaphore in a field", `
import "net"

type Server struct { one, many chan bool; Handler, Limited func(net.Conn) }

func New() *Server { return &Server{one: make(chan bool, 1), many: make(chan bool, 8)} }

func (s *Server) Run(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.one <- true
		go func() { s.Handler(c); <-s.one }()
	}
}

func (s *Server) RunLimited(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.many <- true
		go func() { s.Limited(c); <-s.many }()
	}
}
`, map[string]string{"Server.Handler": "goroutine again turn", "Server.Limited": "goroutine again events"}},
		{"other semaphores", `
import (
	"net"
	"sync/atomic"
)

type Server struct {
	one                        chan bool
	busy                       atomic.Bool
	Sized, Helper, Inner, Flag func(net.Conn)
}

func New(limit int) *Server { return &Server{one: make(chan bool, limit)} }

func (s *Server) take() { s.one <- true }

func (s *Server) Run(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.one <- true
		go func() { s.Sized(c); <-s.one }()
	}
}

func (s *Server) RunHelper(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.take()
		go func() { s.Helper(c); <-s.one }()
	}
}

func (s *Server) RunInner(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() { s.one <- true; s.Inner(c); <-s.one }()
		go s.flag(c)
	}
}

func (s *Server) flag(c net.Conn) {
	if s.busy.CompareAndSwap(false, true) {
		s.Flag(c)
		s.busy.Store(false)
	}
}
`, map[string]string{
			"Server.Sized": "goroutine again turn", "Server.Helper": "goroutine again turn",
			"Server.Inner": "goroutine again events turn", "Server.Flag": "goroutine again events turn",
		}},
		{"sessions that other functions keep", `
import "net"

type Session interface{ Data(b []byte) }

type Server struct {
	open     map[string]Session
	list     [8]Session
	last     Session
	makes    func() Session
	Handlers map[string]Handler
}

type Handler interface{ Serve(net.Conn) }

func (s *Server) Handle(name string, h Handler) { s.Handlers[name] = h }

func (s *Server) Run(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		id := c.RemoteAddr().String()
		keep(s.open, id, s.makes())
		go s.handle(id, c)
	}
}

func keep(open map[string]Session, id string, session Session) { open[id] = session }

func (s *Server) handle(id string, c net.Conn) {
	s.open[id].Data(nil)
	s.Handlers[id].Serve(c)
}
`, map[string]string{"Handler.Serve": "goroutine again events"}},
		{"sessions with a different way to the goroutine", `
import "net"

type Channel interface{ ByChannel() }

type Value interface{ ByInterface() }

type Method interface{ ByMethod() }

type keeper struct{ open map[string]Value }

func (k *keeper) Put(id string, session Value) { k.open[id] = session }

type Server struct {
	sent    chan Channel
	keeper  *keeper
	save    func(id string, session Method)
	methods map[string]Method
	channel func() Channel
	value   func() Value
	method  func() Method
}

func New() *Server {
	s := &Server{sent: make(chan Channel, 10)}
	s.save = s.keep
	return s
}

func (s *Server) keep(id string, session Method) { s.methods[id] = session }

func (s *Server) RunChannel(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.sent <- s.channel()
		go func() { (<-s.sent).ByChannel(); c.Close() }()
	}
}

func (s *Server) RunInterface(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		type putter interface{ Put(string, Value) }
		var p putter = s.keeper
		id := c.RemoteAddr().String()
		p.Put(id, s.value())
		go func() { s.keeper.open[id].ByInterface() }()
	}
}

func (s *Server) RunMethod(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		id := c.RemoteAddr().String()
		s.save(id, s.method())
		go func() { s.methods[id].ByMethod() }()
	}
}
`, map[string]string{}},
		{"flags for one goroutine", `
import (
	"net"
	"sync"
	"sync/atomic"
)

type Server struct {
	mu                         sync.Mutex
	one                        chan bool
	busy                       atomic.Bool
	active                     atomic.Int32
	down                       atomic.Bool
	locked                     bool
	Swap, Add, Mutex, Deep, Down func(net.Conn)
}

func (s *Server) Shutdown() { s.down.Store(true) }

func (s *Server) a() { s.b() }
func (s *Server) b() { s.c() }
func (s *Server) c() { s.d() }
func (s *Server) d() { s.one <- true }

func (s *Server) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked {
		return false
	}
	s.locked = true
	return true
}

func (s *Server) Run(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			if s.busy.Swap(true) {
				return
			}
			s.Swap(c)
			s.busy.Store(false)
		}()
		go func() {
			if s.active.Add(1) == 1 {
				s.Add(c)
			}
			s.active.Add(-1)
		}()
		go func() {
			if s.begin() {
				s.Mutex(c)
				s.locked = false
			}
		}()
		go func() { s.a(); s.Deep(c); <-s.one }()
		go func() {
			if !s.down.Load() {
				s.Down(c)
			}
		}()
	}
}
`, map[string]string{
			"Server.Swap": "goroutine again events turn", "Server.Add": "goroutine again events turn",
			"Server.Mutex": "goroutine again events turn", "Server.Deep": "goroutine again events turn",
			"Server.Down": "goroutine again events",
		}},
		{"other tests for one goroutine", `
import (
	"context"
	"net"
	"sync"
)

type limiter interface{ Take() (bool, error) }

type Store interface{ Put(map[string]Session, string) }

type Session interface{ Data() }

type Server struct {
	mu                                   sync.Mutex
	busy                                 bool
	tokens                               chan bool
	limiter                              limiter
	sessions                             map[string]Session
	store                                Store
	Flag, Select, Token, Limiter, Plain func(net.Conn)
}

func (s *Server) Run(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.store.Put(s.sessions, c.RemoteAddr().String())
		go func() {
			ok := false
			s.mu.Lock()
			if !s.busy {
				s.busy, ok = true, true
			}
			s.mu.Unlock()
			if ok {
				s.Flag(c)
			}
		}()
		go func() {
			select {
			case <-s.tokens:
				s.Select(c)
			default:
			}
		}()
		go func() {
			token := <-s.tokens
			defer func() { s.tokens <- token }()
			s.Token(c)
		}()
		go func() {
			if ok, err := s.limiter.Take(); ok && err == nil {
				s.Limiter(c)
			}
		}()
		go func() { s.sessions[c.RemoteAddr().String()].Data() }()
	}
}

func (s *Server) RunPlain(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go s.plain(context.Background(), c)
	}
}

func (s *Server) plain(ctx context.Context, c net.Conn) {
	select {
	case <-ctx.Done():
		return
	default:
	}
	if _, err := c.Write(nil); err != nil || c.RemoteAddr() == nil {
		return
	}
	s.Plain(c)
}
`, map[string]string{
			"Server.Flag": "goroutine again events turn", "Server.Select": "goroutine again events turn",
			"Server.Token": "goroutine again events turn", "Server.Limiter": "goroutine again events turn",
			"Server.Plain": "goroutine again events", "limiter.Take": "goroutine again events",
		}},
		{"a pointer to a session", `
import "net"

type Session interface{ Data(b []byte) }

type Server struct { last Session; makes func() Session }

func (s *Server) Run(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		set(&s.last, s.makes())
		go s.handle(c)
	}
}

func set(to *Session, session Session) { *to = session }

func (s *Server) handle(net.Conn) { s.last.Data(nil) }
`, map[string]string{}},
		{"two servers for one handler", `
import "net"

type Handler interface{ Serve(net.Conn) }

func Run(l net.Listener, h Handler) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go serve(h, c)
	}
}

func RunOne(c net.Conn, h Handler) { go serve(h, c) }

func serve(h Handler, c net.Conn) { h.Serve(c) }
`, map[string]string{}},
		{"two loops", `
func Run(functions []func(), wait chan bool) {
	for _, f := range functions {
		f()
	}
	for range wait {
	}
}

func First(f func(), wait chan bool) {
	for range 2 {
		f()
	}
	for range wait {
	}
}
`, map[string]string{"First": ""}},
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
`, map[string]string{"Task": "goroutine again turn", "Pool.OnIdle": "goroutine again locked turn", "Pool.OnStop": "goroutine turn"}},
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
`, map[string]string{"Service.Serve": "goroutine turn", "service.run": "goroutine turn", "AsService": "goroutine turn"}},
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
`, map[string]string{"Server.Handler": "goroutine again turn"}},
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
