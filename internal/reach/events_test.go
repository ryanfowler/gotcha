package reach

import (
	"slices"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestRacesOfConnections has servers that start a goroutine for each connection. Such a goroutine is similar to a request
// handler, but the server makes some objects for each connection.
func TestRacesOfConnections(t *testing.T) {
	sum := analyzeSummary(t, map[string]string{
		"p/p.go": `package p

import (
	"bufio"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
)

var clients = map[net.Conn]bool{}

func handle(conn net.Conn) {
	clients[conn] = true
	fmt.Fprintln(conn, "hello")
}

type server struct {
	mu    sync.Mutex
	names []string
	safe  []string
}

func (s *server) serve(conn net.Conn) {
	name, _ := bufio.NewReader(conn).ReadString('\n')
	s.join(name)
	conn.Close()
}

func (s *server) join(name string) {
	s.names = append(s.names, name)
	s.mu.Lock()
	s.safe = append(s.safe, name)
	s.mu.Unlock()
}

func (s *server) run(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go s.serve(conn)
	}
}

type client struct {
	conn  net.Conn
	lines int
}

func (c *client) read() {
	c.lines++
	fmt.Fprintln(c.conn, c.lines)
}

type peer struct{ lines int }

func newPeer(conn net.Conn) *peer { return &peer{} }

func (p *peer) read() { p.lines++ }

type single struct{ lines int }

func (s *single) read(conn net.Conn) { s.lines++ }

type waited struct{ lines int }

func (s *waited) read(conn net.Conn, wg *sync.WaitGroup) {
	defer wg.Done()
	s.lines++
}

type local struct{ lines int }

func (l *local) read(conn net.Conn) { l.lines++ }

type buffer struct{ lines int }

func (b *buffer) read(conn net.Conn) { b.lines++ }

type session struct{ buffer *buffer }

func RunSessions(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		s := &session{buffer: &buffer{}}
		go s.buffer.read(conn)
		all := []*buffer{{}}
		go all[0].read(conn)
	}
}

type limited struct {
	busy  atomic.Bool
	lines int
}

func (l *limited) read(conn net.Conn, slots chan struct{}) {
	l.lines++
	<-slots
}

func RunLimited(listener net.Listener, l *limited) {
	slots := make(chan struct{}, 1)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		slots <- struct{}{}
		go l.read(conn, slots)
	}
}

type ended struct{ lines int }

func (e *ended) read(conn net.Conn, done chan struct{}) {
	defer close(done)
	e.lines++
}

func RunEnded(listener net.Listener, e *ended) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		done := make(chan struct{})
		go e.read(conn, done)
		<-done
	}
}

type busy struct {
	busy  atomic.Bool
	lines int
}

func (b *busy) read(conn net.Conn) {
	defer b.busy.Store(false)
	b.lines++
}

func (b *busy) run(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		if !b.busy.CompareAndSwap(false, true) {
			conn.Close()
			continue
		}
		go b.read(conn)
	}
}

type refusing struct {
	client net.Conn
	lines  int
}

func (r *refusing) read(conn net.Conn) { r.lines++ }

func (r *refusing) run(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		if r.client != nil {
			conn.Close()
			continue
		}
		r.client = conn
		go r.read(conn)
	}
}

type reader interface{ read(conn net.Conn) }

type boxed struct{ lines int }

func (b *boxed) read(conn net.Conn) { b.lines++ }

func use(r reader, conn net.Conn) { r.read(conn) }

func RunBoxed(listener net.Listener, b *boxed) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go use(b, conn)
	}
}

type literal struct{ lines int }

func (l *literal) run(listener net.Listener) {
	for {
		conn, _ := listener.Accept()
		go func(conn net.Conn) {
			l.lines++
			conn.Close()
		}(conn)
	}
}

func Run(listener net.Listener) {
	shared := &local{}
	for {
		conn, err := listener.Accept()
		if err != nil {
			continue
		}
		c := &client{conn: conn}
		go c.read()
		go newPeer(conn).read()
		go shared.read(conn)
		go handle(conn)
	}
}

// RunAll makes the methods code that other modules can call.
func RunAll(listener net.Listener, s *server, b *busy, r *refusing, l *literal) {
	s.run(listener)
	b.run(listener)
	r.run(listener)
	l.run(listener)
}

func RunOnce(listener net.Listener, s *single) {
	conn, _ := listener.Accept()
	go s.read(conn)
}

func RunWaited(listener net.Listener, s *waited) {
	var wg sync.WaitGroup
	for {
		conn, _ := listener.Accept()
		wg.Add(1)
		go s.read(conn, &wg)
		wg.Wait()
	}
}
`,
	}, "p")
	var got []string
	for _, f := range Join([]*Summary{sum}).Races(map[string]bool{report.RuleRequestRace: true}) {
		got = append(got, f.Symbol)
	}
	slices.Sort(got)
	if want := []string{"(*boxed).read", "(*literal).run", "(*local).read", "(*server).join", "handle"}; !slices.Equal(got, want) {
		t.Errorf("races in %v, want %v", got, want)
	}
}
