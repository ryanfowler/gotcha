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

type literal struct{ lines int }

func (l *literal) run(listener net.Listener) {
	for {
		conn, _ := listener.Accept()
		go func() {
			l.lines++
			conn.Close()
		}()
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
	if want := []string{"(*literal).run", "(*local).read", "(*server).join", "handle"}; !slices.Equal(got, want) {
		t.Errorf("races in %v, want %v", got, want)
	}
}
