package locks_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/locks"
	"github.com/ryanfowler/gotcha/internal/report"
)

func TestConnWrite(t *testing.T) {
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gorilla/websocket/conn.go": `package websocket

type Conn struct{ n int }

func (c *Conn) WriteMessage(kind int, data []byte) error { return nil }
func (c *Conn) WriteJSON(v any) error                    { return nil }
func (c *Conn) WriteControl(kind int, data []byte) error { return nil }
func (c *Conn) ReadMessage() (int, []byte, error)        { return 0, nil, nil }
func Dial() (*Conn, error)                               { return nil, nil }
`,
		"p/p.go": `package p

import (
	"fmt"
	"net/http"
	"sync"

	"github.com/gorilla/websocket"
)

type client struct {
	mu   sync.Mutex
	conn *websocket.Conn
	n    int
}

func (c *client) send(v any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn.WriteJSON(v)
}

func (c *client) Ping() error {
	return c.conn.WriteMessage(9, nil) // want "client.conn is written without client.mu, but other writes hold it .send at p.go:20."
}

func (c *client) Reload() error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	return conn.WriteMessage(1, nil)
}

// closer sets the field to nil, but does not open the connection.
type closer struct {
	mu   sync.Mutex
	conn *websocket.Conn
}

func (c *closer) send(v any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn.WriteJSON(v)
}

func (c *closer) Close() error {
	err := c.conn.WriteMessage(8, nil) // want "closer.conn is written without closer.mu"
	c.conn = nil
	return err
}

// good holds the lock, or uses a method that needs no lock.
type good struct {
	mu   sync.Mutex
	conn *websocket.Conn
}

func newGood() (*good, error) {
	conn, err := websocket.Dial()
	if err != nil {
		return nil, err
	}
	g := &good{conn: conn}
	if err := g.conn.WriteMessage(1, []byte("hello")); err != nil {
		return nil, err
	}
	return g, nil
}

func (g *good) send(v any) error {
	conn := g.conn
	g.mu.Lock()
	defer g.mu.Unlock()
	return conn.WriteJSON(v)
}

func (g *good) sendLocked(v any) error { return g.conn.WriteJSON(v) }

func (g *good) both(v any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sendLocked(v)
	g.sendLocked(v)
}

func (g *good) Ping() error { return g.conn.WriteControl(9, nil) }

func (g *good) read() ([]byte, error) {
	_, data, err := g.conn.ReadMessage()
	return data, err
}

// pump has one goroutine for all writes, and no lock.
type pump struct {
	mu   sync.Mutex
	conn *websocket.Conn
	out  chan []byte
	n    int
}

func (p *pump) Run() {
	for data := range p.out {
		p.conn.WriteMessage(1, data)
	}
	p.conn.WriteMessage(8, nil)
}

// writer has one function for the writes of its goroutine.
type writer struct {
	mu   sync.Mutex
	conn *websocket.Conn
	out  chan []byte
	n    int
}

func (w *writer) Run() {
	for data := range w.out {
		w.mu.Lock()
		w.n++
		w.conn.WriteMessage(1, data)
		w.mu.Unlock()
	}
	w.conn.WriteMessage(8, nil)
}

// session does a handshake before other goroutines use the connection.
type session struct {
	mu   sync.Mutex
	conn *websocket.Conn
}

func (s *session) Connect() error {
	conn, err := websocket.Dial()
	if err != nil {
		return err
	}
	s.conn = conn
	return s.handshake()
}

func (s *session) handshake() error {
	return s.conn.WriteMessage(1, []byte("hello"))
}

func (s *session) Send(v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn.WriteJSON(v)
}

// stream sends events.
type stream struct {
	mu sync.Mutex
	w  http.ResponseWriter
}

func (s *stream) event(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintf(s.w, "data: %s\n\n", text)
}

func (s *stream) Heartbeat() {
	fmt.Fprint(s.w, ":\n\n") // want "stream.w is written without stream.mu"
}
`})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg := locks.DefaultConfig()
	cfg.Rules = map[string]bool{report.RuleConnWrite: true}
	analyzertest.Run(t, dir, locks.NewAnalyzer(cfg), "p")
}
