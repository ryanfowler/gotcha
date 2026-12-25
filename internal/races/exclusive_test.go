package races_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/races"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A library can permit one goroutine at a time to use a part of an object.
//
// A connection of the websocket library permits one writer and one reader at
// a time. The stand-in has the lock of the real library: a channel, which does
// not order the calls of the program.
func TestLibraryLimits(t *testing.T) {
	t.Parallel()
	dir, cleanup, err := analysistest.WriteFiles(map[string]string{
		"github.com/gorilla/websocket/conn.go": `package websocket

type Conn struct {
	mu        chan struct{}
	isWriting bool
}

func Dial() (*Conn, error) { return &Conn{mu: make(chan struct{}, 1)}, nil }

func (c *Conn) lock()   { <-c.mu }
func (c *Conn) unlock() { c.mu <- struct{}{} }

func (c *Conn) WriteMessage(kind int, data []byte) error { c.lock(); defer c.unlock(); return nil }
func (c *Conn) WriteJSON(v any) error                    { c.lock(); defer c.unlock(); return nil }
func (c *Conn) WriteControl(kind int, data []byte) error { c.lock(); defer c.unlock(); return nil }
func (c *Conn) ReadMessage() (int, []byte, error)        { c.lock(); defer c.unlock(); return 0, nil, nil }
func (c *Conn) Close() error                             { return nil }
`,
		"ws/ws.go": `package ws

import (
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

func Ping() {
	conn, err := websocket.Dial()
	if err != nil {
		return
	}
	defer conn.Close()
	go func() {
		for {
			time.Sleep(time.Second)
			if conn.WriteMessage(9, nil) != nil {
				return
			}
		}
	}()
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		conn.WriteMessage(1, data) // want "conn is written here and written at ws.go:19.*only one goroutine at a time can write messages"
	}
}

func Control() {
	conn, err := websocket.Dial()
	if err != nil {
		return
	}
	defer conn.Close()
	go func() {
		for {
			time.Sleep(time.Second)
			if conn.WriteControl(9, nil) != nil {
				return
			}
		}
	}()
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		conn.WriteMessage(1, data)
	}
}

func Finished(data []byte) {
	conn, _ := websocket.Dial()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn.WriteMessage(1, data)
	}()
	<-done
	conn.WriteMessage(1, data)
}

type client struct {
	conn *websocket.Conn
	mu   sync.Mutex
	out  chan []byte
}

func (c *client) Run() {
	go c.ping()
	go c.echo()
}

func (c *client) ping() {
	for {
		time.Sleep(time.Second)
		c.conn.WriteJSON("ping")
	}
}

func (c *client) echo() {
	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		c.conn.WriteMessage(1, data) // want "c.conn is written"
	}
}

func (c *client) RunLocked() {
	go c.pingLocked()
	go c.echoLocked()
}

func (c *client) pingLocked() {
	for {
		time.Sleep(time.Second)
		c.mu.Lock()
		c.conn.WriteJSON("ping")
		c.mu.Unlock()
	}
}

func (c *client) echoLocked() {
	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		c.mu.Lock()
		c.conn.WriteMessage(1, data)
		c.mu.Unlock()
	}
}

func (c *client) RunPumps() {
	go c.writes()
	go c.reads()
}

func (c *client) writes() {
	for data := range c.out {
		c.conn.WriteMessage(1, data)
	}
}

func (c *client) reads() {
	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		c.out <- data
	}
}
`,
		"google.golang.org/grpc/stream.go": `package grpc

type ServerStream interface {
	SendMsg(m any) error
	RecvMsg(m any) error
}
`,
		"streams/streams.go": `package streams

import (
	"sync"
	"time"

	"google.golang.org/grpc"
)

type Reply struct{}

type WatchServer interface {
	Send(*Reply) error
	Recv() (*Reply, error)
	grpc.ServerStream
}

type server struct{}

func (server) Watch(stream WatchServer) error {
	go func() {
		for {
			time.Sleep(time.Second)
			if stream.Send(&Reply{}) != nil {
				return
			}
		}
	}()
	for {
		r, err := stream.Recv()
		if err != nil {
			return err
		}
		if err := stream.Send(r); err != nil { // want "stream is written here and written at streams.go:24.*send to a gRPC stream"
			return err
		}
	}
}

func (server) Duplex(stream WatchServer) error {
	go func() {
		for {
			time.Sleep(time.Second)
			if stream.Send(&Reply{}) != nil {
				return
			}
		}
	}()
	for {
		if _, err := stream.Recv(); err != nil {
			return err
		}
	}
}

// A type of the package can have its own lock.
type lockedServer struct {
	mu sync.Mutex
	WatchServer
}

func (l *lockedServer) Send(r *Reply) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.WatchServer.Send(r)
}

func (server) Locked(stream WatchServer) error {
	return pump(&lockedServer{WatchServer: stream})
}

func pump(stream WatchServer) error {
	go func() {
		for stream.Send(&Reply{}) == nil {
			time.Sleep(time.Second)
		}
	}()
	return stream.Send(&Reply{})
}
`,
		"lockedresponse/lockedresponse.go": `package lockedresponse

import (
	"fmt"
	"net/http"
	"sync"
)

type writer struct {
	mu sync.Mutex
	http.ResponseWriter
}

func (l *writer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ResponseWriter.Write(p)
}

func Use(base http.ResponseWriter) {
	var w http.ResponseWriter = &writer{ResponseWriter: base}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); fmt.Fprint(w, "a") }()
	go func() { defer wg.Done(); w.Write([]byte("b")) }()
	wg.Wait()
}
`,
		"responses/responses.go": `package responses

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

func Events(w http.ResponseWriter, r *http.Request) {
	go func() {
		for {
			time.Sleep(time.Second)
			fmt.Fprint(w, "ping")
		}
	}()
	for {
		time.Sleep(time.Second)
		w.Write([]byte("x")) // want "w is written here and written at responses.go:16.*write to an http.ResponseWriter"
	}
}

func Timeout(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.WriteHeader(http.StatusOK)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		http.Error(w, "timeout", http.StatusGatewayTimeout) // want "w is written here"
	}
}

func Finished(w http.ResponseWriter, r *http.Request) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.WriteHeader(http.StatusOK)
	}()
	<-done
	io.WriteString(w, "x")
}

func Loop(w http.ResponseWriter, r *http.Request) {
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fmt.Fprintln(w, "x") // want "w is written by several goroutines"
		}()
	}
	wg.Wait()
}

// The source of the copy waits for the goroutine.
func Pipe(w http.ResponseWriter, r *http.Request) {
	pr, pw := io.Pipe()
	n := 0
	go func() {
		n = 1
		pw.Close()
	}()
	io.Copy(w, pr)
	w.WriteHeader(n)
}

func Locked(w http.ResponseWriter, r *http.Request) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mu.Lock()
			defer mu.Unlock()
			fmt.Fprintln(w, "x")
		}()
	}
	wg.Wait()
}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	a := races.NewAnalyzer(races.Config{Rules: map[string]bool{report.RuleGoroutineRace: true}})
	analyzertest.Run(t, dir, diagOnly(a), "ws", "streams", "responses", "lockedresponse")
}
