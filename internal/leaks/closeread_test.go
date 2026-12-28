package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// TestCloseRead checks that CloseRead closes a WebSocket connection when the handler returns.
func TestCloseRead(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleResourceLeak, map[string]string{
		"github.com/coder/websocket/websocket.go": `package websocket

import (
	"context"
	"net/http"
)

type Conn struct{ c chan int }

type AcceptOptions struct{}

func Accept(w http.ResponseWriter, r *http.Request, opts *AcceptOptions) (*Conn, error) { return &Conn{}, nil }

func (c *Conn) CloseRead(ctx context.Context) context.Context { return ctx }

func (c *Conn) Write(ctx context.Context, p []byte) error { return ctx.Err() }

func (c *Conn) CloseNow() error { return nil }
`,
		"p/p.go": `package p

import (
	"context"
	"net/http"

	"github.com/coder/websocket"
)

func GoodPush(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ctx := c.CloseRead(r.Context())
	c.Write(ctx, []byte("hello"))
	<-ctx.Done()
}

func BadBackground(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil) // want "the WebSocket connection from Accept is not closed"
	if err != nil {
		return
	}
	c.Write(c.CloseRead(context.Background()), []byte("hello"))
}

func BadBefore(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil) // want "the WebSocket connection from Accept is not closed"
	if err != nil {
		return
	}
	if c.Write(r.Context(), []byte("hello")) != nil {
		return
	}
	<-c.CloseRead(r.Context()).Done()
}
`,
	}, "p")
}
